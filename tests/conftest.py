"""Shared fixtures.

* ``settings``: isolated configuration with its own data directory.
* ``fake_nmap``: an executable that behaves like Nmap (version, progress
  output, XML file, partial output, hangs, failures) so scan workflows can be
  tested without touching any network.
* ``ollama``: an httpx MockTransport that emulates the Ollama HTTP API.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from netweave.core.config import AISettings, GeneralSettings, ScanSettings, Settings
from netweave.core.models import Job
from netweave.engines.gold.client import OllamaClient
from netweave.services.app import NetWeaveApp

FIXTURES = Path(__file__).parent / "fixtures"
NMAP_FIXTURES = FIXTURES / "nmap"


def nmap_fixture(name: str) -> bytes:
    return (NMAP_FIXTURES / name).read_bytes()


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never read the developer's real configuration or talk to a real Ollama."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    for var in (
        "NETWEAVE_CONFIG",
        "NETWEAVE_DATA_DIR",
        "NETWEAVE_OLLAMA_URL",
        "NETWEAVE_NMAP_PATH",
    ):
        monkeypatch.delenv(var, raising=False)


# -- fake nmap -------------------------------------------------------------------

FAKE_NMAP = r"""
import json, sys, time
from pathlib import Path

control = json.loads(Path(__file__).with_suffix(".json").read_text())
args = sys.argv[1:]
log = Path(__file__).with_suffix(".log")
with log.open("a") as fh:
    fh.write(json.dumps(args) + "\n")
if args == ["--version"]:
    print("Nmap version 7.94SVN ( https://nmap.org )")
    sys.exit(0)
xml_path = Path(args[args.index("-oX") + 1])
mode = control.get("mode", "complete")
data = Path(control["fixture"]).read_bytes() if control.get("fixture") else b""
print("Starting Nmap 7.94SVN", flush=True)
print("Initiating Connect Scan at 12:00", flush=True)
print("Discovered open port 22/tcp on 10.10.11.23", flush=True)
print("Discovered open port 80/tcp on 10.10.11.23", flush=True)
print("Initiating Service scan at 12:00", flush=True)
print("Service scan Timing: About 50.00% done; ETC: 12:00 (0:00:05 remaining)", flush=True)
if mode == "complete":
    xml_path.write_bytes(data)
    sys.exit(0)
if mode == "fail":
    sys.stderr.write(control.get("stderr", "Failed to resolve target\n"))
    sys.exit(1)
if mode == "hang":
    # Write a partial document (as Nmap does while running) and keep running.
    cut = data.find(b"<runstats>")
    xml_path.write_bytes(data[:cut] if cut > 0 else data)
    while True:
        time.sleep(0.1)
if mode == "slow":
    time.sleep(control.get("sleep", 1.0))
    xml_path.write_bytes(data)
    sys.exit(0)
"""


@dataclass
class FakeNmap:
    path: Path
    control: Path
    log: Path

    def configure(
        self, mode: str = "complete", fixture: str | None = "linux_ctf.xml", **extra: Any
    ) -> None:
        data = {"mode": mode, "fixture": str(NMAP_FIXTURES / fixture) if fixture else None, **extra}
        self.control.write_text(json.dumps(data))

    def calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def scan_calls(self) -> list[list[str]]:
        return [c for c in self.calls() if c != ["--version"]]


@pytest.fixture
def fake_nmap(tmp_path: Path) -> FakeNmap:
    directory = tmp_path / "fakebin"
    directory.mkdir()
    script = directory / "nmap"
    script.write_text(f"#!{sys.executable}\n" + textwrap.dedent(FAKE_NMAP))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    fake = FakeNmap(
        path=script, control=script.with_suffix(".json"), log=script.with_suffix(".log")
    )
    fake.configure()
    return fake


# -- mock ollama -----------------------------------------------------------------


@dataclass
class MockOllama:
    models: list[dict[str, Any]] = field(
        default_factory=lambda: [
            {
                "name": "qwen2.5-coder:7b",
                "digest": "a1b2c3d4e5f6a7b8",
                "size": 4_700_000_000,
                "details": {
                    "family": "qwen2",
                    "parameter_size": "7.6B",
                    "quantization_level": "Q4_K_M",
                },
            },
            {
                "name": "llama3.2:latest",
                "digest": "b2c3d4e5f6a7b8c9",
                "size": 2_000_000_000,
                "details": {
                    "family": "llama",
                    "parameter_size": "3.2B",
                    "quantization_level": "Q4_K_M",
                },
            },
            {
                "name": "mistral:latest",
                "digest": "c3d4e5f6a7b8c9d0",
                "size": 4_100_000_000,
                "details": {
                    "family": "llama",
                    "parameter_size": "7.2B",
                    "quantization_level": "Q4_0",
                },
            },
        ]
    )
    #: model name -> list of responses (dict = JSON content to return, int = HTTP status,
    #: Exception = raised). The last entry repeats.
    responses: dict[str, list[Any]] = field(default_factory=dict)
    default: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    requests: list[dict[str, Any]] = field(default_factory=list)
    reachable: bool = True

    def handler(self, request: httpx.Request) -> httpx.Response:
        if not self.reachable:
            raise httpx.ConnectError("Connection refused", request=request)
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.6.2"})
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": self.models})
        if request.url.path == "/api/chat":
            body = json.loads(request.content)
            self.requests.append(body)
            queue = self.responses.get(body["model"])
            item: Any
            if queue:
                item = queue.pop(0) if len(queue) > 1 else queue[0]
            elif self.default is not None:
                item = self.default(body)
            else:
                return httpx.Response(404, json={"error": "model not found"})
            if isinstance(item, Exception):
                raise item
            if isinstance(item, int):
                return httpx.Response(item, json={"error": "boom"})
            content = item if isinstance(item, str) else json.dumps(item)
            return httpx.Response(
                200,
                json={
                    "model": body["model"],
                    "message": {"role": "assistant", "content": content},
                    "done": True,
                    "total_duration": 1_000_000,
                },
            )
        return httpx.Response(404)

    def factory(self) -> Callable[[Settings], OllamaClient]:
        transport = httpx.MockTransport(self.handler)

        def make(settings: Settings) -> OllamaClient:
            return OllamaClient(settings.ai.ollama_url, timeout_seconds=5, transport=transport)

        return make


@pytest.fixture
def ollama() -> MockOllama:
    return MockOllama()


def agreeing_review(body: dict[str, Any]) -> dict[str, Any]:
    """A well behaved model: agrees with every finding listed in the facts."""
    facts = json.loads(
        body["messages"][1]["content"].split("Facts (JSON):\n", 1)[1].split("\n\nReturn", 1)[0]
    )
    opinions = [
        {
            "finding_id": f["finding_id"],
            "agrees": True,
            "suggested_severity": f["severity"],
            "commentary": "Consistent with the evidence.",
        }
        for f in facts["findings"]
    ]
    service_id = facts["hosts"][0]["services"][0]["service_id"] if facts["hosts"] else "none"
    return {
        "summary": "The host exposes several services worth manual review.",
        "finding_opinions": opinions,
        "hypotheses": [
            {
                "title": "Check the web login for default credentials",
                "rationale": "A login page is exposed.",
                "references": [service_id],
                "verification": "Review the login page manually.",
            }
        ],
    }


# -- settings and app ------------------------------------------------------------


@pytest.fixture
def settings(tmp_path: Path, fake_nmap: FakeNmap) -> Settings:
    return Settings(
        general=GeneralSettings(data_dir=tmp_path / "data"),
        scan=ScanSettings(nmap_path=str(fake_nmap.path), timeout_seconds=60),
        ai=AISettings(max_retries=1),
    )


@pytest.fixture
def service(settings: Settings, ollama: MockOllama) -> Iterator[NetWeaveApp]:
    app = NetWeaveApp(settings, client_factory=ollama.factory())
    app.gold._sleep = lambda _s: None
    try:
        yield app
    finally:
        app.close()


def wait_for(service: NetWeaveApp, job: Job, timeout: float = 20.0) -> Job:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = service.db.get_job(job.id)
        if current.status.is_terminal:
            return current
        time.sleep(0.05)
    raise AssertionError(f"job {job.id} did not finish in {timeout}s")


def run_now(service: NetWeaveApp, job: Job) -> Job:
    return service.run_job(job.id)


@pytest.fixture
def assessment(service: NetWeaveApp):  # type: ignore[no-untyped-def]
    return service.create_assessment("Lantern", ["10.10.11.0/24"], "HTB lab box")


@pytest.fixture
def populated(service: NetWeaveApp, assessment):  # type: ignore[no-untyped-def]
    """An assessment with the Linux and Windows fixtures imported."""
    for name in ("linux_ctf.xml", "windows_dc.xml"):
        job = service.import_scan(assessment.id, nmap_fixture(name), name, run=False)
        assert run_now(service, job).status.value == "succeeded"
    return assessment


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0
