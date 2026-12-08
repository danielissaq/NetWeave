"""Tests that run real external processes on this machine only.

* A real Nmap scan of a throwaway HTTP server on 127.0.0.1 (needs nmap; no root;
  nothing leaves the machine).
* The real ``netweave dashboard`` command, started as a subprocess.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from netweave.core.config import GeneralSettings, ScanSettings, Settings
from netweave.core.models import JobStatus
from netweave.services.app import NetWeaveApp
from tests.conftest import run_now

REAL_NMAP = shutil.which("nmap")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def local_http_server() -> Iterator[int]:
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()


@pytest.mark.nmap
@pytest.mark.skipif(REAL_NMAP is None, reason="nmap is not installed")
def test_real_nmap_scan_of_localhost(tmp_path: Path, local_http_server: int, ollama) -> None:  # type: ignore[no-untyped-def]
    settings = Settings(
        general=GeneralSettings(data_dir=tmp_path / "data"),
        scan=ScanSettings(nmap_path=str(REAL_NMAP), timeout_seconds=120),
    )
    app = NetWeaveApp(settings, client_factory=ollama.factory())
    try:
        assessment = app.create_assessment("Loopback", ["127.0.0.1/32"])
        job = run_now(
            app,
            app.start_scan(
                assessment.id, "127.0.0.1", profile="quick", ports=str(local_http_server), run=False
            ),
        )
        assert job.status is JobStatus.SUCCEEDED, job.error
        (host,) = app.db.list_hosts(assessment.id)
        assert host.address == "127.0.0.1"
        (service,) = app.db.list_services(assessment.id)
        assert service.port == local_http_server
        assert service.name.startswith("http")
        assert any(f.rule_id == "NW-SVC-011" for f in app.db.list_findings(assessment.id))
        evidence = app.db.get_evidence(job.result["evidence_id"])
        assert b"<nmaprun" in app.evidence.read_bytes(evidence)
    finally:
        app.close()


def test_dashboard_command_starts_and_serves(tmp_path: Path) -> None:
    port = free_port()
    env = {
        **os.environ,
        "NETWEAVE_DATA_DIR": str(tmp_path / "data"),
        "NETWEAVE_OLLAMA_URL": "http://127.0.0.1:9",
        "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "netweave", "dashboard", "--port", str(port)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 30
        body = None
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/v1/health", timeout=2
                ) as resp:
                    body = json.loads(resp.read())
                    break
            except OSError:
                time.sleep(0.3)
        assert body is not None, "dashboard did not start"
        assert body["status"] == "ok"
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            html = resp.read().decode()
        assert "NetWeave" in html and "Engines" in html
    finally:
        proc.terminate()
        output = proc.communicate(timeout=15)[0].decode()
    assert "Traceback" not in output
