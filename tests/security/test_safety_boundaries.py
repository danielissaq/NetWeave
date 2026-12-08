"""Static and behavioural checks of the safety boundaries in docs/security/threat-model.md."""

from __future__ import annotations

import ast
import stat
from pathlib import Path

import pytest

from netweave.core.models import JobStatus
from netweave.engines.gold import SYSTEM_PROMPT
from netweave.services.app import NetWeaveApp
from tests.conftest import run_now

PACKAGE = Path(__file__).resolve().parents[2] / "netweave"
SOURCES = sorted(PACKAGE.rglob("*.py"))


def _calls(tree: ast.AST) -> list[ast.Call]:
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call)]


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(PACKAGE)))
def test_no_shell_execution_or_dynamic_code(path: Path) -> None:
    tree = ast.parse(path.read_text(), filename=str(path))
    for call in _calls(tree):
        for kw in call.keywords:
            if kw.arg == "shell":
                assert isinstance(kw.value, ast.Constant) and kw.value.value is False, (
                    f"{path}: shell=True"
                )
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        assert name not in {"system", "popen", "eval", "exec", "execv", "execve", "spawnl"}, (
            f"{path}: {name}()"
        )
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
            assert not {"pickle", "marshal", "shelve", "paramiko", "pty"} & set(names), (
                f"{path}: {names}"
            )


def test_only_the_cyan_runner_starts_processes() -> None:
    users = [p.relative_to(PACKAGE).as_posix() for p in SOURCES if "subprocess" in p.read_text()]
    assert users == ["engines/cyan/runner.py"]


def test_gold_engine_cannot_execute_anything() -> None:
    for path in (PACKAGE / "engines" / "gold").rglob("*.py"):
        text = path.read_text()
        assert "subprocess" not in text and "os.system" not in text
    assert "Never propose exploitation" in SYSTEM_PROMPT


@pytest.mark.parametrize(
    "capability",
    [
        "reverse shell",
        "socket.socket(",
        "listen(",
        "/etc/shadow",
        "payload_",
        "4444",
        "persistence mechanism",
    ],
)
def test_retired_offensive_capabilities_are_absent(capability: str) -> None:
    for path in SOURCES:
        assert capability not in path.read_text().lower(), f"{path} mentions {capability!r}"


def test_data_is_stored_privately(service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    run_now(service, service.start_report(populated.id, "json", run=False))
    settings = service.settings
    for directory in (
        settings.data_dir,
        settings.evidence_dir,
        settings.reports_dir,
        settings.tmp_dir,
        settings.log_dir,
    ):
        if directory.exists():
            assert stat.S_IMODE(directory.stat().st_mode) == 0o700, directory
    for path in [*settings.evidence_dir.rglob("*"), *settings.reports_dir.rglob("*")]:
        if path.is_file():
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
        else:
            assert stat.S_IMODE(path.stat().st_mode) == 0o700, path


def test_temporary_scan_files_are_removed(service: NetWeaveApp, assessment, fake_nmap) -> None:  # type: ignore[no-untyped-def]
    job = run_now(service, service.start_scan(assessment.id, "10.10.11.23", run=False))
    assert job.status is JobStatus.SUCCEEDED
    assert list(service.settings.tmp_dir.iterdir()) == []
