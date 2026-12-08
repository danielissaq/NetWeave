from __future__ import annotations

import json
from pathlib import Path

import pytest

from netweave.cli import main
from tests.conftest import NMAP_FIXTURES, FakeNmap


@pytest.fixture
def cli(tmp_path: Path, fake_nmap: FakeNmap, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("NETWEAVE_NMAP_PATH", str(fake_nmap.path))
    monkeypatch.setenv("NETWEAVE_OLLAMA_URL", "http://127.0.0.1:9")  # nothing listens here
    data = tmp_path / "cli-data"

    def run(*args: str) -> int:
        return main(["--data-dir", str(data), *args])

    return run


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "NetWeave 10.0.0" in capsys.readouterr().out


def test_help_without_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "assessment" in capsys.readouterr().out


def test_end_to_end_workflow(cli, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    assert cli("assessment", "create", "Lantern", "--scope", "10.10.11.0/24") == 0
    assert cli("assessment", "list") == 0
    assert "Lantern" in capsys.readouterr().out

    assert cli("scan", "Lantern", "10.10.11.23", "--profile", "quick") == 0
    out = capsys.readouterr().out
    assert "succeeded" in out and "Targets: 1" in out

    assert cli("import", "Lantern", str(NMAP_FIXTURES / "windows_dc.xml")) == 0
    assert cli("targets", "Lantern") == 0
    out = capsys.readouterr().out
    assert "10.10.11.23" in out and "10.10.11.40" in out

    assert cli("findings", "Lantern") == 0
    assert "CRITICAL" in capsys.readouterr().out

    assert cli("findings", "Lantern", "--min-severity", "high") == 0
    out = capsys.readouterr().out
    assert "CRITICAL" in out and "INFO" not in out

    out_file = tmp_path / "report.json"
    assert cli("report", "Lantern", "--format", "json", "-o", str(out_file)) == 0
    assert json.loads(out_file.read_text())["schema_version"] == "1.0"
    assert cli("report", "Lantern", "--format", "html", "-o", str(tmp_path)) == 0
    assert list(tmp_path.glob("netweave-*.html"))

    assert cli("evidence", "Lantern") == 0
    assert "ok" in capsys.readouterr().out
    assert cli("jobs", "Lantern") == 0
    assert cli("analyze", "Lantern") == 0


def test_findings_json_output(cli, capsys: pytest.CaptureFixture[str]) -> None:  # type: ignore[no-untyped-def]
    cli("assessment", "create", "Box", "--scope", "10.10.11.0/24")
    cli("import", "Box", str(NMAP_FIXTURES / "linux_ctf.xml"))
    capsys.readouterr()
    assert cli("findings", "Box", "--json") == 0
    data = json.loads(capsys.readouterr().out)
    assert {f["rule_id"] for f in data} >= {"NW-SVC-003", "NW-SVC-007"}


@pytest.mark.parametrize(
    ("args", "code", "message"),
    [
        (("assessment", "create", "Bad", "--scope", "8.8.8.8"), 4, "public internet"),
        (("assessment", "create", "Bad", "--scope", "nonsense"), 2, "not an IP"),
        (("scan", "Missing", "10.0.0.1"), 1, "No assessment"),
        (("findings", "Missing"), 1, "No assessment"),
        (("cancel", "job_missing"), 1, "No job"),
    ],
)
def test_errors_have_messages_and_exit_codes(cli, capsys, args, code, message) -> None:  # type: ignore[no-untyped-def]
    assert cli(*args) == code
    assert message in capsys.readouterr().err


def test_scope_violation_exit_code(cli, capsys) -> None:  # type: ignore[no-untyped-def]
    cli("assessment", "create", "Box", "--scope", "10.10.11.0/24")
    assert cli("scan", "Box", "10.10.12.1") == 4
    assert "outside the authorized scope" in capsys.readouterr().err


def test_import_missing_file(cli, capsys, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    cli("assessment", "create", "Box", "--scope", "10.10.11.0/24")
    assert cli("import", "Box", str(tmp_path / "nope.xml")) == 2


def test_models_without_ollama(cli, capsys) -> None:  # type: ignore[no-untyped-def]
    assert cli("models") == 3
    out = capsys.readouterr().out
    assert "not reachable" in out and "works without Ollama" in out


def test_council_without_ollama_fails_cleanly(cli, capsys) -> None:  # type: ignore[no-untyped-def]
    cli("assessment", "create", "Box", "--scope", "10.10.11.0/24")
    cli("import", "Box", str(NMAP_FIXTURES / "linux_ctf.xml"))
    assert cli("council", "Box") == 1
    assert "not reachable" in capsys.readouterr().out


def test_doctor_and_schema(cli, capsys) -> None:  # type: ignore[no-untyped-def]
    assert cli("doctor") == 0
    out = capsys.readouterr().out
    assert "Nmap" in out and "Ollama" in out and "Database" in out
    assert cli("schema") == 0
    assert json.loads(capsys.readouterr().out)["title"] == "Report"


def test_init_writes_private_config(tmp_path: Path, cli, capsys) -> None:  # type: ignore[no-untyped-def]
    config = tmp_path / "cfg" / "config.toml"
    assert (
        main(["--config", str(config), "--data-dir", str(tmp_path / "d"), "init"]) == 2
    )  # explicit file must exist
    config.parent.mkdir()
    config.write_text("")
    assert main(["--config", str(config), "--data-dir", str(tmp_path / "d"), "init"]) == 0
    assert "already exists" in capsys.readouterr().out


def test_init_creates_default_config(tmp_path: Path, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert main(["--data-dir", str(tmp_path / "d"), "init"]) == 0
    created = tmp_path / "xdg" / "netweave" / "config.toml"
    assert created.exists() and oct(created.stat().st_mode & 0o777) == "0o600"


def test_dashboard_refuses_public_bind(cli, capsys) -> None:  # type: ignore[no-untyped-def]
    assert cli("dashboard", "--host", "0.0.0.0") == 2
    assert "allow_remote" in capsys.readouterr().err
