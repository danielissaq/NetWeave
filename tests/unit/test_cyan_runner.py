from __future__ import annotations

from pathlib import Path

import pytest

from netweave.core.exceptions import ValidationError
from netweave.engines.cyan.runner import (
    PROFILES,
    ProgressTracker,
    build_command,
    locate_nmap,
    validate_ports,
)


def test_command_is_an_argument_list_with_fixed_options(tmp_path: Path) -> None:
    xml = tmp_path / "scan.xml"
    cmd = build_command(
        "/usr/bin/nmap",
        profile=PROFILES["standard"],
        targets=["10.10.11.23"],
        xml_path=xml,
        host_timeout_seconds=300,
    )
    assert cmd[0] == "/usr/bin/nmap"
    assert cmd[-1] == "10.10.11.23"
    assert ["-oX", str(xml)] == cmd[cmd.index("-oX") : cmd.index("-oX") + 2]
    for flag in ("-sV", "-sC", "-Pn", "--open", "--top-ports", "--host-timeout"):
        assert flag in cmd
    assert "-O" not in cmd


def test_os_detection_and_ports(tmp_path: Path) -> None:
    cmd = build_command(
        "nmap",
        profile=PROFILES["quick"],
        targets=["10.0.0.1"],
        xml_path=tmp_path / "x.xml",
        host_timeout_seconds=60,
        ports="22,80,8000-8100",
        os_detection=True,
    )
    assert cmd[cmd.index("-p") + 1] == "22,80,8000-8100"
    assert "--top-ports" not in cmd
    assert "-O" in cmd and "--osscan-guess" in cmd


def test_full_profile_scans_every_port(tmp_path: Path) -> None:
    cmd = build_command(
        "nmap",
        profile=PROFILES["full"],
        targets=["10.0.0.1"],
        xml_path=tmp_path / "x",
        host_timeout_seconds=60,
    )
    assert "-p-" in cmd


def test_option_shaped_targets_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        build_command(
            "nmap",
            profile=PROFILES["quick"],
            targets=["--script=evil"],
            xml_path=tmp_path / "x",
            host_timeout_seconds=60,
        )
    with pytest.raises(ValidationError):
        build_command(
            "nmap",
            profile=PROFILES["quick"],
            targets=[],
            xml_path=tmp_path / "x",
            host_timeout_seconds=60,
        )


@pytest.mark.parametrize("ports", ["22", "22,80", "1-1024", "1-65535", "22, 80"])
def test_valid_ports(ports: str) -> None:
    assert validate_ports(ports) == ports.replace(" ", "")


@pytest.mark.parametrize(
    "ports", ["0", "65536", "80-22", "22;id", "--script", "T:22", "", "22,,80"]
)
def test_invalid_ports(ports: str) -> None:
    with pytest.raises(ValidationError):
        validate_ports(ports)


def test_locate_missing_nmap() -> None:
    info = locate_nmap("/definitely/not/nmap")
    assert info.available is False
    assert "not found" in info.detail


def test_locate_fake_nmap(fake_nmap) -> None:  # type: ignore[no-untyped-def]
    info = locate_nmap(str(fake_nmap.path))
    assert info.available and info.version == "7.94SVN"


def test_every_profile_is_documented() -> None:
    for key, profile in PROFILES.items():
        assert profile.name == key and profile.description and profile.label
        assert "-sV" in profile.args


def test_progress_tracker_reads_verbose_output() -> None:
    tracker = ProgressTracker()
    assert tracker.feed("Initiating SYN Stealth Scan at 17:11\n") == "SYN Stealth Scan"
    assert (
        tracker.feed("Discovered open port 22/tcp on 10.0.0.1\n")
        == "SYN Stealth Scan · 1 open port found"
    )
    assert (
        tracker.feed("SYN Stealth Scan Timing: About 41.20% done; ETC: 17:12\n")
        == "SYN Stealth Scan 41% · 1 open port found"
    )
    assert tracker.feed("NSE: Loaded 156 scripts\n") is None  # nothing new
    assert (
        tracker.feed("Initiating Service scan at 17:12\nDiscovered open port 80/tcp on 10.0.0.1\n")
        == "Service scan · 2 open ports found"
    )


def test_verbose_flag_is_always_passed(tmp_path: Path) -> None:
    cmd = build_command(
        "nmap",
        profile=PROFILES["quick"],
        targets=["10.0.0.1"],
        xml_path=tmp_path / "x",
        host_timeout_seconds=60,
    )
    assert "-v" in cmd and "--stats-every" in cmd
