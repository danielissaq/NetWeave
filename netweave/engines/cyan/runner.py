"""Nmap execution.

Security properties:

* Nmap is started with an argument list, never through a shell.
* Arguments come from fixed profiles plus validated values (targets that
  passed scope checks, a port list matched against a strict pattern, a path
  NetWeave created itself). No user supplied free text reaches the command.
* Output goes to a private temporary directory (mode 0700) created per job.
* The process runs in its own session so cancellation and timeouts can stop
  Nmap and every child it spawned.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import signal
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from netweave.core.exceptions import DependencyUnavailable, ValidationError
from netweave.core.jobs import JobContext

_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_PROGRESS_RE = re.compile(r"([A-Za-z][A-Za-z ]+?) Timing: About ([\d.]+)% done")
_PHASE_RE = re.compile(r"^Initiating (.+?) at \d", re.M)
_OPEN_PORT_RE = re.compile(r"^Discovered open port (\d+)/(\w+) on (\S+)", re.M)


class ProgressTracker:
    """Turns Nmap's verbose output into short status lines for the job.

    Nmap only flushes its output promptly in verbose mode (``-v``), so the
    runner always passes ``-v`` and reads the phase names, discovered ports and
    percentage estimates from it.
    """

    def __init__(self) -> None:
        self.phase = "Starting"
        self.open_ports = 0
        self.percent: float | None = None
        self.last = ""

    def feed(self, text: str) -> str | None:
        for match in _PHASE_RE.finditer(text):
            self.phase, self.percent = match.group(1).strip(), None
        self.open_ports += len(_OPEN_PORT_RE.findall(text))
        for phase, pct in _PROGRESS_RE.findall(text):
            self.phase, self.percent = phase.strip(), float(pct)
        status = self.phase
        if self.percent is not None:
            status += f" {self.percent:.0f}%"
        if self.open_ports:
            status += f" · {self.open_ports} open port{'s' if self.open_ports != 1 else ''} found"
        if status == self.last:
            return None
        self.last = status
        return status


@dataclass(frozen=True)
class ScanProfile:
    name: str
    label: str
    description: str
    args: tuple[str, ...]
    port_args: tuple[str, ...]


PROFILES: dict[str, ScanProfile] = {
    "quick": ScanProfile(
        "quick",
        "Quick",
        "Top 100 TCP ports with service version detection.",
        ("-sV", "-T4", "--max-retries", "1"),
        ("--top-ports", "100"),
    ),
    "standard": ScanProfile(
        "standard",
        "Standard",
        "Top 1000 TCP ports, service versions and Nmap default scripts.",
        ("-sV", "-sC", "-T4", "--max-retries", "2"),
        ("--top-ports", "1000"),
    ),
    "full": ScanProfile(
        "full",
        "Full",
        "All 65535 TCP ports, service versions and Nmap default scripts. Slow.",
        ("-sV", "-sC", "-T4", "--max-retries", "2"),
        ("-p-",),
    ),
}


def validate_ports(ports: str) -> str:
    """Accept Nmap port lists such as ``22,80,8000-8100``; reject anything else."""
    text = ports.replace(" ", "")
    if not _PORTS_RE.match(text):
        raise ValidationError(
            f"'{ports}' is not a valid port list", hint="Use a form like 22,80,443 or 1-1024"
        )
    for part in text.split(","):
        bounds = [int(p) for p in part.split("-")]
        if any(not 1 <= b <= 65535 for b in bounds) or (len(bounds) == 2 and bounds[0] > bounds[1]):
            raise ValidationError(f"Port range '{part}' is outside 1-65535 or reversed")
    return text


def is_privileged() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


@dataclass(frozen=True)
class NmapInfo:
    available: bool
    path: str = ""
    version: str = ""
    detail: str = ""


def locate_nmap(configured: str) -> NmapInfo:
    path = shutil.which(configured)
    if path is None:
        return NmapInfo(False, detail=f"'{configured}' was not found on PATH")
    try:
        proc = subprocess.run(
            [path, "--version"], capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return NmapInfo(False, path=path, detail=f"Could not run {path}: {exc}")
    match = re.search(r"Nmap version (\S+)", proc.stdout)
    if proc.returncode != 0 or match is None:
        return NmapInfo(False, path=path, detail=f"{path} did not report an Nmap version")
    return NmapInfo(True, path=path, version=match.group(1))


def build_command(
    nmap_path: str,
    *,
    profile: ScanProfile,
    targets: Sequence[str],
    xml_path: Path,
    host_timeout_seconds: int,
    ports: str | None = None,
    os_detection: bool = False,
) -> list[str]:
    if not targets:
        raise ValidationError("No targets to scan")
    for target in targets:
        if target.startswith("-"):
            raise ValidationError("Targets cannot start with '-'")
    port_args: tuple[str, ...] = ("-p", validate_ports(ports)) if ports else profile.port_args
    cmd = [
        nmap_path,
        *profile.args,
        *port_args,
        "-Pn",
        "--open",
        "--reason",
        "--host-timeout",
        f"{int(host_timeout_seconds)}s",
        "--stats-every",
        "5s",
        "-v",
        "--no-stylesheet",
        "-oX",
        str(xml_path),
    ]
    if os_detection:
        cmd += ["-O", "--osscan-guess"]
    cmd += list(targets)
    return cmd


class RunStatus(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


@dataclass
class RunOutcome:
    status: RunStatus
    returncode: int | None
    duration_seconds: float
    stderr_tail: str = ""
    progress: list[str] = field(default_factory=list)


def _terminate_group(proc: subprocess.Popen[bytes], grace_seconds: float = 5.0) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        proc.wait(timeout=grace_seconds)


def run_nmap(
    cmd: list[str],
    *,
    workdir: Path,
    context: JobContext,
    timeout_seconds: float,
    poll_interval: float = 0.25,
    clock: Callable[[], float] = time.monotonic,
) -> RunOutcome:
    """Run Nmap until it exits, the job is cancelled or the timeout expires."""
    stdout_path = workdir / "nmap.stdout"
    stderr_path = workdir / "nmap.stderr"
    start = clock()
    try:
        with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                cwd=workdir,
                start_new_session=True,
            )
    except FileNotFoundError as exc:
        raise DependencyUnavailable(
            "Nmap is not installed or not on PATH",
            hint="Install it (sudo apt install nmap) or import saved XML instead",
        ) from exc

    status = RunStatus.COMPLETED
    tracker = ProgressTracker()
    progress_lines: list[str] = []
    read_offset = 0
    while True:
        returncode = proc.poll()
        # Report Nmap's own progress (phase, open ports, percentage).
        try:
            with stdout_path.open("rb") as out:
                out.seek(read_offset)
                chunk = out.read()
            # Only consume complete lines so a line split across reads is not lost.
            cut = chunk.rfind(b"\n") + 1
            read_offset += cut
            update = tracker.feed(chunk[:cut].decode("utf-8", "replace")) if cut else None
            if update:
                progress_lines.append(update)
                context.progress(update)
        except OSError:
            pass
        if returncode is not None:
            break
        if context.cancelled:
            status = RunStatus.CANCELLED
            _terminate_group(proc)
            break
        if clock() - start > timeout_seconds:
            status = RunStatus.TIMED_OUT
            _terminate_group(proc)
            break
        time.sleep(poll_interval)

    stderr_tail = ""
    with contextlib.suppress(OSError):
        stderr_tail = stderr_path.read_text(encoding="utf-8", errors="replace")[-2000:].strip()
    if status is RunStatus.COMPLETED and proc.returncode != 0:
        status = RunStatus.FAILED
    return RunOutcome(
        status=status,
        returncode=proc.returncode,
        duration_seconds=round(clock() - start, 2),
        stderr_tail=stderr_tail,
        progress=progress_lines,
    )
