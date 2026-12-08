"""Command line interface.

Every command calls :class:`netweave.services.app.NetWeaveApp`, the same
service layer the dashboard uses. Terminology matches the dashboard views:
Assessments, Targets, Services, Findings, AI Council, Evidence, Reports and
Engine health.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

from netweave import __version__
from netweave.core.config import STARTER_CONFIG, Settings, default_config_path, load_settings
from netweave.core.exceptions import NetWeaveError
from netweave.core.logging import configure_logging
from netweave.core.models import HealthStatus, Job, JobStatus, Severity
from netweave.core.security import PRIVATE_FILE_MODE, ensure_private_dir, write_private_file
from netweave.engines.cyan import PROFILES

BANNER = r"""
 _   _      _ __        __
| \ | | ___| |\ \      / /__  __ ___   _____
|  \| |/ _ \ __\ \ /\ / / _ \/ _` \ \ / / _ \
| |\  |  __/ |_ \ V  V /  __/ (_| |\ V /  __/
|_| \_|\___|\__| \_/\_/ \___|\__,_| \_/ \___|
"""

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}
STATUS_STYLE = {
    JobStatus.SUCCEEDED: "green",
    JobStatus.PARTIAL: "yellow",
    JobStatus.FAILED: "red",
    JobStatus.CANCELLED: "yellow",
    JobStatus.INTERRUPTED: "yellow",
    JobStatus.RUNNING: "cyan",
    JobStatus.QUEUED: "cyan",
}
HEALTH_STYLE = {
    HealthStatus.OK: "green",
    HealthStatus.WARNING: "yellow",
    HealthStatus.UNAVAILABLE: "yellow",
    HealthStatus.ERROR: "red",
}

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)


def _app(settings: Settings) -> Any:
    from netweave.services.app import NetWeaveApp

    return NetWeaveApp(settings)


# -- helpers -----------------------------------------------------------------------


def _banner(subtitle: str) -> None:
    console.print(Text(BANNER, style="bold cyan"), end="")
    console.print(f"[cyan]v{__version__}[/cyan]  {subtitle}\n")


def _run_foreground(app: Any, job: Job) -> Job:
    """Run a created job in a worker thread; Ctrl+C cancels it and keeps partial results."""
    holder: dict[str, Any] = {}

    def target() -> None:
        try:
            holder["job"] = app.run_job(job.id)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the main thread
            holder["error"] = exc

    thread = threading.Thread(target=target, name="netweave-foreground", daemon=True)
    thread.start()
    last = ""
    cancelled = False
    with console.status(f"[cyan]{job.kind.value} job {job.id}[/cyan] running...") as status:
        while thread.is_alive():
            try:
                thread.join(timeout=0.5)
                current = app.db.get_job(job.id)
                if current.progress and current.progress != last:
                    last = current.progress
                    status.update(f"[cyan]{job.kind.value} {job.id}[/cyan] {last}")
            except KeyboardInterrupt:
                if cancelled:
                    continue
                cancelled = True
                status.update("[yellow]Cancelling; keeping any partial results...[/yellow]")
                app.cancel_job(job.id)
    if "error" in holder:
        raise holder["error"]
    finished: Job = holder["job"]
    for event in app.db.job_events(job.id):
        if event.level in {"warning", "error"}:
            style = "yellow" if event.level == "warning" else "red"
            console.print(f"[{style}]{event.level}:[/{style}] {event.message}")
    style = STATUS_STYLE.get(finished.status, "white")
    console.print(f"Job {finished.id}: [{style}]{finished.status.value}[/{style}]")
    if finished.error:
        console.print(f"[red]{finished.error}[/red]")
    return finished


def _job_exit(job: Job) -> int:
    return 0 if job.status in {JobStatus.SUCCEEDED, JobStatus.PARTIAL} else 1


def _severity(value: str) -> Severity:
    try:
        return Severity(value.lower())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"choose from {', '.join(s.value for s in Severity)}"
        ) from exc


# -- commands ----------------------------------------------------------------------


def cmd_init(args: argparse.Namespace, settings: Settings) -> int:
    path = Path(args.config) if args.config else default_config_path()
    if path.exists():
        console.print(f"Config file already exists: {path}")
    else:
        ensure_private_dir(path.parent)
        write_private_file(path, STARTER_CONFIG.encode())
        console.print(f"[green]Wrote starter config[/green] {path}")
    app = _app(settings)
    try:
        console.print(f"[green]Database ready[/green] {settings.database_path}")
    finally:
        app.close()
    console.print("Next: [cyan]netweave doctor[/cyan] to check Nmap and Ollama.")
    return 0


def cmd_doctor(args: argparse.Namespace, settings: Settings) -> int:
    _banner("Engine health")
    app = _app(settings)
    try:
        checks = app.health()
    finally:
        app.close()
    table = Table(show_header=True, header_style="bold")
    for col in ("Engine", "Check", "Status", "Detail"):
        table.add_column(col)
    worst = 0
    for check in checks:
        style = HEALTH_STYLE[check.status]
        detail = check.detail + (f"\n[dim]{check.hint}[/dim]" if check.hint else "")
        table.add_row(check.engine, check.name, f"[{style}]{check.status.value}[/{style}]", detail)
        if check.status is HealthStatus.ERROR:
            worst = 1
    console.print(table)
    console.print(f"Config: {settings.source}")
    return worst


def cmd_assessment_create(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        assessment = app.create_assessment(args.name, args.scope, args.description or "")
    finally:
        app.close()
    console.print(f"[green]Created assessment[/green] {assessment.name} ({assessment.id})")
    console.print(f"Authorized scope: {', '.join(assessment.scope)}")
    return 0


def cmd_assessment_list(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        assessments = app.db.list_assessments()
        rows = [(a, app.db.counts(a.id)) for a in assessments]
    finally:
        app.close()
    if not rows:
        console.print("No assessments yet. Create one with:")
        console.print('  netweave assessment create "My CTF box" --scope 10.10.11.0/24')
        return 0
    table = Table()
    for col in ("Id", "Name", "Scope", "Targets", "Services", "Findings", "Updated"):
        table.add_column(col)
    for a, c in rows:
        table.add_row(
            a.id,
            a.name,
            ", ".join(a.scope),
            str(c["hosts"]),
            str(c["services"]),
            str(c["findings"]),
            a.updated_at.strftime("%Y-%m-%d %H:%M"),
        )
    console.print(table)
    return 0


def cmd_scan(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        job = app.start_scan(
            args.assessment,
            args.target,
            profile=args.profile,
            ports=args.ports,
            os_detection=True if args.os_detection else None,
            run=False,
        )
        console.print(
            f"Scanning [bold]{args.target}[/bold] "
            f"({', '.join(job.params['resolved'])}) with the {job.params['profile']} profile. "
            "Press Ctrl+C to stop and keep partial results."
        )
        job = _run_foreground(app, job)
        if job.result:
            console.print(
                f"Targets: {job.result.get('hosts', 0)}  "
                f"Services: {job.result.get('services', 0)}  "
                f"Findings: {job.result.get('analysis', {}).get('findings', 0)}"
            )
            console.print(f"Next: netweave findings {args.assessment!r}")
        return _job_exit(job)
    finally:
        app.close()


def cmd_import(args: argparse.Namespace, settings: Settings) -> int:
    path = Path(args.file)
    if not path.is_file():
        err_console.print(f"[red]Error:[/red] {path} is not a file")
        return 2
    if path.stat().st_size > settings.limits.max_import_bytes:
        err_console.print(
            f"[red]Error:[/red] {path} is larger than limits.max_import_bytes "
            f"({settings.limits.max_import_bytes} bytes)"
        )
        return 2
    app = _app(settings)
    try:
        job = app.import_scan(args.assessment, path.read_bytes(), path.name, run=False)
        job = _run_foreground(app, job)
        if job.result:
            console.print(
                f"Targets: {job.result.get('hosts', 0)}  "
                f"Services: {job.result.get('services', 0)}  "
                f"Findings: {job.result.get('analysis', {}).get('findings', 0)}"
            )
        return _job_exit(job)
    finally:
        app.close()


def cmd_analyze(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        job = _run_foreground(app, app.start_analysis(args.assessment, run=False))
        return _job_exit(job)
    finally:
        app.close()


def cmd_targets(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        assessment = app.assessment(args.assessment)
        hosts = app.db.list_hosts(assessment.id)
        services = app.db.list_services(assessment.id)
    finally:
        app.close()
    if not hosts:
        console.print("No targets yet. Run a scan or import Nmap XML.")
        return 0
    for host in hosts:
        os_text = host.os_family
        if host.os_source == "nmap":
            os_text += f" ({host.os_name}, {host.os_accuracy}%)"
        elif host.os_source == "heuristic":
            os_text += f" (estimated, {host.os_accuracy}%)"
        console.print(
            f"[bold cyan]{host.address}[/bold cyan] {host.hostname}  [dim]{os_text}[/dim]"
        )
        table = Table(show_edge=False)
        for col in ("Port", "Service", "Version", "TLS"):
            table.add_column(col)
        for svc in (s for s in services if s.host_id == host.id):
            table.add_row(
                f"{svc.port}/{svc.protocol}",
                svc.name,
                svc.display_version,
                "yes" if svc.tunnel == "ssl" else "",
            )
        console.print(table)
    return 0


def cmd_findings(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        assessment = app.assessment(args.assessment)
        findings = app.db.list_findings(assessment.id, min_severity=args.min_severity)
        hosts = {h.id: h for h in app.db.list_hosts(assessment.id)}
    finally:
        app.close()
    if args.json:
        print(json.dumps([f.model_dump(mode="json") for f in findings], indent=2))
        return 0
    if not findings:
        console.print(
            "No findings. Run a scan or import first; no findings is not proof of safety."
        )
        return 0
    table = Table()
    table.add_column("Severity", no_wrap=True)
    table.add_column("Finding", ratio=1, min_width=30)
    table.add_column("Target", no_wrap=True)
    table.add_column("Basis", no_wrap=True)
    table.add_column("Conf.", no_wrap=True, justify="right")
    for f in findings:
        style = SEVERITY_STYLE[f.severity]
        host = hosts.get(f.host_id)
        table.add_row(
            Text(f.severity.value.upper(), style=style),
            f"{f.title}\n[dim]{f.summary}[/dim]",
            host.address if host else "",
            f.basis.value,
            f"{f.confidence}%",
        )
    console.print(table)
    return 0


def cmd_models(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        status = app.gold.status()
    finally:
        app.close()
    if not status.reachable:
        console.print(f"[yellow]{status.detail}[/yellow]")
        console.print("The rest of NetWeave works without Ollama.")
        return 3
    console.print(f"Ollama {status.version} at {settings.ai.ollama_url}")
    table = Table()
    for col in ("Council role", "Model", "Weight", "Installed"):
        table.add_column(col)
    for member, ok in status.council:
        table.add_row(
            member.role,
            member.model,
            str(member.weight),
            "[green]yes[/green]" if ok else "[yellow]no[/yellow]",
        )
    console.print(table)
    if status.models:
        console.print(
            "Installed models: " + ", ".join(f"{m.name} ({m.family})" for m in status.models)
        )
    return 0


def cmd_council(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        job = _run_foreground(app, app.start_ai_review(args.assessment, args.model, run=False))
        reviews = [r for r in app.db.list_reviews(job.assessment_id) if r.job_id == job.id]
        for review in reviews:
            console.print(
                f"\n[bold magenta]{review.model}[/bold magenta] "
                f"({review.role}): {review.status.value}"
            )
            if review.output:
                console.print(review.output.get("summary", ""))
                for hyp in review.output.get("hypotheses", []):
                    console.print(f"  [magenta]Hypothesis:[/magenta] {hyp['title']}")
            elif review.error:
                console.print(f"[yellow]{review.error}[/yellow]")
        console.print("\n[dim]AI generated content. Verify before acting on it.[/dim]")
        return _job_exit(job)
    finally:
        app.close()


def cmd_report(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        job = _run_foreground(
            app,
            app.start_report(args.assessment, args.format, include_ai=not args.no_ai, run=False),
        )
        if job.status is not JobStatus.SUCCEEDED:
            return 1
        record = app.db.get_report(job.result["report_id"])
        source = app.reports.path_for(record)
        if args.output:
            out = Path(args.output)
            if out.is_dir():
                out = out / f"netweave-{record.assessment_id}-{record.id}.{record.format.value}"
            shutil.copyfile(source, out)
            out.chmod(PRIVATE_FILE_MODE)
            console.print(f"[green]Report written[/green] {out}")
        else:
            console.print(f"[green]Report written[/green] {source}")
        console.print(f"SHA 256 {record.sha256}")
        return 0
    finally:
        app.close()


def cmd_jobs(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        assessment_id = app.assessment(args.assessment).id if args.assessment else None
        jobs = app.db.list_jobs(assessment_id=assessment_id, limit=args.limit)
    finally:
        app.close()
    if not jobs:
        console.print("No jobs yet.")
        return 0
    table = Table()
    for col in ("Id", "Kind", "Status", "Created", "Duration", "Detail"):
        table.add_column(col)
    for job in jobs:
        style = STATUS_STYLE.get(job.status, "white")
        duration = job.duration_seconds
        table.add_row(
            job.id,
            job.kind.value,
            f"[{style}]{job.status.value}[/{style}]",
            job.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            f"{duration:.1f}s" if duration is not None else "",
            job.error or job.progress or json.dumps(job.params, sort_keys=True)[:60],
        )
    console.print(table)
    return 0


def cmd_job_cancel(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        job = app.cancel_job(args.job_id)
    finally:
        app.close()
    console.print(f"Job {job.id}: {job.status.value} (cancellation requested)")
    return 0


def cmd_evidence(args: argparse.Namespace, settings: Settings) -> int:
    app = _app(settings)
    try:
        assessment = app.assessment(args.assessment)
        items = [(e, app.evidence.verify(e)) for e in app.db.list_evidence(assessment.id)]
    finally:
        app.close()
    if not items:
        console.print("No evidence yet.")
        return 0
    table = Table()
    for col in ("Id", "Kind", "Description", "Bytes", "SHA 256", "Integrity"):
        table.add_column(col)
    for e, ok in items:
        table.add_row(
            e.id,
            e.kind.value,
            e.description,
            str(e.size),
            e.sha256[:16],
            "[green]ok[/green]" if ok else "[red]changed or missing[/red]",
        )
    console.print(table)
    return 0


def cmd_schema(args: argparse.Namespace, settings: Settings) -> int:
    from netweave.services.reporting import report_json_schema

    print(json.dumps(report_json_schema(), indent=2, sort_keys=True))
    return 0


def cmd_dashboard(args: argparse.Namespace, settings: Settings) -> int:
    import uvicorn

    from netweave.web.app import create_app

    overrides: dict[str, Any] = {}
    if args.host:
        overrides["host"] = args.host
    if args.port:
        overrides["port"] = args.port
    if overrides:
        settings = load_settings(
            Path(args.config) if args.config else None,
            overrides={"dashboard": overrides, **_cli_overrides(args)},
        )
    _banner("Dashboard")
    app = create_app(settings)
    host = settings.dashboard.host
    shown = f"[{host}]" if ":" in host else host
    console.print(
        f"Open [bold cyan]http://{shown}:{settings.dashboard.port}/[/bold cyan]  (Ctrl+C to stop)"
    )
    if settings.dashboard.allow_remote:
        console.print(
            "[bold yellow]Warning:[/bold yellow] the dashboard is reachable from the network."
        )
    uvicorn.run(
        app, host=host, port=settings.dashboard.port, log_level="warning", server_header=False
    )
    return 0


# -- parser ------------------------------------------------------------------------


def _cli_overrides(args: argparse.Namespace) -> dict[str, Any]:
    if getattr(args, "data_dir", None):
        return {"general": {"data_dir": args.data_dir}}
    return {}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netweave",
        description="NetWeave: local first CTF reconnaissance, assessment and reporting.",
        epilog="Only scan systems you are authorized to test. Docs: README.md",
    )
    parser.add_argument("--version", action="version", version=f"NetWeave {__version__}")
    parser.add_argument(
        "--config", help="path to config.toml (default ~/.config/netweave/config.toml)"
    )
    parser.add_argument("--data-dir", help="override general.data_dir")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def add(
        name: str, func: Callable[[argparse.Namespace, Settings], int], help_text: str, **kw: Any
    ) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text, description=help_text, **kw)
        p.set_defaults(func=func)
        return p

    add("init", cmd_init, "create the data directory, database and a starter config file")
    add(
        "doctor",
        cmd_doctor,
        "show engine health: database, Nmap, privileges, Ollama",
        aliases=["health"],
    )

    p_assess = sub.add_parser("assessment", help="create and list assessments")
    a_sub = p_assess.add_subparsers(dest="assessment_command", metavar="ACTION", required=True)
    p_create = a_sub.add_parser("create", help="create an assessment with an authorized scope")
    p_create.add_argument("name")
    p_create.add_argument(
        "--scope",
        action="append",
        required=True,
        help="authorized IP or CIDR; repeat for several (for example --scope 10.10.11.0/24)",
    )
    p_create.add_argument("--description", default="")
    p_create.set_defaults(func=cmd_assessment_create)
    p_list = a_sub.add_parser("list", help="list assessments")
    p_list.set_defaults(func=cmd_assessment_list)

    p_scan = add(
        "scan",
        cmd_scan,
        "scan a target inside an assessment's scope (Ctrl+C keeps partial results)",
    )
    p_scan.add_argument("assessment", help="assessment id or name")
    p_scan.add_argument("target", help="IP, CIDR or hostname inside the authorized scope")
    p_scan.add_argument(
        "--profile", choices=sorted(PROFILES), help="scan profile (default from config)"
    )
    p_scan.add_argument("--ports", help="explicit port list, for example 22,80,8000-8100")
    p_scan.add_argument(
        "--os-detection", action="store_true", help="Nmap OS fingerprinting (needs root)"
    )

    p_import = add("import", cmd_import, "import a saved Nmap XML file for offline analysis")
    p_import.add_argument("assessment", help="assessment id or name")
    p_import.add_argument("file", help="Nmap XML produced with -oX")

    p_an = add("analyze", cmd_analyze, "re-run the Purple assessment rules on collected evidence")
    p_an.add_argument("assessment")

    p_targets = add("targets", cmd_targets, "show discovered targets and services")
    p_targets.add_argument("assessment")

    p_find = add("findings", cmd_findings, "show security findings")
    p_find.add_argument("assessment")
    p_find.add_argument(
        "--min-severity", type=_severity, help="info, low, medium, high or critical"
    )
    p_find.add_argument("--json", action="store_true", help="print JSON")

    add("models", cmd_models, "show Ollama models and council availability")

    p_council = add("council", cmd_council, "ask the local AI council to review an assessment")
    p_council.add_argument("assessment")
    p_council.add_argument(
        "--model", action="append", help="model to ask (repeatable); default: installed council"
    )

    p_report = add("report", cmd_report, "generate a JSON or HTML report")
    p_report.add_argument("assessment")
    p_report.add_argument("--format", choices=["json", "html"], default="html")
    p_report.add_argument("--output", "-o", help="file or directory to copy the report to")
    p_report.add_argument("--no-ai", action="store_true", help="leave AI council content out")

    p_jobs = add("jobs", cmd_jobs, "list jobs and their status")
    p_jobs.add_argument("assessment", nargs="?")
    p_jobs.add_argument("--limit", type=int, default=30)

    p_cancel = add("cancel", cmd_job_cancel, "cancel a queued or running job")
    p_cancel.add_argument("job_id")

    p_ev = add("evidence", cmd_evidence, "list evidence and verify its integrity")
    p_ev.add_argument("assessment")

    add("schema", cmd_schema, "print the JSON Schema of the report format")

    p_dash = add("dashboard", cmd_dashboard, "start the local dashboard")
    p_dash.add_argument("--host", help="bind address (default 127.0.0.1)")
    p_dash.add_argument("--port", type=int, help="port (default 8765)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        settings = load_settings(
            Path(args.config) if args.config else None, overrides=_cli_overrides(args)
        )
        configure_logging(settings)
        return int(args.func(args, settings))
    except NetWeaveError as exc:
        err_console.print(f"[red]Error:[/red] {exc.message}")
        if exc.hint:
            err_console.print(f"[dim]Hint: {exc.hint}[/dim]")
        return exc.exit_code
    except KeyboardInterrupt:
        err_console.print("[yellow]Interrupted[/yellow]")
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
