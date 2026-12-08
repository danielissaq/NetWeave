"""Application service layer.

``NetWeaveApp`` wires the core and the four engines together and exposes the
use cases. The CLI and the web server both call these methods, so there is
exactly one implementation of every action.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from netweave import __version__
from netweave.core.config import Settings
from netweave.core.database import SCHEMA_VERSION, Database
from netweave.core.exceptions import NetWeaveError, ResourceLimitExceeded, ValidationError
from netweave.core.jobs import JobContext
from netweave.core.models import (
    AIReview,
    Assessment,
    EvidenceKind,
    HealthCheck,
    HealthStatus,
    Job,
    JobKind,
    JobStatus,
    ReportFormat,
    new_id,
    utcnow,
)
from netweave.core.security import ensure_private_dir, normalize_scope
from netweave.engines.cyan import PROFILES, CyanEngine
from netweave.engines.cyan.runner import RunStatus, is_privileged, validate_ports
from netweave.engines.gold import GoldEngine
from netweave.engines.gold.engine import ClientFactory, default_client_factory
from netweave.engines.green import HandlerResult, Orchestrator
from netweave.engines.purple import RULES, PurpleEngine
from netweave.services.evidence import EvidenceStore
from netweave.services.reporting import ReportGenerator


class NetWeaveApp:
    def __init__(
        self,
        settings: Settings,
        *,
        client_factory: ClientFactory = default_client_factory,
    ) -> None:
        self.settings = settings
        for directory in (
            settings.data_dir,
            settings.evidence_dir,
            settings.reports_dir,
            settings.tmp_dir,
        ):
            ensure_private_dir(directory)
        self.db = Database(settings.database_path)
        self.db.initialize()
        self.evidence = EvidenceStore(settings.evidence_dir, self.db)
        self.cyan = CyanEngine(settings, self.db, self.evidence)
        self.purple = PurpleEngine(self.db)
        self.gold = GoldEngine(settings, self.db, self.evidence, client_factory=client_factory)
        self.reports = ReportGenerator(self.db, settings.reports_dir)
        self.orchestrator = Orchestrator(
            self.db,
            settings,
            {
                JobKind.SCAN: self._handle_scan,
                JobKind.IMPORT: self._handle_import,
                JobKind.ANALYZE: self._handle_analyze,
                JobKind.AI_REVIEW: self._handle_ai_review,
                JobKind.REPORT: self._handle_report,
            },
        )
        self.recovered_jobs = self.orchestrator.recover()

    def close(self) -> None:
        self.orchestrator.shutdown()

    # -- assessments ------------------------------------------------------------

    def create_assessment(
        self, name: str, scope: Sequence[str], description: str = ""
    ) -> Assessment:
        name = name.strip()
        if not name:
            raise ValidationError("The assessment needs a name")
        if len(name) > 120:
            raise ValidationError("The assessment name is longer than 120 characters")
        normalized = normalize_scope(scope, allow_public=self.settings.general.allow_public_targets)
        now = utcnow()
        assessment = Assessment(
            id=new_id("asm"),
            name=name,
            description=description.strip()[:2000],
            scope=normalized,
            created_at=now,
            updated_at=now,
        )
        self.db.insert_assessment(assessment)
        return assessment

    def assessment(self, ref: str) -> Assessment:
        return self.db.get_assessment(ref.strip())

    # -- job submission ---------------------------------------------------------

    def _queue(
        self, assessment: Assessment, kind: JobKind, params: dict[str, Any], run: bool
    ) -> Job:
        if run:
            return self.orchestrator.submit(assessment.id, kind, params)
        return self.orchestrator.create(assessment.id, kind, params)

    def start_scan(
        self,
        assessment_ref: str,
        target: str,
        *,
        profile: str | None = None,
        ports: str | None = None,
        os_detection: bool | None = None,
        run: bool = True,
    ) -> Job:
        """Queue a scan. ``run=False`` only creates it (the CLI runs it in the foreground)."""
        assessment = self.assessment(assessment_ref)
        profile = profile or self.settings.scan.default_profile
        if profile not in PROFILES:
            raise ValidationError(
                f"Unknown profile '{profile}'", hint=f"Choose one of: {', '.join(PROFILES)}"
            )
        ports = validate_ports(ports) if ports else None
        # Fail fast with a clear message; the job checks scope again when it runs.
        nmap_targets = self.cyan.validate_target(assessment, target)
        return self._queue(
            assessment,
            JobKind.SCAN,
            {
                "target": target.strip(),
                "resolved": list(nmap_targets),
                "profile": profile,
                "ports": ports,
                "os_detection": self.settings.scan.os_detection
                if os_detection is None
                else os_detection,
            },
            run,
        )

    def import_scan(
        self, assessment_ref: str, data: bytes, filename: str = "scan.xml", *, run: bool = True
    ) -> Job:
        assessment = self.assessment(assessment_ref)
        limit = self.settings.limits.max_import_bytes
        if len(data) > limit:
            raise ResourceLimitExceeded(
                f"The file is {len(data)} bytes; the import limit is {limit} bytes",
                hint="Raise limits.max_import_bytes if this is expected",
            )
        if b"<nmaprun" not in data[:65536]:
            raise ValidationError(
                f"'{filename}' does not look like Nmap XML",
                hint="Export scans with 'nmap -oX file.xml'",
            )
        evidence = self.evidence.store(
            assessment_id=assessment.id,
            kind=EvidenceKind.IMPORTED_XML,
            data=data,
            media_type="application/xml",
            extension=".xml",
            description=f"Imported {Path(filename).name[:120]}",
        )
        return self._queue(assessment, JobKind.IMPORT, {"evidence_id": evidence.id}, run)

    def start_analysis(self, assessment_ref: str, *, run: bool = True) -> Job:
        assessment = self.assessment(assessment_ref)
        return self._queue(assessment, JobKind.ANALYZE, {}, run)

    def start_ai_review(
        self, assessment_ref: str, models: Sequence[str] | None = None, *, run: bool = True
    ) -> Job:
        assessment = self.assessment(assessment_ref)
        if not self.settings.ai.enabled:
            raise ValidationError(
                "The AI council is disabled", hint="Set ai.enabled = true in the config file"
            )
        cleaned = [m.strip() for m in (models or []) if m.strip()]
        return self._queue(assessment, JobKind.AI_REVIEW, {"models": cleaned}, run)

    def start_report(
        self, assessment_ref: str, fmt: str, *, include_ai: bool = True, run: bool = True
    ) -> Job:
        assessment = self.assessment(assessment_ref)
        try:
            report_format = ReportFormat(fmt.lower())
        except ValueError as exc:
            raise ValidationError(
                f"Unknown report format '{fmt}'", hint="Use json or html"
            ) from exc
        return self._queue(
            assessment,
            JobKind.REPORT,
            {"format": report_format.value, "include_ai": include_ai},
            run,
        )

    def cancel_job(self, job_id: str) -> Job:
        return self.orchestrator.cancel(job_id)

    def run_job(self, job_id: str) -> Job:
        """Run a created job in the current thread (CLI foreground mode)."""
        return self.orchestrator.execute(job_id)

    # -- job handlers (called by the orchestrator) --------------------------------

    def _handle_scan(self, ctx: JobContext, job: Job) -> HandlerResult:
        assessment = self.db.get_assessment(job.assessment_id)
        outcome = self.cyan.scan(
            ctx,
            assessment,
            target=job.params["target"],
            profile=job.params["profile"],
            ports=job.params.get("ports"),
            os_detection=bool(job.params.get("os_detection")),
        )
        summary = outcome.summary
        result: dict[str, Any] = {
            **summary.as_dict(),
            "run_status": outcome.run_status.value,
            "evidence_id": outcome.evidence_id,
            "duration_seconds": outcome.duration_seconds,
        }
        if summary.hosts:
            ctx.progress("Assessing findings")
            result["analysis"] = self.purple.analyze(assessment.id)
        if outcome.run_status is RunStatus.CANCELLED:
            ctx.log(
                f"Cancelled; kept {summary.hosts} host(s) recovered from partial output", "warning"
            )
            return HandlerResult(JobStatus.CANCELLED, result)
        if outcome.run_status is RunStatus.TIMED_OUT:
            if summary.hosts == 0:
                raise NetWeaveError(
                    "The scan timed out before any host finished",
                    hint="Use a smaller port range or raise scan.timeout_seconds",
                )
            return HandlerResult(JobStatus.PARTIAL, result, "Scan timed out; partial results kept")
        if not summary.complete:
            return HandlerResult(JobStatus.PARTIAL, result, "Scan output was incomplete")
        message = f"Found {summary.hosts} host(s) and {summary.services} service(s)"
        if summary.hosts == 0:
            message = "Nmap finished but reported no hosts with open ports"
        return HandlerResult(JobStatus.SUCCEEDED, result, message)

    def _handle_import(self, ctx: JobContext, job: Job) -> HandlerResult:
        assessment = self.db.get_assessment(job.assessment_id)
        evidence = self.db.get_evidence(job.params["evidence_id"])
        summary = self.cyan.import_evidence(ctx, assessment, evidence)
        result: dict[str, Any] = {**summary.as_dict(), "evidence_id": evidence.id}
        result["analysis"] = self.purple.analyze(assessment.id)
        message = f"Imported {summary.hosts} host(s) and {summary.services} service(s)"
        if not summary.complete:
            return HandlerResult(JobStatus.PARTIAL, result, message + " from incomplete XML")
        return HandlerResult(JobStatus.SUCCEEDED, result, message)

    def _handle_analyze(self, ctx: JobContext, job: Job) -> HandlerResult:
        result = self.purple.analyze(job.assessment_id)
        return HandlerResult(JobStatus.SUCCEEDED, result, f"{result['findings']} finding(s)")

    def _handle_ai_review(self, ctx: JobContext, job: Job) -> HandlerResult:
        assessment = self.db.get_assessment(job.assessment_id)
        result = self.gold.review(ctx, assessment, job.params.get("models") or None)
        if result["valid"] == 0:
            raise NetWeaveError(
                "No model produced a valid review",
                hint="Open the AI Council view for each model's error",
            )
        if result["invalid"] or result["errors"]:
            return HandlerResult(JobStatus.PARTIAL, result, "Some models were rejected")
        return HandlerResult(JobStatus.SUCCEEDED, result, f"{result['valid']} valid review(s)")

    def _handle_report(self, ctx: JobContext, job: Job) -> HandlerResult:
        assessment = self.db.get_assessment(job.assessment_id)
        record = self.reports.generate(
            assessment,
            ReportFormat(job.params["format"]),
            include_ai=bool(job.params.get("include_ai", True)),
            job_id=job.id,
        )
        return HandlerResult(
            JobStatus.SUCCEEDED,
            {"report_id": record.id, "format": record.format.value, "sha256": record.sha256},
            f"Report {record.id} written",
        )

    # -- queries ------------------------------------------------------------------

    def latest_reviews(self, assessment_id: str) -> list[AIReview]:
        """Reviews from the most recent council job of an assessment."""
        reviews = self.db.list_reviews(assessment_id)
        if not reviews:
            return []
        latest_job = reviews[0].job_id
        return [r for r in reviews if r.job_id == latest_job]

    def health(self) -> list[HealthCheck]:
        checks: list[HealthCheck] = []
        try:
            version = self.db.schema_version()
            checks.append(
                HealthCheck(
                    name="Database",
                    engine="Core",
                    status=HealthStatus.OK if version == SCHEMA_VERSION else HealthStatus.ERROR,
                    detail=f"SQLite schema v{version} at {self.settings.database_path}",
                )
            )
        except NetWeaveError as exc:
            checks.append(
                HealthCheck(
                    name="Database", engine="Core", status=HealthStatus.ERROR, detail=exc.message
                )
            )
        writable = os.access(self.settings.data_dir, os.W_OK)
        checks.append(
            HealthCheck(
                name="Data directory",
                engine="Core",
                status=HealthStatus.OK if writable else HealthStatus.ERROR,
                detail=f"{self.settings.data_dir} ({'writable' if writable else 'not writable'})",
            )
        )
        nmap = self.cyan.nmap_info()
        checks.append(
            HealthCheck(
                name="Nmap",
                engine="Cyan",
                status=HealthStatus.OK if nmap.available else HealthStatus.UNAVAILABLE,
                detail=f"Nmap {nmap.version} at {nmap.path}" if nmap.available else nmap.detail,
                hint=""
                if nmap.available
                else "Install Nmap (sudo apt install nmap). Importing saved XML still works.",
            )
        )
        privileged = is_privileged()
        checks.append(
            HealthCheck(
                name="OS detection privileges",
                engine="Cyan",
                status=HealthStatus.OK if privileged else HealthStatus.WARNING,
                detail="Running as root: Nmap OS fingerprinting is available"
                if privileged
                else "Not running as root: OS is estimated from services instead of fingerprinted",
                hint=""
                if privileged
                else "Run as root only if you need fingerprinting "
                "(sudo netweave scan ... --os-detection)",
            )
        )
        gold = self.gold.status()
        if not gold.enabled:
            checks.append(
                HealthCheck(
                    name="Ollama", engine="Gold", status=HealthStatus.WARNING, detail=gold.detail
                )
            )
        elif not gold.reachable:
            checks.append(
                HealthCheck(
                    name="Ollama",
                    engine="Gold",
                    status=HealthStatus.UNAVAILABLE,
                    detail=gold.detail,
                    hint="Everything except the AI Council works without Ollama. "
                    "Start it with 'ollama serve'.",
                )
            )
        else:
            checks.append(
                HealthCheck(
                    name="Ollama",
                    engine="Gold",
                    status=HealthStatus.OK,
                    detail=f"Ollama {gold.version} at {self.settings.ai.ollama_url}, "
                    f"{len(gold.models)} model(s) installed",
                )
            )
            installed = gold.available_members
            missing = [m.model for m, ok in gold.council if not ok]
            checks.append(
                HealthCheck(
                    name="Council models",
                    engine="Gold",
                    status=HealthStatus.OK if installed else HealthStatus.WARNING,
                    detail=f"{len(installed)} of {len(gold.council)} configured council "
                    "models installed",
                    hint=""
                    if not missing
                    else "Install with: " + "; ".join(f"ollama pull {m}" for m in missing),
                )
            )
        active = self.db.count_jobs([JobStatus.RUNNING])
        queued = self.db.count_jobs([JobStatus.QUEUED])
        checks.append(
            HealthCheck(
                name="Job workers",
                engine="Green",
                status=HealthStatus.OK,
                detail=f"{active} running, {queued} queued, "
                f"{self.settings.jobs.max_concurrent} worker(s)",
            )
        )
        checks.append(
            HealthCheck(
                name="Assessment rules",
                engine="Purple",
                status=HealthStatus.OK,
                detail=f"{len(RULES)} rules loaded",
            )
        )
        return checks

    def version_info(self) -> dict[str, Any]:
        return {"netweave": __version__, "schema": SCHEMA_VERSION}
