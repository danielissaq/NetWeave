"""Cyan engine: authorized discovery and inventory.

Runs Nmap inside the assessment scope, keeps the raw XML as evidence (even
when the scan is cut short), parses it and stores hosts and services.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from netweave.core.config import Settings
from netweave.core.database import Database
from netweave.core.exceptions import DependencyUnavailable, MalformedScanError, ScanError
from netweave.core.jobs import JobContext
from netweave.core.logging import get_logger
from netweave.core.models import (
    Assessment,
    Evidence,
    EvidenceKind,
    Host,
    ScanObservation,
    Service,
    new_id,
    utcnow,
)
from netweave.core.security import Scope, private_temp_dir, system_resolver
from netweave.engines.cyan.parser import parse_nmap_xml
from netweave.engines.cyan.runner import (
    PROFILES,
    NmapInfo,
    RunStatus,
    build_command,
    is_privileged,
    locate_nmap,
    run_nmap,
)
from netweave.services.evidence import EvidenceStore

log = get_logger("cyan")


@dataclass
class IngestSummary:
    hosts: int = 0
    services: int = 0
    new_services: int = 0
    complete: bool = True
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "hosts": self.hosts,
            "services": self.services,
            "new_services": self.new_services,
            "complete": self.complete,
            "warnings": list(self.warnings),
        }


@dataclass
class ScanOutcome:
    run_status: RunStatus
    summary: IngestSummary
    evidence_id: str | None
    command: list[str]
    duration_seconds: float
    stderr_tail: str = ""


class CyanEngine:
    def __init__(self, settings: Settings, db: Database, evidence: EvidenceStore) -> None:
        self.settings = settings
        self.db = db
        self.evidence = evidence
        self.resolver = system_resolver

    def nmap_info(self) -> NmapInfo:
        return locate_nmap(self.settings.scan.nmap_path)

    def scope_for(self, assessment: Assessment) -> Scope:
        return Scope(assessment.scope, allow_public=self.settings.general.allow_public_targets)

    def validate_target(self, assessment: Assessment, target: str) -> tuple[str, ...]:
        resolved = self.scope_for(assessment).resolve(
            target, max_addresses=self.settings.scan.max_targets, resolver=self.resolver
        )
        return resolved.nmap_targets

    # -- live scan ------------------------------------------------------------

    def scan(
        self,
        ctx: JobContext,
        assessment: Assessment,
        *,
        target: str,
        profile: str,
        ports: str | None = None,
        os_detection: bool = False,
    ) -> ScanOutcome:
        if profile not in PROFILES:
            raise ScanError(f"Unknown scan profile '{profile}'")
        # Scope is checked again at run time, not only when the job was queued.
        targets = self.validate_target(assessment, target)
        info = self.nmap_info()
        if not info.available:
            raise DependencyUnavailable(
                f"Nmap is not available: {info.detail}",
                hint="Install Nmap (sudo apt install nmap) or import a saved Nmap XML file",
            )

        do_os = os_detection and is_privileged()
        if os_detection and not do_os:
            ctx.log(
                "OS detection needs root privileges and was skipped; "
                "the OS will be estimated from services instead",
                "warning",
            )

        with private_temp_dir(self.settings.tmp_dir) as workdir:
            xml_path = workdir / "scan.xml"
            cmd = build_command(
                info.path,
                profile=PROFILES[profile],
                targets=targets,
                xml_path=xml_path,
                host_timeout_seconds=self.settings.scan.timeout_seconds,
                ports=ports,
                os_detection=do_os,
            )
            ctx.log(f"Running: {' '.join(cmd[1:])}")
            log.info("nmap started", extra={"job_id": ctx.job_id, "targets": ",".join(targets)})
            outcome = run_nmap(
                cmd,
                workdir=workdir,
                context=ctx,
                timeout_seconds=self.settings.scan.timeout_seconds + 30,
            )
            ctx.log(f"Nmap finished: {outcome.status.value} in {outcome.duration_seconds:.1f}s")
            data = xml_path.read_bytes() if xml_path.exists() else b""

        evidence: Evidence | None = None
        summary = IngestSummary(complete=False)
        if data.strip():
            kind_note = (
                "" if outcome.status is RunStatus.COMPLETED else f" ({outcome.status.value})"
            )
            evidence = self.evidence.store(
                assessment_id=assessment.id,
                job_id=ctx.job_id,
                kind=EvidenceKind.NMAP_XML,
                data=data,
                media_type="application/xml",
                extension=".xml",
                description=f"Nmap {profile} scan of {target}{kind_note}",
            )
            try:
                observation = parse_nmap_xml(
                    data, max_script_chars=self.settings.limits.max_script_output_chars
                )
            except MalformedScanError as exc:
                if outcome.status is RunStatus.COMPLETED:
                    raise
                ctx.log(f"No usable partial results: {exc.message}", "warning")
            else:
                summary = self.ingest(assessment, observation, evidence)
                if outcome.status is not RunStatus.COMPLETED:
                    summary.complete = False
        if outcome.status is RunStatus.FAILED and summary.hosts == 0:
            raise ScanError(
                f"Nmap exited with code {outcome.returncode}: {outcome.stderr_tail or 'no output'}"
            )
        return ScanOutcome(
            run_status=outcome.status,
            summary=summary,
            evidence_id=evidence.id if evidence else None,
            command=cmd,
            duration_seconds=outcome.duration_seconds,
            stderr_tail=outcome.stderr_tail,
        )

    # -- offline import -------------------------------------------------------

    def import_evidence(
        self, ctx: JobContext, assessment: Assessment, evidence: Evidence
    ) -> IngestSummary:
        data = self.evidence.read_bytes(evidence)
        observation = parse_nmap_xml(
            data, max_script_chars=self.settings.limits.max_script_output_chars
        )
        scope = self.scope_for(assessment)
        in_scope = []
        for host in observation.hosts:
            if scope.contains_address(ipaddress.ip_address(host.address)):
                in_scope.append(host)
            else:
                ctx.log(f"Skipped {host.address}: outside the assessment scope", "warning")
        observation = observation.model_copy(update={"hosts": in_scope})
        ctx.raise_if_cancelled()
        return self.ingest(assessment, observation, evidence)

    # -- persistence ----------------------------------------------------------

    def ingest(
        self, assessment: Assessment, observation: ScanObservation, evidence: Evidence | None
    ) -> IngestSummary:
        summary = IngestSummary(complete=observation.complete, warnings=list(observation.warnings))
        now = utcnow()
        with self.db.transaction() as conn:
            for obs_host in observation.hosts:
                host_id = self.db.upsert_host(
                    conn,
                    Host(
                        id=new_id("hst"),
                        assessment_id=assessment.id,
                        address=obs_host.address,
                        hostname=obs_host.hostname,
                        state=obs_host.state,
                        os_name=obs_host.os_name,
                        os_family=obs_host.os_family,
                        os_accuracy=obs_host.os_accuracy,
                        os_source=obs_host.os_source,
                        scripts=obs_host.scripts,
                        first_seen=now,
                        last_seen=now,
                    ),
                )
                summary.hosts += 1
                for obs in obs_host.services:
                    new_service_id = new_id("svc")
                    stored_id = self.db.upsert_service(
                        conn,
                        Service(
                            id=new_service_id,
                            assessment_id=assessment.id,
                            host_id=host_id,
                            port=obs.port,
                            protocol=obs.protocol,
                            state=obs.state,
                            name=obs.name,
                            product=obs.product,
                            version=obs.version,
                            extrainfo=obs.extrainfo,
                            tunnel=obs.tunnel,
                            cpes=obs.cpes,
                            scripts=obs.scripts,
                            evidence_id=evidence.id if evidence else None,
                            first_seen=now,
                            last_seen=now,
                        ),
                    )
                    summary.services += 1
                    if stored_id == new_service_id:
                        summary.new_services += 1
        self.db.touch_assessment(assessment.id)
        return summary
