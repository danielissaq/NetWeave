"""Typed domain models shared by every engine.

These are the only representations of assessments, targets, services,
findings, evidence, jobs and AI reviews in NetWeave. Engines exchange these
objects; none of them defines its own variant.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def new_id(prefix: str) -> str:
    """Short, prefixed, random identifier such as ``fnd_3f9a2c1b7d4e``."""
    return f"{prefix}_{secrets.token_hex(6)}"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Basis(StrEnum):
    """How strongly a finding is grounded in evidence."""

    OBSERVED = "observed"  # directly visible in collected evidence
    INFERRED = "inferred"  # a risk that follows from observed facts
    HYPOTHESIS = "hypothesis"  # plausible but unverified; needs a manual check


class JobKind(StrEnum):
    SCAN = "scan"
    IMPORT = "import"
    ANALYZE = "analyze"
    AI_REVIEW = "ai_review"
    REPORT = "report"


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"

    @property
    def is_terminal(self) -> bool:
        return self not in {JobStatus.QUEUED, JobStatus.RUNNING}


class EvidenceKind(StrEnum):
    NMAP_XML = "nmap_xml"
    IMPORTED_XML = "imported_xml"
    AI_EXCHANGE = "ai_exchange"


class ReviewStatus(StrEnum):
    VALID = "valid"
    INVALID = "invalid"
    ERROR = "error"


class ReportFormat(StrEnum):
    JSON = "json"
    HTML = "html"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Assessment(_Model):
    id: str
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    scope: list[str] = Field(min_length=1)
    created_at: datetime
    updated_at: datetime


class Host(_Model):
    id: str
    assessment_id: str
    address: str
    hostname: str = ""
    state: str = "up"
    os_name: str = ""
    os_family: str = "Unknown"
    os_accuracy: int = Field(default=0, ge=0, le=100)
    os_source: str = "none"  # "nmap", "heuristic" or "none"
    scripts: dict[str, str] = Field(default_factory=dict)  # Nmap host scripts
    first_seen: datetime
    last_seen: datetime


class Service(_Model):
    id: str
    assessment_id: str
    host_id: str
    port: int = Field(ge=0, le=65_535)
    protocol: str = "tcp"
    state: str = "open"
    name: str = "unknown"
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    cpes: list[str] = Field(default_factory=list)
    scripts: dict[str, str] = Field(default_factory=dict)
    evidence_id: str | None = None
    first_seen: datetime
    last_seen: datetime

    @property
    def display_version(self) -> str:
        return " ".join(p for p in (self.product, self.version, self.extrainfo) if p)


class MitreReference(_Model):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.technique_id.replace(".", "/") + "/"


class Finding(_Model):
    id: str
    assessment_id: str
    host_id: str
    service_id: str | None = None
    rule_id: str
    fingerprint: str
    title: str
    severity: Severity
    confidence: int = Field(ge=0, le=100)
    basis: Basis
    summary: str
    rationale: str
    remediation: str
    verification: str
    false_positives: str
    mitre: list[MitreReference] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class Evidence(_Model):
    id: str
    assessment_id: str
    job_id: str | None = None
    kind: EvidenceKind
    filename: str
    media_type: str
    sha256: str
    size: int
    description: str = ""
    created_at: datetime


class Job(_Model):
    id: str
    assessment_id: str
    kind: JobKind
    status: JobStatus
    params: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] = Field(default_factory=dict)
    attempt: int = 0
    max_attempts: int = 1
    progress: str = ""
    error: str = ""
    cancel_requested: bool = False
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None

    @property
    def duration_seconds(self) -> float | None:
        if self.started_at is None:
            return None
        end = self.finished_at or utcnow()
        return max(0.0, (end - self.started_at).total_seconds())


class JobEvent(_Model):
    id: int
    job_id: str
    ts: datetime
    level: str
    message: str


class AIReview(_Model):
    id: str
    assessment_id: str
    job_id: str
    model: str
    model_family: str = ""
    model_digest: str = ""
    role: str = ""
    weight: int = 1
    status: ReviewStatus
    output: dict[str, Any] | None = None
    error: str = ""
    prompt_sha256: str = ""
    evidence_id: str | None = None
    latency_ms: int = 0
    created_at: datetime


class ReportRecord(_Model):
    id: str
    assessment_id: str
    job_id: str | None = None
    format: ReportFormat
    filename: str
    sha256: str
    size: int
    schema_version: str
    created_at: datetime


class ObservedService(_Model):
    """A service as reported by a scanner, before it is stored."""

    port: int = Field(ge=0, le=65_535)
    protocol: str = "tcp"
    state: str = "open"
    reason: str = ""
    name: str = "unknown"
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    ostype: str = ""
    tunnel: str = ""
    cpes: list[str] = Field(default_factory=list)
    scripts: dict[str, str] = Field(default_factory=dict)


class ObservedHost(_Model):
    address: str
    hostname: str = ""
    state: str = "up"
    os_name: str = ""
    os_family: str = "Unknown"
    os_accuracy: int = Field(default=0, ge=0, le=100)
    os_source: str = "none"
    scripts: dict[str, str] = Field(default_factory=dict)
    services: list[ObservedService] = Field(default_factory=list)


class ScanObservation(_Model):
    """Everything one Nmap XML document told us. Produced by the Cyan parser."""

    scanner: str = "nmap"
    scanner_version: str = ""
    args: str = ""
    started_at: datetime | None = None
    finished_at: datetime | None = None
    complete: bool = True
    hosts: list[ObservedHost] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class HealthStatus(StrEnum):
    OK = "ok"
    WARNING = "warning"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class HealthCheck(_Model):
    name: str
    engine: str
    status: HealthStatus
    detail: str
    hint: str = ""
