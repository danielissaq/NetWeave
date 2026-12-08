"""SQLite persistence with versioned migrations.

One short lived connection per operation keeps the layer thread safe (jobs run
in worker threads). WAL mode and a busy timeout let readers and one writer
proceed together. ``PRAGMA user_version`` stores the schema version.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from netweave.core.exceptions import DatabaseError, NotFoundError, TransientError, ValidationError
from netweave.core.models import (
    AIReview,
    Assessment,
    Evidence,
    Finding,
    Host,
    Job,
    JobEvent,
    JobKind,
    JobStatus,
    ReportRecord,
    Service,
    Severity,
    utcnow,
)
from netweave.core.security import PRIVATE_FILE_MODE, ensure_private_dir

MIGRATIONS: list[tuple[int, str]] = [
    (
        1,
        """
        CREATE TABLE assessments (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            scope TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE jobs (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            params TEXT NOT NULL DEFAULT '{}',
            result TEXT NOT NULL DEFAULT '{}',
            attempt INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 1,
            progress TEXT NOT NULL DEFAULT '',
            error TEXT NOT NULL DEFAULT '',
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        );
        CREATE INDEX ix_jobs_assessment ON jobs(assessment_id, created_at);
        CREATE INDEX ix_jobs_status ON jobs(status);
        CREATE TABLE job_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            ts TEXT NOT NULL,
            level TEXT NOT NULL,
            message TEXT NOT NULL
        );
        CREATE INDEX ix_job_events_job ON job_events(job_id, id);
        CREATE TABLE evidence (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            job_id TEXT REFERENCES jobs(id) ON DELETE SET NULL,
            kind TEXT NOT NULL,
            filename TEXT NOT NULL,
            media_type TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX ix_evidence_assessment ON evidence(assessment_id, created_at);
        CREATE TABLE hosts (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            address TEXT NOT NULL,
            hostname TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL DEFAULT 'up',
            os_name TEXT NOT NULL DEFAULT '',
            os_family TEXT NOT NULL DEFAULT 'Unknown',
            os_accuracy INTEGER NOT NULL DEFAULT 0,
            os_source TEXT NOT NULL DEFAULT 'none',
            scripts TEXT NOT NULL DEFAULT '{}',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE (assessment_id, address)
        );
        CREATE TABLE services (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            state TEXT NOT NULL,
            name TEXT NOT NULL,
            product TEXT NOT NULL DEFAULT '',
            version TEXT NOT NULL DEFAULT '',
            extrainfo TEXT NOT NULL DEFAULT '',
            tunnel TEXT NOT NULL DEFAULT '',
            cpes TEXT NOT NULL DEFAULT '[]',
            scripts TEXT NOT NULL DEFAULT '{}',
            evidence_id TEXT REFERENCES evidence(id) ON DELETE SET NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE (host_id, port, protocol)
        );
        CREATE INDEX ix_services_assessment ON services(assessment_id, host_id, port);
        CREATE TABLE findings (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
            service_id TEXT REFERENCES services(id) ON DELETE CASCADE,
            rule_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            basis TEXT NOT NULL,
            summary TEXT NOT NULL,
            rationale TEXT NOT NULL,
            remediation TEXT NOT NULL,
            verification TEXT NOT NULL,
            false_positives TEXT NOT NULL,
            mitre TEXT NOT NULL DEFAULT '[]',
            evidence_ids TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (assessment_id, fingerprint)
        );
        CREATE TABLE ai_reviews (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            model TEXT NOT NULL,
            model_family TEXT NOT NULL DEFAULT '',
            model_digest TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT '',
            weight INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL,
            output TEXT,
            error TEXT NOT NULL DEFAULT '',
            prompt_sha256 TEXT NOT NULL DEFAULT '',
            evidence_id TEXT REFERENCES evidence(id) ON DELETE SET NULL,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE reports (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            job_id TEXT REFERENCES jobs(id) ON DELETE SET NULL,
            format TEXT NOT NULL,
            filename TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL,
            schema_version TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """,
    ),
]

SCHEMA_VERSION = MIGRATIONS[-1][0]


def _ts(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


class Database:
    """Thin repository over SQLite. All SQL lives in this class."""

    def __init__(self, path: Path, *, migrations: Sequence[tuple[int, str]] = MIGRATIONS) -> None:
        self.path = path
        self._migrations = list(migrations)

    # -- infrastructure -----------------------------------------------------

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        try:
            conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Cannot open database {self.path}: {exc}") from exc
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 10000")
            yield conn
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc) or "busy" in str(exc):
                raise TransientError(f"Database busy: {exc}") from exc
            raise DatabaseError(f"Database error: {exc}") from exc
        except sqlite3.DatabaseError as exc:
            raise DatabaseError(f"Database error: {exc}") from exc
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def initialize(self) -> int:
        """Create the file if needed and apply pending migrations. Returns the version."""
        ensure_private_dir(self.path.parent)
        new_file = not self.path.exists()
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            current = int(conn.execute("PRAGMA user_version").fetchone()[0])
            latest = self._migrations[-1][0] if self._migrations else 0
            if current > latest:
                raise DatabaseError(
                    f"Database schema version {current} is newer than this NetWeave "
                    f"build supports ({latest})",
                    hint="Upgrade NetWeave or point data_dir at a different directory",
                )
            for version, sql in self._migrations:
                if version <= current:
                    continue
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for statement in _split_sql(sql):
                        conn.execute(statement)
                    conn.execute(f"PRAGMA user_version = {int(version)}")
                except sqlite3.Error as exc:
                    conn.execute("ROLLBACK")
                    raise DatabaseError(f"Migration {version} failed: {exc}") from exc
                conn.execute("COMMIT")
                current = version
        if new_file:
            self.path.chmod(PRIVATE_FILE_MODE)
        return current

    def schema_version(self) -> int:
        with self.connect() as conn:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])

    # -- assessments --------------------------------------------------------

    def insert_assessment(self, assessment: Assessment) -> None:
        with self.transaction() as conn:
            if conn.execute(
                "SELECT 1 FROM assessments WHERE name = ?", (assessment.name,)
            ).fetchone():
                raise ValidationError(f"An assessment named '{assessment.name}' already exists")
            conn.execute(
                "INSERT INTO assessments VALUES (?, ?, ?, ?, ?, ?)",
                (
                    assessment.id,
                    assessment.name,
                    assessment.description,
                    _dump(assessment.scope),
                    _ts(assessment.created_at),
                    _ts(assessment.updated_at),
                ),
            )

    def get_assessment(self, ref: str) -> Assessment:
        """Look up by id first, then by exact name."""
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM assessments WHERE id = ?", (ref,)).fetchone()
            if row is None:
                row = conn.execute("SELECT * FROM assessments WHERE name = ?", (ref,)).fetchone()
        if row is None:
            raise NotFoundError(
                f"No assessment called '{ref}'", hint="Run 'netweave assessment list' to see them"
            )
        return _assessment(row)

    def list_assessments(self) -> list[Assessment]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM assessments ORDER BY created_at DESC, id").fetchall()
        return [_assessment(r) for r in rows]

    def touch_assessment(self, assessment_id: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE assessments SET updated_at = ? WHERE id = ?",
                (_ts(utcnow()), assessment_id),
            )

    # -- jobs ---------------------------------------------------------------

    def insert_job(self, job: Job) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO jobs (id, assessment_id, kind, status, params, result, attempt, "
                "max_attempts, progress, error, cancel_requested, created_at, started_at, "
                "finished_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    job.id,
                    job.assessment_id,
                    job.kind.value,
                    job.status.value,
                    _dump(job.params),
                    _dump(job.result),
                    job.attempt,
                    job.max_attempts,
                    job.progress,
                    job.error,
                    int(job.cancel_requested),
                    _ts(job.created_at),
                    _ts(job.started_at),
                    _ts(job.finished_at),
                ),
            )

    _JOB_FIELDS = frozenset(
        {"status", "result", "attempt", "progress", "error", "started_at", "finished_at"}
    )

    def update_job(self, job_id: str, **fields: Any) -> Job:
        unknown = set(fields) - self._JOB_FIELDS
        if unknown:
            raise ValueError(f"Cannot update job fields {sorted(unknown)}")
        values: list[Any] = []
        assignments: list[str] = []
        for key, value in fields.items():
            assignments.append(f"{key} = ?")
            if isinstance(value, JobStatus):
                values.append(value.value)
            elif isinstance(value, datetime):
                values.append(_ts(value))
            elif isinstance(value, dict):
                values.append(_dump(value))
            else:
                values.append(value)
        values.append(job_id)
        with self.connect() as conn:
            conn.execute(f"UPDATE jobs SET {', '.join(assignments)} WHERE id = ?", values)  # noqa: S608
        return self.get_job(job_id)

    def transition_job(self, job_id: str, expected: Sequence[JobStatus], new: JobStatus) -> bool:
        """Atomically change status only if it is currently one of ``expected``."""
        placeholders = ", ".join("?" for _ in expected)
        with self.connect() as conn:
            cur = conn.execute(
                f"UPDATE jobs SET status = ? WHERE id = ? AND status IN ({placeholders})",  # noqa: S608
                (new.value, job_id, *(s.value for s in expected)),
            )
            return cur.rowcount == 1

    def request_cancel(self, job_id: str) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE jobs SET cancel_requested = 1 WHERE id = ?", (job_id,))

    def is_cancel_requested(self, job_id: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT cancel_requested FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
        return bool(row and row[0])

    def get_job(self, job_id: str) -> Job:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"No job with id '{job_id}'")
        return _job(row)

    def list_jobs(
        self,
        *,
        assessment_id: str | None = None,
        statuses: Sequence[JobStatus] | None = None,
        limit: int = 100,
    ) -> list[Job]:
        sql = "SELECT * FROM jobs WHERE 1=1"
        params: list[Any] = []
        if assessment_id:
            sql += " AND assessment_id = ?"
            params.append(assessment_id)
        if statuses:
            sql += f" AND status IN ({', '.join('?' for _ in statuses)})"
            params.extend(s.value for s in statuses)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [_job(r) for r in rows]

    def count_jobs(self, statuses: Sequence[JobStatus]) -> int:
        with self.connect() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) FROM jobs WHERE status IN ({', '.join('?' for _ in statuses)})",  # noqa: S608
                [s.value for s in statuses],
            ).fetchone()
        return int(row[0])

    def add_job_event(self, job_id: str, level: str, message: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO job_events (job_id, ts, level, message) VALUES (?, ?, ?, ?)",
                (job_id, _ts(utcnow()), level, message),
            )

    def job_events(self, job_id: str) -> list[JobEvent]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM job_events WHERE job_id = ? ORDER BY id", (job_id,)
            ).fetchall()
        return [
            JobEvent(
                id=r["id"],
                job_id=r["job_id"],
                ts=_dt(r["ts"]),
                level=r["level"],
                message=r["message"],
            )
            for r in rows
        ]

    def interrupt_unfinished_jobs(self) -> list[str]:
        """Called at startup: jobs left running or queued by a previous process."""
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT id FROM jobs WHERE status IN (?, ?)",
                (JobStatus.QUEUED.value, JobStatus.RUNNING.value),
            ).fetchall()
            ids = [r["id"] for r in rows]
            now = _ts(utcnow())
            for job_id in ids:
                conn.execute(
                    "UPDATE jobs SET status = ?, finished_at = ?, error = ? WHERE id = ?",
                    (
                        JobStatus.INTERRUPTED.value,
                        now,
                        "NetWeave stopped before this job finished",
                        job_id,
                    ),
                )
                conn.execute(
                    "INSERT INTO job_events (job_id, ts, level, message) VALUES (?, ?, ?, ?)",
                    (job_id, now, "warning", "Marked interrupted after restart"),
                )
        return ids

    # -- evidence -----------------------------------------------------------

    def insert_evidence(self, evidence: Evidence) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence.id,
                    evidence.assessment_id,
                    evidence.job_id,
                    evidence.kind.value,
                    evidence.filename,
                    evidence.media_type,
                    evidence.sha256,
                    evidence.size,
                    evidence.description,
                    _ts(evidence.created_at),
                ),
            )

    def get_evidence(self, evidence_id: str) -> Evidence:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"No evidence with id '{evidence_id}'")
        return Evidence.model_validate(dict(row))

    def list_evidence(self, assessment_id: str) -> list[Evidence]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence WHERE assessment_id = ? ORDER BY created_at DESC, id",
                (assessment_id,),
            ).fetchall()
        return [Evidence.model_validate(dict(r)) for r in rows]

    # -- hosts and services -------------------------------------------------

    def upsert_host(self, conn: sqlite3.Connection, host: Host) -> str:
        """Insert or update a host inside an open transaction; returns the stored id."""
        row = conn.execute(
            "SELECT id, os_accuracy, os_source FROM hosts WHERE assessment_id = ? AND address = ?",
            (host.assessment_id, host.address),
        ).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO hosts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    host.id,
                    host.assessment_id,
                    host.address,
                    host.hostname,
                    host.state,
                    host.os_name,
                    host.os_family,
                    host.os_accuracy,
                    host.os_source,
                    _dump(host.scripts),
                    _ts(host.first_seen),
                    _ts(host.last_seen),
                ),
            )
            return host.id
        host_id = str(row["id"])
        # Only replace OS data with something at least as strong.
        keep_os = row["os_source"] == "nmap" and (
            host.os_source != "nmap" or host.os_accuracy < row["os_accuracy"]
        )
        if keep_os:
            conn.execute(
                "UPDATE hosts SET hostname = CASE WHEN ? != '' THEN ? ELSE hostname END, "
                "state = ?, scripts = ?, last_seen = ? WHERE id = ?",
                (
                    host.hostname,
                    host.hostname,
                    host.state,
                    _dump(host.scripts),
                    _ts(host.last_seen),
                    host_id,
                ),
            )
        else:
            conn.execute(
                "UPDATE hosts SET hostname = CASE WHEN ? != '' THEN ? ELSE hostname END, "
                "state = ?, os_name = ?, os_family = ?, os_accuracy = ?, os_source = ?, "
                "scripts = ?, last_seen = ? WHERE id = ?",
                (
                    host.hostname,
                    host.hostname,
                    host.state,
                    host.os_name,
                    host.os_family,
                    host.os_accuracy,
                    host.os_source,
                    _dump(host.scripts),
                    _ts(host.last_seen),
                    host_id,
                ),
            )
        return host_id

    def upsert_service(self, conn: sqlite3.Connection, service: Service) -> str:
        row = conn.execute(
            "SELECT id FROM services WHERE host_id = ? AND port = ? AND protocol = ?",
            (service.host_id, service.port, service.protocol),
        ).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO services VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    service.id,
                    service.assessment_id,
                    service.host_id,
                    service.port,
                    service.protocol,
                    service.state,
                    service.name,
                    service.product,
                    service.version,
                    service.extrainfo,
                    service.tunnel,
                    _dump(service.cpes),
                    _dump(service.scripts),
                    service.evidence_id,
                    _ts(service.first_seen),
                    _ts(service.last_seen),
                ),
            )
            return service.id
        service_id = str(row["id"])
        conn.execute(
            "UPDATE services SET state = ?, name = ?, product = ?, version = ?, extrainfo = ?, "
            "tunnel = ?, cpes = ?, scripts = ?, evidence_id = ?, last_seen = ? WHERE id = ?",
            (
                service.state,
                service.name,
                service.product,
                service.version,
                service.extrainfo,
                service.tunnel,
                _dump(service.cpes),
                _dump(service.scripts),
                service.evidence_id,
                _ts(service.last_seen),
                service_id,
            ),
        )
        return service_id

    def list_hosts(self, assessment_id: str) -> list[Host]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM hosts WHERE assessment_id = ?", (assessment_id,)
            ).fetchall()
        hosts = [_host(r) for r in rows]
        return sorted(hosts, key=_address_sort_key)

    def get_host(self, host_id: str) -> Host:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"No host with id '{host_id}'")
        return _host(row)

    def list_services(self, assessment_id: str, *, host_id: str | None = None) -> list[Service]:
        sql = "SELECT * FROM services WHERE assessment_id = ?"
        params: list[Any] = [assessment_id]
        if host_id:
            sql += " AND host_id = ?"
            params.append(host_id)
        sql += " ORDER BY host_id, protocol, port"
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [_service(r) for r in rows]

    def get_service(self, service_id: str) -> Service:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM services WHERE id = ?", (service_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"No service with id '{service_id}'")
        return _service(row)

    # -- findings -----------------------------------------------------------

    def replace_findings(self, assessment_id: str, findings: Sequence[Finding]) -> dict[str, int]:
        """Store the result of an analysis run.

        Findings are matched by fingerprint so ids stay stable between runs.
        Findings the latest run no longer produces are removed.
        """
        created = updated = 0
        with self.transaction() as conn:
            existing = {
                r["fingerprint"]: r["id"]
                for r in conn.execute(
                    "SELECT id, fingerprint FROM findings WHERE assessment_id = ?", (assessment_id,)
                )
            }
            seen: set[str] = set()
            now = _ts(utcnow())
            for f in findings:
                seen.add(f.fingerprint)
                values = (
                    f.host_id,
                    f.service_id,
                    f.rule_id,
                    f.title,
                    f.severity.value,
                    f.confidence,
                    f.basis.value,
                    f.summary,
                    f.rationale,
                    f.remediation,
                    f.verification,
                    f.false_positives,
                    _dump([m.model_dump() for m in f.mitre]),
                    _dump(f.evidence_ids),
                )
                if f.fingerprint in existing:
                    conn.execute(
                        "UPDATE findings SET host_id = ?, service_id = ?, rule_id = ?, title = ?, "
                        "severity = ?, confidence = ?, basis = ?, summary = ?, rationale = ?, "
                        "remediation = ?, verification = ?, false_positives = ?, mitre = ?, "
                        "evidence_ids = ?, updated_at = ? WHERE id = ?",
                        (*values, now, existing[f.fingerprint]),
                    )
                    updated += 1
                else:
                    conn.execute(
                        "INSERT INTO findings (host_id, service_id, rule_id, title, severity, "
                        "confidence, basis, summary, rationale, remediation, verification, "
                        "false_positives, mitre, evidence_ids, id, assessment_id, fingerprint, "
                        "created_at, updated_at) VALUES "
                        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (*values, f.id, assessment_id, f.fingerprint, now, now),
                    )
                    created += 1
            stale = [fid for fp, fid in existing.items() if fp not in seen]
            for fid in stale:
                conn.execute("DELETE FROM findings WHERE id = ?", (fid,))
        return {"created": created, "updated": updated, "removed": len(stale)}

    def list_findings(
        self, assessment_id: str, *, min_severity: Severity | None = None
    ) -> list[Finding]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE assessment_id = ?", (assessment_id,)
            ).fetchall()
        findings = [_finding(r) for r in rows]
        if min_severity is not None:
            findings = [f for f in findings if f.severity.rank >= min_severity.rank]
        return sorted(findings, key=lambda f: (-f.severity.rank, -f.confidence, f.title, f.id))

    def get_finding(self, finding_id: str) -> Finding:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"No finding with id '{finding_id}'")
        return _finding(row)

    # -- AI reviews ---------------------------------------------------------

    def insert_review(self, review: AIReview) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO ai_reviews VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    review.id,
                    review.assessment_id,
                    review.job_id,
                    review.model,
                    review.model_family,
                    review.model_digest,
                    review.role,
                    review.weight,
                    review.status.value,
                    _dump(review.output) if review.output is not None else None,
                    review.error,
                    review.prompt_sha256,
                    review.evidence_id,
                    review.latency_ms,
                    _ts(review.created_at),
                ),
            )

    def list_reviews(self, assessment_id: str, *, job_id: str | None = None) -> list[AIReview]:
        sql = "SELECT * FROM ai_reviews WHERE assessment_id = ?"
        params: list[Any] = [assessment_id]
        if job_id:
            sql += " AND job_id = ?"
            params.append(job_id)
        sql += " ORDER BY created_at DESC, model"
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [_review(r) for r in rows]

    # -- reports ------------------------------------------------------------

    def insert_report(self, report: ReportRecord) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO reports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    report.id,
                    report.assessment_id,
                    report.job_id,
                    report.format.value,
                    report.filename,
                    report.sha256,
                    report.size,
                    report.schema_version,
                    _ts(report.created_at),
                ),
            )

    def list_reports(self, assessment_id: str | None = None) -> list[ReportRecord]:
        sql = "SELECT * FROM reports"
        params: list[Any] = []
        if assessment_id:
            sql += " WHERE assessment_id = ?"
            params.append(assessment_id)
        sql += " ORDER BY created_at DESC, id"
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [ReportRecord.model_validate(dict(r)) for r in rows]

    def get_report(self, report_id: str) -> ReportRecord:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"No report with id '{report_id}'")
        return ReportRecord.model_validate(dict(row))

    # -- statistics ---------------------------------------------------------

    def counts(self, assessment_id: str) -> dict[str, int]:
        with self.connect() as conn:
            result = {}
            for table in ("hosts", "services", "findings", "evidence", "reports", "ai_reviews"):
                row = conn.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE assessment_id = ?",  # noqa: S608
                    (assessment_id,),
                ).fetchone()
                result[table] = int(row[0])
        return result


def _split_sql(script: str) -> list[str]:
    return [s.strip() for s in script.split(";") if s.strip()]


def _address_sort_key(host: Host) -> tuple[int, int | str]:
    try:
        ip = ipaddress.ip_address(host.address)
        return (ip.version, int(ip))
    except ValueError:
        return (9, host.address)


def _assessment(row: sqlite3.Row) -> Assessment:
    data = dict(row)
    data["scope"] = json.loads(data["scope"])
    return Assessment.model_validate(data)


def _job(row: sqlite3.Row) -> Job:
    data = dict(row)
    data["params"] = json.loads(data["params"])
    data["result"] = json.loads(data["result"])
    data["kind"] = JobKind(data["kind"])
    data["status"] = JobStatus(data["status"])
    data["cancel_requested"] = bool(data["cancel_requested"])
    return Job.model_validate(data)


def _host(row: sqlite3.Row) -> Host:
    data = dict(row)
    data["scripts"] = json.loads(data["scripts"])
    return Host.model_validate(data)


def _service(row: sqlite3.Row) -> Service:
    data = dict(row)
    data["cpes"] = json.loads(data["cpes"])
    data["scripts"] = json.loads(data["scripts"])
    return Service.model_validate(data)


def _finding(row: sqlite3.Row) -> Finding:
    data = dict(row)
    data["mitre"] = json.loads(data["mitre"])
    data["evidence_ids"] = json.loads(data["evidence_ids"])
    return Finding.model_validate(data)


def _review(row: sqlite3.Row) -> AIReview:
    data = dict(row)
    data["output"] = json.loads(data["output"]) if data["output"] else None
    return AIReview.model_validate(data)
