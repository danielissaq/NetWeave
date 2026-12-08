"""Green engine: job orchestration.

Responsibilities: job creation, scheduling on a bounded worker pool, lifecycle
tracking, cancellation, retry policies, error recovery after a restart and a
structured execution history (``job_events``).

The previous Green engine (Sectumsempra: payload generation and a reverse
shell listener) was retired; see docs/legacy-migration.md.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from netweave.core.config import Settings
from netweave.core.database import Database
from netweave.core.exceptions import (
    JobCancelled,
    NetWeaveError,
    ResourceLimitExceeded,
    TransientError,
    ValidationError,
)
from netweave.core.jobs import JobContext
from netweave.core.logging import get_logger
from netweave.core.models import Job, JobKind, JobStatus, new_id, utcnow

log = get_logger("green")


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 1
    backoff_seconds: float = 1.0
    retry_on: tuple[type[BaseException], ...] = (TransientError,)


DEFAULT_POLICIES: dict[JobKind, RetryPolicy] = {
    # A network scan is never repeated automatically.
    JobKind.SCAN: RetryPolicy(max_attempts=1),
    JobKind.IMPORT: RetryPolicy(max_attempts=2),
    JobKind.ANALYZE: RetryPolicy(max_attempts=3),
    # The AI council retries per model internally.
    JobKind.AI_REVIEW: RetryPolicy(max_attempts=1),
    JobKind.REPORT: RetryPolicy(max_attempts=3),
}


@dataclass
class HandlerResult:
    status: JobStatus
    result: dict[str, Any] = field(default_factory=dict)
    message: str = ""


Handler = Callable[[JobContext, Job], HandlerResult]
_ACTIVE = (JobStatus.QUEUED, JobStatus.RUNNING)


class Orchestrator:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        handlers: Mapping[JobKind, Handler],
        *,
        policies: Mapping[JobKind, RetryPolicy] = DEFAULT_POLICIES,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.db = db
        self.settings = settings
        self.handlers = dict(handlers)
        self.policies = dict(policies)
        self._sleep = sleep
        self._executor = ThreadPoolExecutor(
            max_workers=settings.jobs.max_concurrent, thread_name_prefix="netweave-job"
        )
        self._cancel_events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self._closed = False

    # -- lifecycle ------------------------------------------------------------

    def recover(self) -> list[str]:
        """Mark jobs a previous process left unfinished as interrupted."""
        ids = self.db.interrupt_unfinished_jobs()
        if ids:
            log.warning("marked %d unfinished job(s) as interrupted", len(ids))
        return ids

    def shutdown(self, *, cancel_running: bool = True, wait: bool = True) -> None:
        with self._lock:
            self._closed = True
            if cancel_running:
                for event in self._cancel_events.values():
                    event.set()
        self._executor.shutdown(wait=wait, cancel_futures=True)

    # -- public API -----------------------------------------------------------

    def create(self, assessment_id: str, kind: JobKind, params: dict[str, Any]) -> Job:
        if kind not in self.handlers:
            raise ValidationError(f"No handler for job kind '{kind.value}'")
        if self._closed:
            raise ResourceLimitExceeded("NetWeave is shutting down; no new jobs are accepted")
        active = self.db.count_jobs(_ACTIVE)
        if active >= self.settings.jobs.max_queued:
            raise ResourceLimitExceeded(
                f"{active} jobs are already queued or running "
                f"(limit {self.settings.jobs.max_queued})",
                hint="Wait for them to finish or cancel some",
            )
        policy = self.policies.get(kind, RetryPolicy())
        job = Job(
            id=new_id("job"),
            assessment_id=assessment_id,
            kind=kind,
            status=JobStatus.QUEUED,
            params=params,
            max_attempts=policy.max_attempts,
            created_at=utcnow(),
        )
        self.db.insert_job(job)
        self.db.add_job_event(job.id, "info", f"Queued {kind.value} job")
        with self._lock:
            self._cancel_events[job.id] = threading.Event()
        return job

    def submit(self, assessment_id: str, kind: JobKind, params: dict[str, Any]) -> Job:
        """Create a job and run it on the worker pool."""
        job = self.create(assessment_id, kind, params)
        self._executor.submit(self.execute, job.id)
        return job

    def cancel(self, job_id: str) -> Job:
        job = self.db.get_job(job_id)
        if job.status.is_terminal:
            raise ValidationError(f"Job {job_id} has already finished ({job.status.value})")
        self.db.request_cancel(job_id)
        if self.db.transition_job(job_id, [JobStatus.QUEUED], JobStatus.CANCELLED):
            self.db.update_job(job_id, finished_at=utcnow(), progress="")
            self.db.add_job_event(job_id, "warning", "Cancelled before it started")
        else:
            # Running here or in another NetWeave process; both notice the flag.
            self.db.add_job_event(job_id, "warning", "Cancellation requested")
        with self._lock:
            event = self._cancel_events.get(job_id)
        if event is not None:
            event.set()
        return self.db.get_job(job_id)

    def cancel_event(self, job_id: str) -> threading.Event:
        with self._lock:
            return self._cancel_events.setdefault(job_id, threading.Event())

    # -- execution ------------------------------------------------------------

    def _set_progress(self, job_id: str, text: str) -> None:
        self.db.update_job(job_id, progress=text[:200])

    def execute(self, job_id: str) -> Job:
        """Run a queued job in the current thread. Used by workers and the CLI."""
        if not self.db.transition_job(job_id, [JobStatus.QUEUED], JobStatus.RUNNING):
            return self.db.get_job(job_id)
        job = self.db.update_job(job_id, started_at=utcnow())
        cancel_event = self.cancel_event(job_id)
        ctx = JobContext(
            job_id,
            cancel_event=cancel_event,
            on_event=lambda level, message: self.db.add_job_event(job_id, level, message),
            on_progress=lambda text: self._set_progress(job_id, text),
            cancel_probe=lambda: self.db.is_cancel_requested(job_id),
        )
        handler = self.handlers[job.kind]
        policy = self.policies.get(job.kind, RetryPolicy())
        status, result, error = JobStatus.FAILED, {}, ""
        ctx.log(f"Started {job.kind.value} job")
        attempt = 0
        while attempt < policy.max_attempts:
            attempt += 1
            self.db.update_job(job_id, attempt=attempt)
            try:
                ctx.raise_if_cancelled()
                outcome = handler(ctx, job)
            except JobCancelled:
                status, error = JobStatus.CANCELLED, "Cancelled by user"
                break
            except policy.retry_on as exc:
                error = str(exc)
                if attempt < policy.max_attempts:
                    ctx.log(f"Attempt {attempt} failed ({error}); retrying", "warning")
                    self._sleep(policy.backoff_seconds * attempt)
                    continue
                status = JobStatus.FAILED
                break
            except NetWeaveError as exc:
                status, error = JobStatus.FAILED, str(exc)
                break
            except Exception as exc:
                log.exception("unexpected error in job %s", job_id)
                status, error = JobStatus.FAILED, f"Unexpected error: {type(exc).__name__}: {exc}"
                break
            else:
                status, result, error = outcome.status, outcome.result, ""
                if outcome.message:
                    ctx.log(outcome.message, "info" if status is JobStatus.SUCCEEDED else "warning")
                break

        if status is not JobStatus.CANCELLED and cancel_event.is_set():
            # The handler finished but a cancel arrived meanwhile; report honestly.
            ctx.log("Cancellation arrived after the work completed; results were kept", "warning")
        self.db.update_job(
            job_id,
            status=status,
            result=result,
            error=error[:1000],
            progress="",
            finished_at=utcnow(),
        )
        level = "info" if status is JobStatus.SUCCEEDED else "warning"
        if status is JobStatus.FAILED:
            level = "error"
        ctx.log(f"Finished: {status.value}" + (f" ({error})" if error else ""), level)
        with self._lock:
            self._cancel_events.pop(job_id, None)
        self.db.touch_assessment(job.assessment_id)
        return self.db.get_job(job_id)
