from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import pytest

from netweave.core.config import GeneralSettings, JobSettings, Settings
from netweave.core.database import Database
from netweave.core.exceptions import ResourceLimitExceeded, TransientError, ValidationError
from netweave.core.jobs import JobContext
from netweave.core.models import Assessment, Job, JobKind, JobStatus, new_id, utcnow
from netweave.engines.green import HandlerResult, Orchestrator, RetryPolicy


@pytest.fixture
def env(tmp_path: Path) -> tuple[Database, Settings, Assessment]:
    settings = Settings(
        general=GeneralSettings(data_dir=tmp_path), jobs=JobSettings(max_concurrent=2, max_queued=3)
    )
    db = Database(tmp_path / "netweave.db")
    db.initialize()
    a = Assessment(
        id=new_id("asm"), name="t", scope=["10.0.0.0/24"], created_at=utcnow(), updated_at=utcnow()
    )
    db.insert_assessment(a)
    return db, settings, a


def orchestrator(
    env: tuple[Database, Settings, Assessment], handler: Any, policy: RetryPolicy | None = None
) -> Orchestrator:
    db, settings, _ = env
    return Orchestrator(
        db,
        settings,
        {JobKind.ANALYZE: handler},
        policies={JobKind.ANALYZE: policy or RetryPolicy()},
        sleep=lambda _s: None,
    )


def wait(db: Database, job: Job, timeout: float = 5) -> Job:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        current = db.get_job(job.id)
        if current.status.is_terminal:
            return current
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def test_successful_job_runs_on_the_pool(env) -> None:  # type: ignore[no-untyped-def]
    db, _, a = env
    orch = orchestrator(env, lambda ctx, job: HandlerResult(JobStatus.SUCCEEDED, {"n": 1}, "done"))
    job = wait(db, orch.submit(a.id, JobKind.ANALYZE, {}))
    orch.shutdown()
    assert job.status is JobStatus.SUCCEEDED and job.result == {"n": 1}
    assert job.started_at and job.finished_at and job.attempt == 1
    messages = [e.message for e in db.job_events(job.id)]
    assert messages[0] == "Queued analyze job" and "Finished: succeeded" in messages[-1]


def test_transient_errors_are_retried(env) -> None:  # type: ignore[no-untyped-def]
    db, _, a = env
    calls = {"n": 0}

    def flaky(ctx: JobContext, job: Job) -> HandlerResult:
        calls["n"] += 1
        if calls["n"] < 3:
            raise TransientError("database busy")
        return HandlerResult(JobStatus.SUCCEEDED)

    orch = orchestrator(env, flaky, RetryPolicy(max_attempts=3))
    job = orch.execute(orch.create(a.id, JobKind.ANALYZE, {}).id)
    orch.shutdown()
    assert job.status is JobStatus.SUCCEEDED and job.attempt == 3
    assert sum("retrying" in e.message for e in db.job_events(job.id)) == 2


def test_retries_are_bounded(env) -> None:  # type: ignore[no-untyped-def]
    _db, _, a = env

    def always(ctx: JobContext, job: Job) -> HandlerResult:
        raise TransientError("still busy")

    orch = orchestrator(env, always, RetryPolicy(max_attempts=2))
    job = orch.execute(orch.create(a.id, JobKind.ANALYZE, {}).id)
    orch.shutdown()
    assert job.status is JobStatus.FAILED and job.attempt == 2 and "still busy" in job.error


def test_unexpected_errors_are_recorded_not_swallowed(env, caplog) -> None:  # type: ignore[no-untyped-def]
    _db, _, a = env

    def broken(ctx: JobContext, job: Job) -> HandlerResult:
        raise KeyError("bug")

    orch = orchestrator(env, broken)
    job = orch.execute(orch.create(a.id, JobKind.ANALYZE, {}).id)
    orch.shutdown()
    assert job.status is JobStatus.FAILED
    assert "Unexpected error: KeyError" in job.error


def test_cancel_queued_job(env) -> None:  # type: ignore[no-untyped-def]
    _db, _, a = env
    orch = orchestrator(env, lambda ctx, job: HandlerResult(JobStatus.SUCCEEDED))
    job = orch.create(a.id, JobKind.ANALYZE, {})
    assert orch.cancel(job.id).status is JobStatus.CANCELLED
    # A worker that picks it up later does nothing.
    assert orch.execute(job.id).status is JobStatus.CANCELLED
    with pytest.raises(ValidationError, match="already finished"):
        orch.cancel(job.id)
    orch.shutdown()


def test_cancel_running_job(env) -> None:  # type: ignore[no-untyped-def]
    db, _, a = env
    started = threading.Event()

    def long_running(ctx: JobContext, job: Job) -> HandlerResult:
        started.set()
        while True:
            ctx.raise_if_cancelled()
            time.sleep(0.01)

    orch = orchestrator(env, long_running)
    job = orch.submit(a.id, JobKind.ANALYZE, {})
    assert started.wait(5)
    orch.cancel(job.id)
    job = wait(db, job)
    orch.shutdown()
    assert job.status is JobStatus.CANCELLED


def test_cancel_from_another_process_via_database_flag(env) -> None:  # type: ignore[no-untyped-def]
    db, _, a = env
    started = threading.Event()

    def long_running(ctx: JobContext, job: Job) -> HandlerResult:
        started.set()
        while True:
            ctx.raise_if_cancelled()
            time.sleep(0.05)

    orch = orchestrator(env, long_running)
    job = orch.submit(a.id, JobKind.ANALYZE, {})
    assert started.wait(5)
    db.request_cancel(job.id)  # what a second NetWeave process does
    assert wait(db, job).status is JobStatus.CANCELLED
    orch.shutdown()


def test_queue_limit(env) -> None:  # type: ignore[no-untyped-def]
    _db, _, a = env
    orch = orchestrator(env, lambda ctx, job: HandlerResult(JobStatus.SUCCEEDED))
    for _ in range(3):
        orch.create(a.id, JobKind.ANALYZE, {})
    with pytest.raises(ResourceLimitExceeded):
        orch.create(a.id, JobKind.ANALYZE, {})
    orch.shutdown()


def test_unknown_kind_and_shutdown(env) -> None:  # type: ignore[no-untyped-def]
    _db, _, a = env
    orch = orchestrator(env, lambda ctx, job: HandlerResult(JobStatus.SUCCEEDED))
    with pytest.raises(ValidationError):
        orch.create(a.id, JobKind.SCAN, {})
    orch.shutdown()
    with pytest.raises(ResourceLimitExceeded, match="shutting down"):
        orch.create(a.id, JobKind.ANALYZE, {})


def test_recover_marks_orphans(env) -> None:  # type: ignore[no-untyped-def]
    db, _, a = env
    orch = orchestrator(env, lambda ctx, job: HandlerResult(JobStatus.SUCCEEDED))
    job = orch.create(a.id, JobKind.ANALYZE, {})
    db.transition_job(job.id, [JobStatus.QUEUED], JobStatus.RUNNING)
    orch.shutdown()
    fresh = orchestrator(env, lambda ctx, job: HandlerResult(JobStatus.SUCCEEDED))
    assert fresh.recover() == [job.id]
    assert db.get_job(job.id).status is JobStatus.INTERRUPTED
    fresh.shutdown()
