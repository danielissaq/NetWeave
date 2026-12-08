from __future__ import annotations

import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from netweave.core.database import MIGRATIONS, SCHEMA_VERSION, Database
from netweave.core.exceptions import DatabaseError, NotFoundError, ValidationError
from netweave.core.models import Assessment, Host, Job, JobKind, JobStatus, new_id

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)


def make_db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "db" / "netweave.db")
    db.initialize()
    return db


def make_assessment(db: Database, name: str = "Box") -> Assessment:
    a = Assessment(
        id=new_id("asm"), name=name, scope=["10.0.0.0/24"], created_at=NOW, updated_at=NOW
    )
    db.insert_assessment(a)
    return a


def test_initialize_creates_private_database(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    assert db.schema_version() == SCHEMA_VERSION
    assert stat.S_IMODE(db.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(db.path.parent.stat().st_mode) == 0o700
    # Re-running migrations is a no-op.
    assert db.initialize() == SCHEMA_VERSION


def test_new_migrations_are_applied_in_order(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    upgraded = Database(
        db.path, migrations=[*MIGRATIONS, (SCHEMA_VERSION + 1, "CREATE TABLE extra (id TEXT)")]
    )
    assert upgraded.initialize() == SCHEMA_VERSION + 1
    with upgraded.connect() as conn:
        conn.execute("SELECT * FROM extra").fetchall()


def test_failed_migration_rolls_back(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    broken = Database(
        db.path,
        migrations=[*MIGRATIONS, (SCHEMA_VERSION + 1, "CREATE TABLE ok (id TEXT); NOT SQL")],
    )
    with pytest.raises(DatabaseError, match="Migration"):
        broken.initialize()
    assert db.schema_version() == SCHEMA_VERSION
    with db.connect() as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE name = 'ok'").fetchone() is None


def test_newer_database_is_refused(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    with db.connect() as conn:
        conn.execute("PRAGMA user_version = 99")
    with pytest.raises(DatabaseError, match="newer"):
        db.initialize()


def test_corrupt_database_reports_a_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "bad.db"
    path.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(DatabaseError):
        Database(path).initialize()


def test_assessment_lookup_by_id_or_name(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    a = make_assessment(db)
    assert db.get_assessment(a.id).name == "Box"
    assert db.get_assessment("Box").id == a.id
    with pytest.raises(NotFoundError):
        db.get_assessment("missing")
    with pytest.raises(ValidationError, match="already exists"):
        make_assessment(db, "Box")


def test_host_upsert_keeps_stronger_os_evidence(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    a = make_assessment(db)

    def host(**kw: object) -> Host:
        return Host(
            id=new_id("hst"),
            assessment_id=a.id,
            address="10.0.0.5",
            first_seen=NOW,
            last_seen=NOW,
            **kw,
        )  # type: ignore[arg-type]

    with db.transaction() as conn:
        first = db.upsert_host(
            conn, host(os_family="Linux", os_accuracy=95, os_source="nmap", os_name="Linux 5.x")
        )
    with db.transaction() as conn:
        second = db.upsert_host(
            conn, host(os_family="Windows", os_accuracy=40, os_source="heuristic")
        )
    assert first == second
    stored = db.get_host(first)
    assert (stored.os_family, stored.os_source, stored.os_accuracy) == ("Linux", "nmap", 95)


def test_jobs_lifecycle_and_recovery(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    a = make_assessment(db)
    job = Job(
        id=new_id("job"),
        assessment_id=a.id,
        kind=JobKind.SCAN,
        status=JobStatus.QUEUED,
        created_at=NOW,
    )
    db.insert_job(job)
    assert db.transition_job(job.id, [JobStatus.QUEUED], JobStatus.RUNNING)
    assert not db.transition_job(job.id, [JobStatus.QUEUED], JobStatus.RUNNING)
    db.request_cancel(job.id)
    assert db.is_cancel_requested(job.id)
    assert db.interrupt_unfinished_jobs() == [job.id]
    stored = db.get_job(job.id)
    assert stored.status is JobStatus.INTERRUPTED
    assert stored.finished_at is not None
    assert [e.message for e in db.job_events(job.id)] == ["Marked interrupted after restart"]
    with pytest.raises(ValueError, match="Cannot update"):
        db.update_job(job.id, kind="x")


def test_cascade_delete_removes_children(tmp_path: Path) -> None:
    db = make_db(tmp_path)
    a = make_assessment(db)
    with db.transaction() as conn:
        db.upsert_host(
            conn,
            Host(
                id=new_id("hst"),
                assessment_id=a.id,
                address="10.0.0.1",
                first_seen=NOW,
                last_seen=NOW,
            ),
        )
    with db.connect() as conn:
        conn.execute("DELETE FROM assessments WHERE id = ?", (a.id,))
    assert db.list_hosts(a.id) == []
