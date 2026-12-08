"""Scan workflows end to end with a fake Nmap binary (no network traffic)."""

from __future__ import annotations

import stat
import threading
import time
from pathlib import Path

import pytest

from netweave.core.exceptions import ScopeViolation, ValidationError
from netweave.core.models import JobStatus
from netweave.services.app import NetWeaveApp
from tests.conftest import FakeNmap, nmap_fixture, run_now, wait_for


def test_successful_scan_stores_everything(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap
) -> None:  # type: ignore[no-untyped-def]
    job = run_now(
        service, service.start_scan(assessment.id, "10.10.11.23", profile="standard", run=False)
    )
    assert job.status is JobStatus.SUCCEEDED, job.error
    assert job.result["hosts"] == 1 and job.result["services"] == 5
    assert job.result["analysis"]["findings"] > 0

    (call,) = fake_nmap.scan_calls()
    assert call[-1] == "10.10.11.23"
    assert "-sC" in call and "--top-ports" in call and "-oX" in call
    # The XML went to a private per job directory that no longer exists.
    assert not Path(call[call.index("-oX") + 1]).exists()

    evidence = service.db.get_evidence(job.result["evidence_id"])
    assert service.evidence.verify(evidence)
    assert stat.S_IMODE(service.evidence.path_for(evidence).stat().st_mode) == 0o600
    assert all(s.evidence_id == evidence.id for s in service.db.list_services(assessment.id))
    assert any(f.rule_id == "NW-SVC-003" for f in service.db.list_findings(assessment.id))


def test_scan_progress_is_reported(service: NetWeaveApp, assessment, fake_nmap: FakeNmap) -> None:  # type: ignore[no-untyped-def]
    fake_nmap.configure("slow", sleep=0.6)
    seen: list[str] = []
    original = service.db.update_job

    def spy(job_id, **fields):  # type: ignore[no-untyped-def]
        if fields.get("progress"):
            seen.append(fields["progress"])
        return original(job_id, **fields)

    service.db.update_job = spy  # type: ignore[method-assign]
    job = run_now(service, service.start_scan(assessment.id, "10.10.11.23", run=False))
    assert job.status is JobStatus.SUCCEEDED
    assert any("Running:" in e.message for e in service.db.job_events(job.id))
    assert "Service scan 50% · 2 open ports found" in seen
    assert job.progress == ""  # cleared when the job finishes


def test_cancelled_scan_keeps_partial_results(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap
) -> None:  # type: ignore[no-untyped-def]
    fake_nmap.configure("hang", fixture="partial_truncated.xml")
    job = service.start_scan(assessment.id, "10.10.11.0/28", run=False)
    worker = threading.Thread(target=service.run_job, args=(job.id,))
    worker.start()
    deadline = time.monotonic() + 10
    while not fake_nmap.scan_calls() and time.monotonic() < deadline:
        time.sleep(0.05)
    time.sleep(0.5)
    service.cancel_job(job.id)
    worker.join(15)
    job = service.db.get_job(job.id)
    assert job.status is JobStatus.CANCELLED
    assert job.result["hosts"] == 1
    assert job.result["complete"] is False
    assert len(service.db.list_hosts(assessment.id)) == 1


def test_timeout_keeps_partial_results(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    fake_nmap.configure("hang", fixture="partial_truncated.xml")
    import netweave.engines.cyan.engine as engine_module

    real_run = engine_module.run_nmap

    def short(cmd, *, workdir, context, timeout_seconds):  # type: ignore[no-untyped-def]
        return real_run(cmd, workdir=workdir, context=context, timeout_seconds=1.0)

    monkeypatch.setattr(engine_module, "run_nmap", short)
    job = run_now(service, service.start_scan(assessment.id, "10.10.11.0/28", run=False))
    assert job.status is JobStatus.PARTIAL
    assert job.result["run_status"] == "timed_out"
    assert job.result["hosts"] == 1


def test_timeout_without_results_fails_clearly(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    fake_nmap.configure("hang", fixture=None)
    import netweave.engines.cyan.engine as engine_module

    real_run = engine_module.run_nmap
    monkeypatch.setattr(
        engine_module,
        "run_nmap",
        lambda cmd, *, workdir, context, timeout_seconds: real_run(
            cmd, workdir=workdir, context=context, timeout_seconds=0.5
        ),
    )
    job = run_now(service, service.start_scan(assessment.id, "10.10.11.5", run=False))
    assert job.status is JobStatus.FAILED
    assert "timed out" in job.error


def test_nmap_failure_is_reported(service: NetWeaveApp, assessment, fake_nmap: FakeNmap) -> None:  # type: ignore[no-untyped-def]
    fake_nmap.configure("fail", fixture=None, stderr="Failed to open device eth9\n")
    job = run_now(service, service.start_scan(assessment.id, "10.10.11.5", run=False))
    assert job.status is JobStatus.FAILED
    assert "Failed to open device eth9" in job.error


def test_unavailable_nmap_fails_gracefully(tmp_path: Path, ollama) -> None:  # type: ignore[no-untyped-def]
    from netweave.core.config import GeneralSettings, ScanSettings, Settings

    settings = Settings(
        general=GeneralSettings(data_dir=tmp_path / "d"),
        scan=ScanSettings(nmap_path="/no/such/nmap"),
    )
    app = NetWeaveApp(settings, client_factory=ollama.factory())
    try:
        a = app.create_assessment("x", ["10.10.11.0/24"])
        job = run_now(app, app.start_scan(a.id, "10.10.11.5", run=False))
        assert job.status is JobStatus.FAILED
        assert "Nmap is not available" in job.error and "import" in job.error
        # Offline import still works without Nmap.
        imported = run_now(app, app.import_scan(a.id, nmap_fixture("linux_ctf.xml"), run=False))
        assert imported.status is JobStatus.SUCCEEDED
        nmap_check = next(c for c in app.health() if c.name == "Nmap")
        assert nmap_check.status.value == "unavailable"
    finally:
        app.close()


def test_scope_is_enforced_before_and_during_the_job(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap
) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ScopeViolation):
        service.start_scan(assessment.id, "10.10.12.5")
    job = service.start_scan(assessment.id, "10.10.11.5", run=False)
    # Tamper with the stored job: the handler checks scope again at run time.
    with service.db.connect() as conn:
        conn.execute(
            "UPDATE jobs SET params = ? WHERE id = ?",
            ('{"target": "8.8.8.8", "profile": "quick"}', job.id),
        )
    job = run_now(service, job)
    assert job.status is JobStatus.FAILED
    assert fake_nmap.scan_calls() == []


def test_invalid_scan_parameters(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ValidationError, match="profile"):
        service.start_scan(assessment.id, "10.10.11.5", profile="aggressive")
    with pytest.raises(ValidationError, match="port"):
        service.start_scan(assessment.id, "10.10.11.5", ports="22;reboot")


def test_os_detection_without_root_is_skipped_with_a_warning(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    import netweave.engines.cyan.engine as engine_module

    monkeypatch.setattr(engine_module, "is_privileged", lambda: False)
    job = run_now(
        service, service.start_scan(assessment.id, "10.10.11.23", os_detection=True, run=False)
    )
    assert job.status is JobStatus.SUCCEEDED
    assert "-O" not in fake_nmap.scan_calls()[0]
    assert any("needs root" in e.message for e in service.db.job_events(job.id))


def test_os_detection_as_root_adds_flags(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    import netweave.engines.cyan.engine as engine_module

    monkeypatch.setattr(engine_module, "is_privileged", lambda: True)
    run_now(service, service.start_scan(assessment.id, "10.10.11.23", os_detection=True, run=False))
    assert "-O" in fake_nmap.scan_calls()[0]


def test_import_filters_out_of_scope_hosts(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    job = run_now(
        service, service.import_scan(assessment.id, nmap_fixture("mixed_scope.xml"), run=False)
    )
    assert job.status is JobStatus.SUCCEEDED
    assert [h.address for h in service.db.list_hosts(assessment.id)] == ["10.10.11.23"]
    assert any("outside the assessment scope" in e.message for e in service.db.job_events(job.id))


@pytest.mark.parametrize("fixture", ["not_nmap.xml", "garbage.xml", "entity_bomb.xml"])
def test_bad_imports_fail_without_side_effects(
    service: NetWeaveApp, assessment, fixture: str
) -> None:  # type: ignore[no-untyped-def]
    data = nmap_fixture(fixture)
    if b"<nmaprun" not in data:
        with pytest.raises(ValidationError, match="does not look like Nmap XML"):
            service.import_scan(assessment.id, data, fixture)
        return
    job = run_now(service, service.import_scan(assessment.id, data, fixture, run=False))
    assert job.status is JobStatus.FAILED
    assert service.db.list_hosts(assessment.id) == []


def test_partial_import_is_marked_partial(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    job = run_now(
        service,
        service.import_scan(assessment.id, nmap_fixture("partial_truncated.xml"), run=False),
    )
    assert job.status is JobStatus.PARTIAL


def test_rescan_updates_instead_of_duplicating(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    for _ in range(2):
        run_now(
            service, service.import_scan(assessment.id, nmap_fixture("linux_ctf.xml"), run=False)
        )
    assert len(service.db.list_hosts(assessment.id)) == 1
    assert len(service.db.list_services(assessment.id)) == 5
    ids_before = {f.fingerprint: f.id for f in service.db.list_findings(assessment.id)}
    run_now(service, service.start_analysis(assessment.id, run=False))
    ids_after = {f.fingerprint: f.id for f in service.db.list_findings(assessment.id)}
    assert ids_before == ids_after


def test_background_scan_via_worker_pool(
    service: NetWeaveApp, assessment, fake_nmap: FakeNmap
) -> None:  # type: ignore[no-untyped-def]
    job = wait_for(service, service.start_scan(assessment.id, "10.10.11.23"))
    assert job.status is JobStatus.SUCCEEDED
