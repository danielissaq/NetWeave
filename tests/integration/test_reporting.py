from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest

from netweave.core.models import JobStatus
from netweave.services.app import NetWeaveApp
from netweave.services.reporting import (
    Report,
    build_report,
    render_html,
    render_json,
    report_json_schema,
)
from tests.conftest import MockOllama, agreeing_review, nmap_fixture, run_now

REPO = Path(__file__).resolve().parents[2]
FIXED = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)


def test_published_schema_matches_the_code() -> None:
    published = json.loads((REPO / "netweave" / "schemas" / "report-1.0.schema.json").read_text())
    assert published == report_json_schema()


def test_json_report_validates_against_schema(service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    job = run_now(service, service.start_report(populated.id, "json", run=False))
    assert job.status is JobStatus.SUCCEEDED
    record = service.db.get_report(job.result["report_id"])
    path = service.reports.path_for(record)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = json.loads(path.read_text())
    jsonschema.validate(data, report_json_schema())
    Report.model_validate(data)
    assert data["schema_version"] == "1.0" and data["tool"]["name"] == "NetWeave"
    assert data["assessment"]["scope"] == ["10.10.11.0/24"]
    assert data["summary"]["hosts"] == 2
    finding = next(f for f in data["findings"] if f["rule_id"] == "NW-HOST-003")
    assert finding["mitre"][0]["technique_id"] == "T1557.001"
    assert finding["evidence_ids"] and finding["evidence_ids"][0].startswith("ev_")
    assert all(f["confidence_label"] in {"low", "medium", "high"} for f in data["findings"])


def test_reports_are_reproducible(service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    first = render_json(build_report(service.db, populated, generated_at=FIXED))
    second = render_json(build_report(service.db, populated, generated_at=FIXED))
    assert first == second
    assert render_html(build_report(service.db, populated, generated_at=FIXED)) == render_html(
        build_report(service.db, populated, generated_at=FIXED)
    )


def test_secrets_are_redacted_in_every_format(service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    report = build_report(service.db, populated, generated_at=FIXED)
    json_body, html_body = render_json(report), render_html(report)
    assert b"hunter2" not in json_body and b"hunter2" not in html_body
    # The secret sits in http-robots.txt script output, which only the JSON report carries.
    assert b"/backup?password=[REDACTED]" in json_body


def test_html_escapes_hostile_scan_content(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    run_now(service, service.import_scan(assessment.id, nmap_fixture("mixed_scope.xml"), run=False))
    html = render_html(build_report(service.db, assessment, generated_at=FIXED)).decode()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script" not in html.lower()


def test_ai_content_is_attributed(service: NetWeaveApp, populated, ollama: MockOllama) -> None:  # type: ignore[no-untyped-def]
    ollama.default = agreeing_review
    run_now(service, service.start_ai_review(populated.id, ["llama3.2"], run=False))
    report = build_report(service.db, populated, generated_at=FIXED)
    assert report.ai_council.included
    review = report.ai_council.reviews[0]
    assert review.model == "llama3.2:latest" and review.model_digest and review.prompt_sha256
    assert report.ai_council.consensus
    html = render_html(report).decode()
    assert "AI generated content" in html and "llama3.2:latest" in html

    without = build_report(service.db, populated, include_ai=False, generated_at=FIXED)
    assert not without.ai_council.included and without.ai_council.reviews == []
    assert any("excluded" in n for n in without.notes)


def test_empty_assessment_report(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    report = build_report(service.db, assessment, generated_at=FIXED)
    assert report.summary.findings == 0 and report.summary.highest_severity is None
    assert "not that the target is secure" in render_html(report).decode()


def test_partial_scans_are_disclosed(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    run_now(
        service,
        service.import_scan(assessment.id, nmap_fixture("partial_truncated.xml"), run=False),
    )
    report = build_report(service.db, assessment, generated_at=FIXED)
    assert any("ended early" in n for n in report.notes)


def test_unknown_format_is_rejected(service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    from netweave.core.exceptions import ValidationError

    with pytest.raises(ValidationError, match="json or html"):
        service.start_report(assessment.id, "pdf")
