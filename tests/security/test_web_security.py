"""Dashboard and API security boundaries."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from netweave.core.config import Settings
from netweave.core.models import Evidence, EvidenceKind, new_id, utcnow
from netweave.services.app import NetWeaveApp
from netweave.web.app import create_app
from tests.conftest import nmap_fixture, run_now


@pytest.fixture
def web(settings: Settings, service: NetWeaveApp) -> Iterator[TestClient]:
    with TestClient(create_app(settings, service), base_url="http://127.0.0.1:8765") as client:
        client.get("/")
        yield client


@pytest.mark.parametrize(
    "host", ["evil.example", "attacker.com:8765", "192.168.1.10", "127.0.0.1.nip.io"]
)
def test_dns_rebinding_hosts_are_refused(
    settings: Settings, service: NetWeaveApp, host: str
) -> None:
    with TestClient(create_app(settings, service), base_url=f"http://{host}") as client:
        response = client.get("/")
    assert response.status_code == 400
    assert "Invalid Host header" in response.text


@pytest.mark.parametrize("host", ["127.0.0.1:8765", "localhost:8765", "[::1]:8765"])
def test_local_hosts_are_accepted(settings: Settings, service: NetWeaveApp, host: str) -> None:
    with TestClient(create_app(settings, service), base_url=f"http://{host}") as client:
        assert client.get("/").status_code == 200


POST_FORMS = [
    ("/assessments", {"name": "x", "scope": "10.0.0.0/8"}),
    ("/assessments/{aid}/scan", {"target": "10.10.11.5"}),
    ("/assessments/{aid}/analyze", {}),
    ("/assessments/{aid}/council", {}),
    ("/assessments/{aid}/reports", {"format": "json"}),
    ("/jobs/{jid}/cancel", {}),
]


@pytest.mark.parametrize(("path", "data"), POST_FORMS)
def test_every_form_requires_csrf_token(
    web: TestClient, service: NetWeaveApp, assessment, path: str, data: dict
) -> None:  # type: ignore[no-untyped-def, type-arg]
    job = service.start_analysis(assessment.id, run=False)
    url = path.format(aid=assessment.id, jid=job.id)
    for token in (None, "wrong-token-value-that-is-long-enough-000000"):
        payload = dict(data)
        if token:
            payload["csrf_token"] = token
        response = web.post(url, data=payload, follow_redirects=False)
        assert response.status_code == 403, url
    assert service.db.get_job(job.id).status.value == "queued"


def test_import_requires_csrf_token(web: TestClient, assessment) -> None:  # type: ignore[no-untyped-def]
    response = web.post(
        f"/assessments/{assessment.id}/import",
        files={"file": ("x.xml", nmap_fixture("linux_ctf.xml"), "text/xml")},
    )
    assert response.status_code == 403


def test_csrf_cookie_flags(settings: Settings, service: NetWeaveApp) -> None:
    with TestClient(create_app(settings, service), base_url="http://127.0.0.1") as client:
        cookie = client.get("/").headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/api/v1/assessments", {"name": "x", "scope": ["10.0.0.0/8"]}),
        ("/api/v1/jobs/job_x/cancel", {}),
    ],
)
def test_api_writes_require_custom_header(web: TestClient, path: str, body: dict) -> None:  # type: ignore[type-arg]
    response = web.post(path, json=body)
    assert response.status_code == 403
    assert "X-NetWeave-Request" in response.text


def test_security_headers(web: TestClient) -> None:
    response = web.get("/")
    csp = response.headers["content-security-policy"]
    assert (
        "script-src 'self'" in csp
        and "unsafe-inline" not in csp
        and "frame-ancestors 'none'" in csp
    )
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "access-control-allow-origin" not in response.headers
    assert web.get("/api/v1/health").headers["cache-control"] == "no-store"


def test_cors_preflight_is_not_approved(web: TestClient) -> None:
    response = web.options(
        "/api/v1/assessments",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-netweave-request",
        },
    )
    assert "access-control-allow-origin" not in response.headers


def test_no_inline_scripts_or_styles_in_dashboard(
    web: TestClient, service: NetWeaveApp, populated
) -> None:  # type: ignore[no-untyped-def]
    for path in ("/", "/findings", "/services", "/council", "/assessments"):
        html = web.get(
            path, params={"assessment": populated.id} if path != "/assessments" else None
        ).text
        assert "<script>" not in html and " style=" not in html and "onclick" not in html.lower()


def test_hostile_scan_content_is_escaped(web: TestClient, service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    run_now(service, service.import_scan(assessment.id, nmap_fixture("mixed_scope.xml"), run=False))
    for path in ("/services", "/findings"):
        html = web.get(path, params={"assessment": assessment.id}).text
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_evidence_path_traversal_is_blocked(
    web: TestClient, service: NetWeaveApp, assessment
) -> None:  # type: ignore[no-untyped-def]
    evil = Evidence(
        id=new_id("ev"),
        assessment_id=assessment.id,
        kind=EvidenceKind.NMAP_XML,
        filename="../../../../etc/passwd",
        media_type="text/plain",
        sha256="0" * 64,
        size=1,
        created_at=utcnow(),
    )
    service.db.insert_evidence(evil)
    assert web.get(f"/evidence/{evil.id}/download").status_code == 422
    assert web.get(f"/evidence/{evil.id}").status_code == 422


def test_report_view_is_sandboxed(web: TestClient, service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    job = run_now(service, service.start_report(populated.id, "html", run=False))
    response = web.get(f"/reports/{job.result['report_id']}/view")
    csp = response.headers["content-security-policy"]
    assert "sandbox" in csp and "script-src" not in csp and "default-src 'none'" in csp


def test_oversized_upload_is_refused(settings: Settings, service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    small = settings.model_copy(
        update={"limits": settings.limits.model_copy(update={"max_import_bytes": 2048})}
    )
    service.settings = small
    with TestClient(create_app(small, service), base_url="http://127.0.0.1") as client:
        client.get("/")
        response = client.post(
            f"/assessments/{assessment.id}/import",
            data={"csrf_token": client.cookies.get("nw_csrf")},
            files={"file": ("big.xml", b"<nmaprun>" + b"x" * 5000, "text/xml")},
        )
    assert response.status_code == 422 and "import limit" in response.text


def test_query_parameters_are_not_reflected_as_messages(web: TestClient) -> None:
    html = web.get("/council", params={"error": "<b>pwned</b>", "notice": "<i>x</i>"}).text
    assert "pwned" not in html and "<i>x</i>" not in html
