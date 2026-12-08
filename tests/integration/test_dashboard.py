"""Every dashboard view and form, through the real FastAPI app."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from netweave.core.config import GeneralSettings, ScanSettings, Settings
from netweave.services.app import NetWeaveApp
from netweave.web.app import create_app
from tests.conftest import MockOllama, agreeing_review, nmap_fixture, run_now, wait_for

VIEWS = [
    "/",
    "/assessments",
    "/targets",
    "/services",
    "/findings",
    "/council",
    "/evidence",
    "/reports",
    "/health",
    "/settings",
]


@pytest.fixture
def web(settings: Settings, service: NetWeaveApp) -> Iterator[TestClient]:
    with TestClient(create_app(settings, service), base_url="http://127.0.0.1:8765") as client:
        client.get("/")  # obtain the CSRF cookie
        yield client


def token(client: TestClient) -> str:
    return str(client.cookies.get("nw_csrf"))


@pytest.mark.parametrize("path", VIEWS)
def test_views_render_with_no_data(web: TestClient, path: str) -> None:
    response = web.get(path)
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    if path not in ("/health", "/settings", "/assessments", "/"):
        assert (
            "No assessment yet" in response.text
            or "Create an assessment" in response.text
            or "AI Council" in response.text
        )


@pytest.mark.parametrize("path", VIEWS)
def test_views_render_with_data(
    web: TestClient, service: NetWeaveApp, populated, path: str
) -> None:  # type: ignore[no-untyped-def]
    response = web.get(
        path,
        params={"assessment": populated.id}
        if path not in ("/assessments", "/health", "/settings")
        else None,
    )
    assert response.status_code == 200
    assert 'aria-current="page"' in response.text


def test_navigation_marks_the_current_view(web: TestClient) -> None:
    html = web.get("/findings").text
    assert re.search(r'href="/findings"[^>]*aria-current="page"', html)


def test_create_assessment_flow(web: TestClient, service: NetWeaveApp) -> None:
    response = web.post(
        "/assessments",
        data={
            "name": "Lantern",
            "scope": "10.10.11.0/24, 10.10.10.5",
            "description": "box",
            "csrf_token": token(web),
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    page = web.get(response.headers["location"])
    assert "Assessment created" in page.text
    assert "10.10.10.5/32, 10.10.11.0/24" in page.text


def test_create_assessment_validation_error_keeps_input(web: TestClient) -> None:
    response = web.post(
        "/assessments", data={"name": "Pub", "scope": "8.8.8.0/24", "csrf_token": token(web)}
    )
    assert response.status_code == 422
    assert "public internet" in response.text
    assert 'value="Pub"' in response.text and 'value="8.8.8.0/24"' in response.text


def test_import_scan_and_view_results(web: TestClient, service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    response = web.post(
        f"/assessments/{assessment.id}/import",
        data={"csrf_token": token(web)},
        files={"file": ("lantern.xml", nmap_fixture("linux_ctf.xml"), "text/xml")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    job_id = response.headers["location"].rsplit("/", 1)[1]
    wait_for(service, service.db.get_job(job_id))
    job_page = web.get(f"/jobs/{job_id}").text
    assert "succeeded" in job_page and "View findings" in job_page
    findings = web.get("/findings", params={"assessment": assessment.id}).text
    assert "Anonymous FTP login allowed" in findings
    filtered = web.get(
        "/findings", params={"assessment": assessment.id, "severity": "critical"}
    ).text
    assert "Anonymous FTP" in filtered and "SSH service exposed" not in filtered
    by_basis = web.get(
        "/findings", params={"assessment": assessment.id, "basis": "hypothesis"}
    ).text
    assert "Redis may accept" in by_basis and "Anonymous FTP" not in by_basis
    services = web.get("/services", params={"assessment": assessment.id, "q": "redis"}).text
    assert "6379/tcp" in services and "22/tcp" not in services
    finding = service.db.list_findings(assessment.id)[0]
    detail = web.get(f"/findings/{finding.id}").text
    assert finding.remediation[:30] in detail and "Manual verification" in detail


def test_import_rejects_non_xml(web: TestClient, assessment) -> None:  # type: ignore[no-untyped-def]
    response = web.post(
        f"/assessments/{assessment.id}/import",
        data={"csrf_token": token(web)},
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert response.status_code == 422 and "does not look like Nmap XML" in response.text


def test_scan_form_success_and_errors(web: TestClient, service: NetWeaveApp, assessment) -> None:  # type: ignore[no-untyped-def]
    ok = web.post(
        f"/assessments/{assessment.id}/scan",
        data={"target": "10.10.11.23", "profile": "quick", "csrf_token": token(web)},
        follow_redirects=False,
    )
    assert ok.status_code == 303
    wait_for(service, service.db.get_job(ok.headers["location"].rsplit("/", 1)[1]))
    out = web.post(
        f"/assessments/{assessment.id}/scan",
        data={"target": "192.168.50.1", "profile": "quick", "csrf_token": token(web)},
    )
    assert out.status_code == 422 and "outside the authorized scope" in out.text


def test_scan_disabled_when_nmap_missing(tmp_path: Path, ollama: MockOllama) -> None:
    settings = Settings(
        general=GeneralSettings(data_dir=tmp_path / "d"), scan=ScanSettings(nmap_path="/no/nmap")
    )
    app = NetWeaveApp(settings, client_factory=ollama.factory())
    try:
        a = app.create_assessment("x", ["10.10.11.0/24"])
        with TestClient(create_app(settings, app), base_url="http://127.0.0.1") as client:
            html = client.get(f"/assessments/{a.id}").text
            assert "Scanning is unavailable" in html
            assert re.search(r"<fieldset\s+disabled", html)
            assert "Import Nmap XML" in html
    finally:
        app.close()


def test_council_page_states(
    web: TestClient, service: NetWeaveApp, populated, ollama: MockOllama
) -> None:  # type: ignore[no-untyped-def]
    html = web.get("/council", params={"assessment": populated.id}).text
    assert "Battle Mage" in html and "Start review" in html
    ollama.default = agreeing_review
    response = web.post(
        f"/assessments/{populated.id}/council",
        data={"csrf_token": token(web), "models": ["llama3.2:latest", "mistral:latest"]},
        follow_redirects=False,
    )
    assert response.status_code == 303
    wait_for(service, service.db.get_job(response.headers["location"].rsplit("/", 1)[1]))
    html = web.get("/council", params={"assessment": populated.id}).text
    assert (
        "AI generated content" in html and "Model comparison" in html and "llama3.2:latest" in html
    )
    ollama.reachable = False
    html = web.get("/council", params={"assessment": populated.id}).text
    assert "Ollama is not reachable" in html and "Start review" not in html


def test_report_generation_and_download(web: TestClient, service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    response = web.post(
        f"/assessments/{populated.id}/reports",
        data={"format": "html", "csrf_token": token(web)},
        follow_redirects=False,
    )
    job = wait_for(service, service.db.get_job(response.headers["location"].rsplit("/", 1)[1]))
    rid = job.result["report_id"]
    assert rid in web.get("/reports", params={"assessment": populated.id}).text
    view = web.get(f"/reports/{rid}/view")
    assert view.status_code == 200 and "sandbox" in view.headers["content-security-policy"]
    download = web.get(f"/reports/{rid}/download")
    assert "attachment" in download.headers["content-disposition"]


def test_evidence_views(web: TestClient, service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    item = service.db.list_evidence(populated.id)[0]
    html = web.get(f"/evidence/{item.id}").text
    assert "file matches the recorded hash" in html
    assert "hunter2" not in html  # preview is redacted
    raw = web.get(f"/evidence/{item.id}/download")
    assert raw.status_code == 200 and raw.content == service.evidence.read_bytes(item)
    service.evidence.path_for(item).write_bytes(b"tampered")
    assert "changed after collection" in web.get(f"/evidence/{item.id}").text


def test_job_page_cancel(web: TestClient, service: NetWeaveApp, assessment, fake_nmap) -> None:  # type: ignore[no-untyped-def]
    fake_nmap.configure("hang", fixture="partial_truncated.xml")
    job = service.start_scan(assessment.id, "10.10.11.0/28")
    html = web.get(f"/jobs/{job.id}").text
    assert "Cancel job" in html and "data-job" in html
    response = web.post(
        f"/jobs/{job.id}/cancel", data={"csrf_token": token(web)}, follow_redirects=False
    )
    assert response.status_code == 303
    finished = wait_for(service, job)
    assert finished.status.value == "cancelled"
    page = web.get(response.headers["location"]).text
    assert "Cancellation requested" in page and "Cancel job" not in page


def test_unknown_pages_render_friendly_errors(web: TestClient) -> None:
    for path in (
        "/nope",
        "/findings/fnd_missing",
        "/jobs/job_missing",
        "/assessments/asm_missing",
        "/evidence/ev_missing",
    ):
        response = web.get(path)
        assert response.status_code == 404
        assert "Back to the overview" in response.text


def test_static_assets(web: TestClient) -> None:
    assert web.get("/static/app.css").status_code == 200
    assert web.get("/static/app.js").status_code == 200
    assert web.get("/static/favicon.svg").status_code == 200


def test_settings_view_is_read_only(web: TestClient) -> None:
    html = web.get("/settings").text
    assert "read only" in html and "<form" not in html.split("<main", 1)[1]


def test_every_form_posts_to_an_existing_route(
    web: TestClient, service: NetWeaveApp, populated, ollama
) -> None:  # type: ignore[no-untyped-def]
    """No decorative buttons: every form action on every page is a real route."""
    app_routes: set[str] = set()
    pending = list(web.app.routes)  # type: ignore[attr-defined]
    while pending:
        route = pending.pop()
        if hasattr(route, "original_router"):  # FastAPI keeps included routers nested
            pending.extend(route.original_router.routes)
        elif getattr(route, "path", None):
            app_routes.add(route.path)
    assert "/assessments/{ref}/scan" in app_routes
    patterns = [re.compile("^" + re.sub(r"\{[^}]+\}", r"[^/]+", p) + "$") for p in app_routes]
    job = run_now(service, service.start_analysis(populated.id, run=False))
    pages = [*VIEWS, f"/assessments/{populated.id}", f"/jobs/{job.id}"]
    for page in pages:
        html = web.get(
            page, params={"assessment": populated.id} if page in VIEWS[2:8] else None
        ).text
        for action in re.findall(r'<form[^>]*action="([^"]+)"', html):
            assert any(p.match(action) for p in patterns), (
                f"{page}: form action {action} has no route"
            )
