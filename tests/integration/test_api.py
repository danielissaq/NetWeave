from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from netweave.core.config import Settings
from netweave.services.app import NetWeaveApp
from netweave.web.app import create_app
from tests.conftest import MockOllama, agreeing_review, wait_for

H = {"X-NetWeave-Request": "1"}


@pytest.fixture
def api(settings: Settings, service: NetWeaveApp) -> Iterator[TestClient]:
    with TestClient(create_app(settings, service), base_url="http://127.0.0.1:8765") as client:
        yield client


def test_health(api: TestClient) -> None:
    body = api.get("/api/v1/health").json()
    assert body["status"] == "ok" and body["version"] == "10.0.0"
    names = {c["name"] for c in body["checks"]}
    assert {"Database", "Nmap", "Ollama", "Job workers", "Assessment rules"} <= names


def test_assessment_lifecycle(api: TestClient, service: NetWeaveApp) -> None:
    created = api.post(
        "/api/v1/assessments", json={"name": "Box", "scope": ["10.10.11.0/24"]}, headers=H
    )
    assert created.status_code == 201
    aid = created.json()["id"]
    assert api.get(f"/api/v1/assessments/{aid}").json()["counts"]["hosts"] == 0
    assert api.get("/api/v1/assessments/Box").json()["id"] == aid
    assert [a["id"] for a in api.get("/api/v1/assessments").json()] == [aid]

    scan = api.post(
        f"/api/v1/assessments/{aid}/scans",
        json={"target": "10.10.11.23", "profile": "quick"},
        headers=H,
    )
    assert scan.status_code == 202
    job = wait_for(service, service.db.get_job(scan.json()["id"]))
    assert job.status.value == "succeeded"
    detail = api.get(f"/api/v1/jobs/{job.id}").json()
    assert detail["is_terminal"] and detail["events"]

    targets = api.get(f"/api/v1/assessments/{aid}/targets").json()
    assert targets[0]["address"] == "10.10.11.23" and len(targets[0]["services"]) == 5
    assert api.get(f"/api/v1/assessments/{aid}/findings").json()
    assert api.get(f"/api/v1/assessments/{aid}/evidence").json()
    assert api.get(f"/api/v1/assessments/{aid}/jobs").json()

    report = api.post(f"/api/v1/assessments/{aid}/reports", json={"format": "json"}, headers=H)
    wait_for(service, service.db.get_job(report.json()["id"]))
    assert api.get(f"/api/v1/assessments/{aid}/reports").json()[0]["format"] == "json"

    analyze = api.post(f"/api/v1/assessments/{aid}/analyze", headers=H)
    assert wait_for(service, service.db.get_job(analyze.json()["id"])).status.value == "succeeded"


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ({"name": "x", "scope": ["8.8.8.8"]}, 403),
        ({"name": "x", "scope": ["not-an-ip"]}, 422),
        ({"name": "", "scope": ["10.0.0.0/8"]}, 422),
        ({"name": "x", "scope": []}, 422),
        ({"name": "x", "scope": ["10.0.0.0/8"], "extra": 1}, 422),
    ],
)
def test_invalid_assessments(api: TestClient, body: dict, status: int) -> None:  # type: ignore[type-arg]
    response = api.post("/api/v1/assessments", json=body, headers=H)
    assert response.status_code == status
    assert "error" in response.json()


def test_scan_errors(api: TestClient) -> None:
    aid = api.post(
        "/api/v1/assessments", json={"name": "Box", "scope": ["10.10.11.0/24"]}, headers=H
    ).json()["id"]
    out = api.post(f"/api/v1/assessments/{aid}/scans", json={"target": "10.10.12.1"}, headers=H)
    assert out.status_code == 403 and "outside" in out.json()["error"]
    bad = api.post(
        f"/api/v1/assessments/{aid}/scans",
        json={"target": "10.10.11.1", "ports": "1;id"},
        headers=H,
    )
    assert bad.status_code == 422
    missing = api.post(
        "/api/v1/assessments/asm_missing/scans", json={"target": "10.10.11.1"}, headers=H
    )
    assert missing.status_code == 404


def test_cancel_finished_job_conflicts(api: TestClient, service: NetWeaveApp) -> None:
    aid = api.post(
        "/api/v1/assessments", json={"name": "Box", "scope": ["10.10.11.0/24"]}, headers=H
    ).json()["id"]
    job = api.post(f"/api/v1/assessments/{aid}/analyze", headers=H).json()
    wait_for(service, service.db.get_job(job["id"]))
    response = api.post(f"/api/v1/jobs/{job['id']}/cancel", headers=H)
    assert response.status_code == 422 and "already finished" in response.json()["error"]


def test_models_and_council(api: TestClient, service: NetWeaveApp, ollama: MockOllama) -> None:
    models = api.get("/api/v1/models").json()
    assert models["reachable"] and len(models["council"]) == 3
    ollama.default = agreeing_review
    aid = api.post(
        "/api/v1/assessments", json={"name": "Box", "scope": ["10.10.11.0/24"]}, headers=H
    ).json()["id"]
    wait_for(
        service,
        service.db.get_job(
            api.post(
                f"/api/v1/assessments/{aid}/scans", json={"target": "10.10.11.23"}, headers=H
            ).json()["id"]
        ),
    )
    job = api.post(
        f"/api/v1/assessments/{aid}/council", json={"models": ["llama3.2"]}, headers=H
    ).json()
    assert wait_for(service, service.db.get_job(job["id"])).status.value == "succeeded"
    assert api.get(f"/api/v1/assessments/{aid}/reviews").json()[0]["status"] == "valid"
    ollama.reachable = False
    assert api.get("/api/v1/models").json()["reachable"] is False


def test_schema_and_unknown_routes(api: TestClient) -> None:
    assert api.get("/api/v1/schema/report").json()["title"] == "Report"
    missing = api.get("/api/v1/nothing")
    assert missing.status_code == 404 and missing.json()["error"]
    assert api.get("/api/v1/jobs/job_missing").status_code == 404
