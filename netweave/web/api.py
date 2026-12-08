"""JSON API, version 1. Used by the dashboard's scripts and by external tools.

State changing requests must send ``X-NetWeave-Request: 1`` (see web/security.py).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from netweave import __version__
from netweave.core.models import HealthStatus, Job
from netweave.services.app import NetWeaveApp
from netweave.services.reporting import report_json_schema

router = APIRouter(prefix="/api/v1", tags=["api"])


def _svc(request: Request) -> NetWeaveApp:
    service: NetWeaveApp = request.app.state.netweave
    return service


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssessmentIn(_In):
    name: str = Field(min_length=1, max_length=120)
    scope: list[str] = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=2000)


class ScanIn(_In):
    target: str = Field(min_length=1, max_length=255)
    profile: str | None = None
    ports: str | None = Field(default=None, max_length=200)
    os_detection: bool | None = None


class CouncilIn(_In):
    models: list[str] = Field(default_factory=list, max_length=10)


class ReportIn(_In):
    format: str = "json"
    include_ai: bool = True


def _job(job: Job, service: NetWeaveApp, *, events: bool = False) -> dict[str, Any]:
    data = job.model_dump(mode="json")
    data["duration_seconds"] = job.duration_seconds
    data["is_terminal"] = job.status.is_terminal
    if events:
        data["events"] = [e.model_dump(mode="json") for e in service.db.job_events(job.id)]
    return data


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    checks = _svc(request).health()
    degraded = any(c.status in (HealthStatus.ERROR,) for c in checks)
    return {
        "status": "error" if degraded else "ok",
        "version": __version__,
        "checks": [c.model_dump(mode="json") for c in checks],
    }


@router.get("/assessments")
def list_assessments(request: Request) -> list[dict[str, Any]]:
    service = _svc(request)
    return [
        {**a.model_dump(mode="json"), "counts": service.db.counts(a.id)}
        for a in service.db.list_assessments()
    ]


@router.post("/assessments", status_code=201)
def create_assessment(request: Request, body: AssessmentIn) -> dict[str, Any]:
    assessment = _svc(request).create_assessment(body.name, body.scope, body.description)
    return assessment.model_dump(mode="json")


@router.get("/assessments/{ref}")
def get_assessment(request: Request, ref: str) -> dict[str, Any]:
    service = _svc(request)
    assessment = service.assessment(ref)
    return {**assessment.model_dump(mode="json"), "counts": service.db.counts(assessment.id)}


@router.get("/assessments/{ref}/targets")
def targets(request: Request, ref: str) -> list[dict[str, Any]]:
    service = _svc(request)
    assessment = service.assessment(ref)
    services = service.db.list_services(assessment.id)
    return [
        {
            **h.model_dump(mode="json"),
            "services": [s.model_dump(mode="json") for s in services if s.host_id == h.id],
        }
        for h in service.db.list_hosts(assessment.id)
    ]


@router.get("/assessments/{ref}/findings")
def findings(request: Request, ref: str) -> list[dict[str, Any]]:
    service = _svc(request)
    assessment = service.assessment(ref)
    return [f.model_dump(mode="json") for f in service.db.list_findings(assessment.id)]


@router.get("/assessments/{ref}/evidence")
def evidence(request: Request, ref: str) -> list[dict[str, Any]]:
    service = _svc(request)
    assessment = service.assessment(ref)
    return [e.model_dump(mode="json") for e in service.db.list_evidence(assessment.id)]


@router.get("/assessments/{ref}/reviews")
def reviews(request: Request, ref: str) -> list[dict[str, Any]]:
    service = _svc(request)
    assessment = service.assessment(ref)
    return [r.model_dump(mode="json") for r in service.db.list_reviews(assessment.id)]


@router.get("/assessments/{ref}/reports")
def reports(request: Request, ref: str) -> list[dict[str, Any]]:
    service = _svc(request)
    assessment = service.assessment(ref)
    return [r.model_dump(mode="json") for r in service.db.list_reports(assessment.id)]


@router.get("/assessments/{ref}/jobs")
def assessment_jobs(request: Request, ref: str) -> list[dict[str, Any]]:
    service = _svc(request)
    assessment = service.assessment(ref)
    return [_job(j, service) for j in service.db.list_jobs(assessment_id=assessment.id)]


@router.post("/assessments/{ref}/scans", status_code=202)
def start_scan(request: Request, ref: str, body: ScanIn) -> dict[str, Any]:
    service = _svc(request)
    job = service.start_scan(
        ref, body.target, profile=body.profile, ports=body.ports, os_detection=body.os_detection
    )
    return _job(job, service)


@router.post("/assessments/{ref}/analyze", status_code=202)
def start_analysis(request: Request, ref: str) -> dict[str, Any]:
    service = _svc(request)
    return _job(service.start_analysis(ref), service)


@router.post("/assessments/{ref}/council", status_code=202)
def start_council(request: Request, ref: str, body: CouncilIn) -> dict[str, Any]:
    service = _svc(request)
    return _job(service.start_ai_review(ref, body.models), service)


@router.post("/assessments/{ref}/reports", status_code=202)
def start_report(request: Request, ref: str, body: ReportIn) -> dict[str, Any]:
    service = _svc(request)
    return _job(service.start_report(ref, body.format, include_ai=body.include_ai), service)


@router.get("/jobs/{job_id}")
def get_job(request: Request, job_id: str) -> dict[str, Any]:
    service = _svc(request)
    return _job(service.db.get_job(job_id), service, events=True)


@router.post("/jobs/{job_id}/cancel")
def cancel_job(request: Request, job_id: str) -> dict[str, Any]:
    service = _svc(request)
    return _job(service.cancel_job(job_id), service)


@router.get("/models")
def models(request: Request) -> dict[str, Any]:
    status = _svc(request).gold.status()
    return {
        "enabled": status.enabled,
        "reachable": status.reachable,
        "version": status.version,
        "detail": status.detail,
        "models": [m.__dict__ for m in status.models],
        "council": [
            {"model": m.model, "role": m.role, "weight": m.weight, "installed": ok}
            for m, ok in status.council
        ],
    }


@router.get("/schema/report")
def schema() -> dict[str, Any]:
    return report_json_schema()
