"""Server rendered dashboard views.

Every page works without JavaScript; the small script in static/app.js only
adds live job updates, auto submit for the assessment picker and busy states
on buttons. Every visible action is backed by a working route or is shown as
disabled together with the reason.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from netweave import __version__
from netweave.core.exceptions import NetWeaveError, NotFoundError
from netweave.core.models import (
    Assessment,
    Basis,
    HealthStatus,
    Host,
    JobKind,
    JobStatus,
    ReportFormat,
    ReviewStatus,
    Service,
    Severity,
)
from netweave.core.security import redact
from netweave.engines.cyan import PROFILES
from netweave.engines.cyan.runner import is_privileged
from netweave.engines.gold import compute_consensus
from netweave.engines.purple import confidence_label, risk_score
from netweave.services.app import NetWeaveApp
from netweave.web.security import CSRF_FIELD, csrf_valid

router = APIRouter(include_in_schema=False)

NAV = [
    ("overview", "Overview", "/"),
    ("assessments", "Assessments", "/assessments"),
    ("targets", "Targets", "/targets"),
    ("services", "Services", "/services"),
    ("findings", "Findings", "/findings"),
    ("council", "AI Council", "/council"),
    ("evidence", "Evidence", "/evidence"),
    ("reports", "Reports", "/reports"),
    ("health", "Engine health", "/health"),
    ("settings", "Settings", "/settings"),
]

NOTICES = {
    "created": "Assessment created. Start a scan or import Nmap XML below.",
    "cancel": "Cancellation requested. Partial results are kept.",
}

ENGINES = [
    ("Cyan", "cyan", "Reconnaissance", "Nmap scans and XML import inside the authorized scope."),
    ("Green", "green", "Orchestration", "Jobs, scheduling, cancellation, retries and history."),
    ("Purple", "purple", "Assessment", "Evidence based findings with severity and confidence."),
    ("Gold", "gold", "AI Council", "Optional local Ollama models review the evidence."),
]

PREVIEW_LIMIT = 200_000


def _fmt_dt(value: datetime | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _fmt_bytes(size: int) -> str:
    units = ["B", "KB", "MB", "GB"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"  # pragma: no cover


_ENV = Environment(
    loader=PackageLoader("netweave.web", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_ENV.filters["dt"] = _fmt_dt
_ENV.filters["bytes"] = _fmt_bytes
_ENV.filters["redact"] = redact
_ENV.filters["confidence_label"] = confidence_label
_ENV.filters["urlquote"] = lambda v: quote(str(v), safe="")
_ENV.filters["tojson_pretty"] = lambda v: json.dumps(v, indent=2, sort_keys=True, default=str)
_ENV.globals.update(
    version=__version__,
    nav=NAV,
    severities=[s.value for s in sorted(Severity, key=lambda s: -s.rank)],
    csrf_field=CSRF_FIELD,
)


def _svc(request: Request) -> NetWeaveApp:
    service: NetWeaveApp = request.app.state.netweave
    return service


def render(
    request: Request, template: str, active: str, context: dict[str, Any], status: int = 200
) -> HTMLResponse:
    notice_key = request.query_params.get("notice", "")
    html = _ENV.get_template(template).render(
        request=request,
        active=active,
        csrf=request.state.csrf_token,
        notice=NOTICES.get(notice_key, ""),
        **context,
    )
    return HTMLResponse(html, status_code=status)


def render_error(
    request: Request, status: int, message: str, hint: str | None = None
) -> HTMLResponse:
    if not hasattr(request.state, "csrf_token"):
        request.state.csrf_token = ""
    return render(
        request,
        "error.html",
        "",
        {
            "status": status,
            "message": message,
            "hint": hint or "",
            "assessments": [],
            "current": None,
        },
        status=status,
    )


def _pick(service: NetWeaveApp, ref: str | None) -> tuple[Assessment | None, list[Assessment]]:
    assessments = service.db.list_assessments()
    if ref:
        return service.assessment(ref), assessments
    return (assessments[0] if assessments else None), assessments


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _check_csrf(request: Request, token: str) -> HTMLResponse | None:
    if csrf_valid(request, token):
        return None
    return render_error(
        request,
        403,
        "This form expired or did not come from the NetWeave dashboard.",
        "Reload the page and try again.",
    )


def _engine_states(service: NetWeaveApp) -> dict[str, tuple[str, str]]:
    order = {
        HealthStatus.OK: 0,
        HealthStatus.WARNING: 1,
        HealthStatus.UNAVAILABLE: 2,
        HealthStatus.ERROR: 3,
    }
    states: dict[str, tuple[HealthStatus, str]] = {}
    for check in service.health():
        engine = check.engine.lower()
        current = states.get(engine)
        if current is None or order[check.status] > order[current[0]]:
            states[engine] = (check.status, check.detail)
    return {k: (v[0].value, v[1]) for k, v in states.items()}


# -- overview ------------------------------------------------------------------------


@router.get("/", response_class=HTMLResponse)
def overview(request: Request, assessment: str | None = None) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, assessment)
    context: dict[str, Any] = {
        "assessments": assessments,
        "current": current,
        "engines": ENGINES,
        "engine_states": _engine_states(service),
        "recent_jobs": service.db.list_jobs(limit=8),
        "counts": None,
        "by_severity": {},
        "top_findings": [],
    }
    if current:
        findings = service.db.list_findings(current.id)
        by_severity = {s.value: 0 for s in Severity}
        for f in findings:
            by_severity[f.severity.value] += 1
        context.update(
            counts=service.db.counts(current.id),
            by_severity=by_severity,
            top_findings=findings[:5],
            max_count=max(by_severity.values()) if findings else 0,
        )
    return render(request, "overview.html", "overview", context)


# -- assessments ---------------------------------------------------------------------


def _assessments_page(
    request: Request, *, error: str = "", form: dict[str, str] | None = None, status: int = 200
) -> HTMLResponse:
    service = _svc(request)
    assessments = service.db.list_assessments()
    rows = [(a, service.db.counts(a.id)) for a in assessments]
    return render(
        request,
        "assessments.html",
        "assessments",
        {
            "assessments": assessments,
            "current": None,
            "rows": rows,
            "error": error,
            "form": form or {"name": "", "scope": "", "description": ""},
            "allow_public": service.settings.general.allow_public_targets,
        },
        status=status,
    )


@router.get("/assessments", response_class=HTMLResponse)
def assessments_view(request: Request) -> HTMLResponse:
    return _assessments_page(request)


@router.post("/assessments", response_class=HTMLResponse)
def create_assessment(
    request: Request,
    name: str = Form(""),
    scope: str = Form(""),
    description: str = Form(""),
    csrf_token: str = Form(""),
) -> Response:
    if (denied := _check_csrf(request, csrf_token)) is not None:
        return denied
    try:
        assessment = _svc(request).create_assessment(name, [scope], description)
    except NetWeaveError as exc:
        message = exc.message + (f". {exc.hint}" if exc.hint else "")
        return _assessments_page(
            request,
            error=message,
            form={"name": name, "scope": scope, "description": description},
            status=422,
        )
    return _redirect(f"/assessments/{assessment.id}?notice=created")


def _assessment_page(
    request: Request, ref: str, *, error: str = "", status: int = 200
) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, ref)
    if current is None:  # pragma: no cover - _pick raises for unknown refs
        raise NotFoundError("Assessment not found")
    nmap = service.cyan.nmap_info()
    return render(
        request,
        "assessment.html",
        "assessments",
        {
            "assessments": assessments,
            "current": current,
            "counts": service.db.counts(current.id),
            "jobs": service.db.list_jobs(assessment_id=current.id, limit=25),
            "profiles": PROFILES,
            "default_profile": service.settings.scan.default_profile,
            "nmap": nmap,
            "privileged": is_privileged(),
            "error": error,
            "max_import_mb": service.settings.limits.max_import_bytes // (1024 * 1024),
        },
        status=status,
    )


@router.get("/assessments/{ref}", response_class=HTMLResponse)
def assessment_view(request: Request, ref: str) -> HTMLResponse:
    return _assessment_page(request, ref)


@router.post("/assessments/{ref}/scan", response_class=HTMLResponse)
def start_scan(
    request: Request,
    ref: str,
    target: str = Form(""),
    profile: str = Form("standard"),
    ports: str = Form(""),
    os_detection: str = Form(""),
    csrf_token: str = Form(""),
) -> Response:
    if (denied := _check_csrf(request, csrf_token)) is not None:
        return denied
    try:
        job = _svc(request).start_scan(
            ref,
            target,
            profile=profile,
            ports=ports.strip() or None,
            os_detection=bool(os_detection),
        )
    except NotFoundError:
        raise
    except NetWeaveError as exc:
        return _assessment_page(request, ref, error=str(exc), status=422)
    return _redirect(f"/jobs/{job.id}")


@router.post("/assessments/{ref}/import", response_class=HTMLResponse)
async def import_scan(
    request: Request,
    ref: str,
    file: Annotated[UploadFile, File()],
    csrf_token: Annotated[str, Form()] = "",
) -> Response:
    if (denied := _check_csrf(request, csrf_token)) is not None:
        return denied
    service = _svc(request)
    limit = service.settings.limits.max_import_bytes
    data = await file.read(limit + 1)
    try:
        job = service.import_scan(ref, data, file.filename or "upload.xml")
    except NotFoundError:
        raise
    except NetWeaveError as exc:
        return _assessment_page(request, ref, error=str(exc), status=422)
    return _redirect(f"/jobs/{job.id}")


@router.post("/assessments/{ref}/analyze", response_class=HTMLResponse)
def start_analysis(request: Request, ref: str, csrf_token: str = Form("")) -> Response:
    if (denied := _check_csrf(request, csrf_token)) is not None:
        return denied
    job = _svc(request).start_analysis(ref)
    return _redirect(f"/jobs/{job.id}")


# -- inventory -----------------------------------------------------------------------


@router.get("/targets", response_class=HTMLResponse)
def targets_view(request: Request, assessment: str | None = None) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, assessment)
    hosts: list[Host] = []
    per_host: dict[str, list[Service]] = {}
    findings_per_host: dict[str, dict[str, Any]] = {}
    if current:
        hosts = service.db.list_hosts(current.id)
        for svc in service.db.list_services(current.id):
            per_host.setdefault(svc.host_id, []).append(svc)
        for f in service.db.list_findings(current.id):
            entry = findings_per_host.setdefault(f.host_id, {"count": 0, "worst": None})
            entry["count"] += 1
            if entry["worst"] is None or f.severity.rank > Severity(entry["worst"]).rank:
                entry["worst"] = f.severity.value
    return render(
        request,
        "targets.html",
        "targets",
        {
            "assessments": assessments,
            "current": current,
            "hosts": hosts,
            "per_host": per_host,
            "findings_per_host": findings_per_host,
        },
    )


@router.get("/services", response_class=HTMLResponse)
def services_view(request: Request, assessment: str | None = None, q: str = "") -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, assessment)
    rows = []
    if current:
        hosts = {h.id: h for h in service.db.list_hosts(current.id)}
        needle = q.strip().lower()
        for svc in service.db.list_services(current.id):
            host = hosts.get(svc.host_id)
            address = host.address if host else ""
            haystack = f"{address} {svc.port} {svc.name} {svc.display_version}".lower()
            if needle and needle not in haystack:
                continue
            rows.append((host, svc))
    return render(
        request,
        "services.html",
        "services",
        {"assessments": assessments, "current": current, "rows": rows, "q": q},
    )


# -- findings ------------------------------------------------------------------------


@router.get("/findings", response_class=HTMLResponse)
def findings_view(
    request: Request, assessment: str | None = None, severity: str = "", basis: str = ""
) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, assessment)
    findings, hosts, consensus = [], {}, {}
    min_sev = Severity(severity) if severity in {s.value for s in Severity} else None
    basis_filter = basis if basis in {b.value for b in Basis} else ""
    if current:
        findings = service.db.list_findings(current.id, min_severity=min_sev)
        if basis_filter:
            findings = [f for f in findings if f.basis.value == basis_filter]
        hosts = {h.id: h for h in service.db.list_hosts(current.id)}
        consensus = compute_consensus(service.latest_reviews(current.id))
    return render(
        request,
        "findings.html",
        "findings",
        {
            "assessments": assessments,
            "current": current,
            "findings": findings,
            "hosts": hosts,
            "consensus": consensus,
            "severity": min_sev.value if min_sev else "",
            "basis": basis_filter,
            "bases": [b.value for b in Basis],
        },
    )


@router.get("/findings/{finding_id}", response_class=HTMLResponse)
def finding_view(request: Request, finding_id: str) -> HTMLResponse:
    service = _svc(request)
    finding = service.db.get_finding(finding_id)
    current, assessments = _pick(service, finding.assessment_id)
    if current is None:  # pragma: no cover - _pick raises for unknown refs
        raise NotFoundError("Assessment not found")
    host = service.db.get_host(finding.host_id)
    svc = service.db.get_service(finding.service_id) if finding.service_id else None
    evidence = []
    for evidence_id in finding.evidence_ids:
        try:
            evidence.append(service.db.get_evidence(evidence_id))
        except NotFoundError:
            continue
    opinions = []
    for review in service.latest_reviews(current.id):
        if review.status is ReviewStatus.VALID and review.output:
            for op in review.output.get("finding_opinions", []):
                if op["finding_id"] == finding.id:
                    opinions.append((review, op))
    return render(
        request,
        "finding.html",
        "findings",
        {
            "assessments": assessments,
            "current": current,
            "finding": finding,
            "host": host,
            "service": svc,
            "evidence": evidence,
            "opinions": opinions,
            "risk": risk_score(finding.severity, finding.confidence),
        },
    )


# -- AI council ----------------------------------------------------------------------


@router.get("/council", response_class=HTMLResponse)
def council_view(request: Request, assessment: str | None = None) -> HTMLResponse:
    return _council_page(request, assessment)


def _council_page(
    request: Request, assessment: str | None, *, error: str = "", status: int = 200
) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, assessment)
    gold = service.gold.status()
    reviews, consensus, findings, history = [], {}, {}, []
    if current:
        reviews = service.latest_reviews(current.id)
        consensus = compute_consensus(reviews)
        findings = {f.id: f for f in service.db.list_findings(current.id)}
        history = [
            j
            for j in service.db.list_jobs(assessment_id=current.id, limit=50)
            if j.kind is JobKind.AI_REVIEW
        ]
    council_models = {m.model for m, _ in gold.council}
    return render(
        request,
        "council.html",
        "council",
        {
            "assessments": assessments,
            "current": current,
            "gold": gold,
            "reviews": reviews,
            "consensus": consensus,
            "findings": findings,
            "history": history,
            "council_models": council_models,
            "error": error,
            "has_targets": bool(current and service.db.counts(current.id)["hosts"]),
        },
        status=status,
    )


@router.post("/assessments/{ref}/council", response_class=HTMLResponse)
async def start_council(request: Request, ref: str) -> Response:
    form = await request.form()
    if (denied := _check_csrf(request, str(form.get(CSRF_FIELD, "")))) is not None:
        return denied
    models = [str(m) for m in form.getlist("models")]
    try:
        job = _svc(request).start_ai_review(ref, models)
    except NotFoundError:
        raise
    except NetWeaveError as exc:
        return _council_page(request, ref, error=str(exc), status=422)
    return _redirect(f"/jobs/{job.id}")


# -- evidence ------------------------------------------------------------------------


@router.get("/evidence", response_class=HTMLResponse)
def evidence_view(request: Request, assessment: str | None = None) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, assessment)
    items = service.db.list_evidence(current.id) if current else []
    return render(
        request,
        "evidence.html",
        "evidence",
        {"assessments": assessments, "current": current, "items": items},
    )


@router.get("/evidence/{evidence_id}", response_class=HTMLResponse)
def evidence_item(request: Request, evidence_id: str) -> HTMLResponse:
    service = _svc(request)
    item = service.db.get_evidence(evidence_id)
    current, assessments = _pick(service, item.assessment_id)
    intact = service.evidence.verify(item)
    preview = ""
    truncated = False
    if intact:
        raw = service.evidence.read_bytes(item, limit=PREVIEW_LIMIT + 1)
        truncated = len(raw) > PREVIEW_LIMIT
        preview = redact(raw[:PREVIEW_LIMIT].decode("utf-8", errors="replace"))
    services = [s for s in service.db.list_services(item.assessment_id) if s.evidence_id == item.id]
    return render(
        request,
        "evidence_item.html",
        "evidence",
        {
            "assessments": assessments,
            "current": current,
            "item": item,
            "intact": intact,
            "preview": preview,
            "truncated": truncated,
            "linked_services": services,
        },
    )


@router.get("/evidence/{evidence_id}/download")
def evidence_download(request: Request, evidence_id: str) -> Response:
    service = _svc(request)
    item = service.db.get_evidence(evidence_id)
    path = service.evidence.path_for(item)
    if not path.exists():
        raise NotFoundError("The evidence file is missing from the data directory")
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=f"{item.id}{path.suffix}",
        content_disposition_type="attachment",
    )


# -- reports -------------------------------------------------------------------------


def _reports_page(
    request: Request, assessment: str | None, *, error: str = "", status: int = 200
) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, assessment)
    records = service.db.list_reports(current.id) if current else []
    return render(
        request,
        "reports.html",
        "reports",
        {
            "assessments": assessments,
            "current": current,
            "records": records,
            "error": error,
            "has_reviews": bool(current and service.db.counts(current.id)["ai_reviews"]),
        },
        status=status,
    )


@router.get("/reports", response_class=HTMLResponse)
def reports_view(request: Request, assessment: str | None = None) -> HTMLResponse:
    return _reports_page(request, assessment)


@router.post("/assessments/{ref}/reports", response_class=HTMLResponse)
def generate_report(
    request: Request,
    ref: str,
    format: str = Form("html"),
    include_ai: str = Form(""),
    csrf_token: str = Form(""),
) -> Response:
    if (denied := _check_csrf(request, csrf_token)) is not None:
        return denied
    try:
        job = _svc(request).start_report(ref, format, include_ai=bool(include_ai))
    except NotFoundError:
        raise
    except NetWeaveError as exc:
        return _reports_page(request, ref, error=str(exc), status=422)
    return _redirect(f"/jobs/{job.id}")


@router.get("/reports/{report_id}/download")
def report_download(request: Request, report_id: str) -> Response:
    service = _svc(request)
    record = service.db.get_report(report_id)
    path = service.reports.path_for(record)
    if not path.exists():
        raise NotFoundError("The report file is missing from the data directory")
    media = "application/json" if record.format is ReportFormat.JSON else "text/html"
    return FileResponse(
        path,
        media_type=media,
        filename=f"netweave-{record.assessment_id}-{record.id}.{record.format.value}",
        content_disposition_type="attachment",
    )


@router.get("/reports/{report_id}/view")
def report_view(request: Request, report_id: str) -> Response:
    service = _svc(request)
    record = service.db.get_report(report_id)
    path = service.reports.path_for(record)
    if not path.exists():
        raise NotFoundError("The report file is missing from the data directory")
    if record.format is ReportFormat.JSON:
        return Response(path.read_bytes(), media_type="application/json")
    response = Response(path.read_bytes(), media_type="text/html; charset=utf-8")
    # The report has no scripts; this policy guarantees it cannot run any.
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"
    )
    return response


# -- jobs ----------------------------------------------------------------------------


@router.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_view(request: Request, job_id: str) -> HTMLResponse:
    service = _svc(request)
    job = service.db.get_job(job_id)
    current, assessments = _pick(service, job.assessment_id)
    return render(
        request,
        "job.html",
        "assessments",
        {
            "assessments": assessments,
            "current": current,
            "job": job,
            "events": service.db.job_events(job.id),
        },
    )


@router.post("/jobs/{job_id}/cancel", response_class=HTMLResponse)
def cancel_job(request: Request, job_id: str, csrf_token: str = Form("")) -> Response:
    if (denied := _check_csrf(request, csrf_token)) is not None:
        return denied
    service = _svc(request)
    try:
        service.cancel_job(job_id)
    except NotFoundError:
        raise
    except NetWeaveError as exc:
        return render_error(request, 409, exc.message, exc.hint)
    return _redirect(f"/jobs/{job_id}?notice=cancel")


# -- health and settings -------------------------------------------------------------


@router.get("/health", response_class=HTMLResponse)
def health_view(request: Request) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, None)
    gold = service.gold.status()
    return render(
        request,
        "health.html",
        "health",
        {
            "assessments": assessments,
            "current": current,
            "checks": service.health(),
            "engines": ENGINES,
            "gold": gold,
            "running": service.db.list_jobs(statuses=[JobStatus.RUNNING, JobStatus.QUEUED]),
        },
    )


@router.get("/settings", response_class=HTMLResponse)
def settings_view(request: Request) -> HTMLResponse:
    service = _svc(request)
    current, assessments = _pick(service, None)
    settings = service.settings
    return render(
        request,
        "settings.html",
        "settings",
        {
            "assessments": assessments,
            "current": current,
            "settings": settings.redacted_dict(),
            "source": settings.source,
            "paths": {
                "Database": settings.database_path,
                "Evidence": settings.evidence_dir,
                "Reports": settings.reports_dir,
                "Logs": settings.log_dir,
            },
        },
    )
