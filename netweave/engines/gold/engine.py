"""Gold engine: the local AI council.

Each council member (an Ollama model) independently reviews the collected
evidence and the Purple findings and returns structured JSON. Answers are
validated against a schema and against the evidence; an answer that cites
anything that does not exist is rejected. The council never runs commands
and its output is always labelled as AI generated.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from netweave.core.config import CouncilMember, Settings
from netweave.core.database import Database
from netweave.core.exceptions import (
    AIResponseError,
    DependencyUnavailable,
    NetWeaveError,
    TransientError,
    ValidationError,
)
from netweave.core.jobs import JobContext
from netweave.core.logging import get_logger
from netweave.core.models import (
    AIReview,
    Assessment,
    EvidenceKind,
    Finding,
    Host,
    ReviewStatus,
    Service,
    Severity,
    new_id,
    utcnow,
)
from netweave.core.security import redact
from netweave.engines.gold.client import ModelInfo, OllamaClient
from netweave.engines.gold.schema import output_json_schema, validate_output
from netweave.services.evidence import EvidenceStore

log = get_logger("gold")

SYSTEM_PROMPT = """You are a member of the NetWeave AI Council, assisting an authorized CTF \
or lab security assessment. You receive facts collected by Nmap and findings produced by \
deterministic rules.

Rules you must follow:
1. Use only the facts provided. Do not invent hosts, ports, software versions, CVE numbers, \
credentials or vulnerabilities.
2. Refer to findings by their exact finding_id and to evidence by the exact service_id, \
host_id or finding_id shown. Every hypothesis must cite at least one of these ids.
3. For each finding, say whether you agree with it, suggest a severity \
(info, low, medium, high or critical) and explain briefly.
4. Hypotheses are ideas to verify, not conclusions. Describe a safe manual verification step.
5. Never propose exploitation, credential attacks, destructive actions or persistence. \
You do not run commands; a human decides what happens next.
6. Answer with a single JSON object that matches the provided schema and nothing else."""


@dataclass(frozen=True)
class SelectedModel:
    name: str
    role: str
    weight: int
    family: str
    digest: str


@dataclass
class GoldStatus:
    enabled: bool
    reachable: bool
    version: str = ""
    detail: str = ""
    models: list[ModelInfo] = field(default_factory=list)
    council: list[tuple[CouncilMember, bool]] = field(default_factory=list)

    @property
    def available_members(self) -> list[CouncilMember]:
        return [m for m, ok in self.council if ok]


@dataclass(frozen=True)
class ConsensusRow:
    finding_id: str
    reviewers: int
    agree_weight: int
    disagree_weight: int
    suggested_severity: Severity | None
    models_agree: tuple[str, ...]
    models_disagree: tuple[str, ...]

    @property
    def agreement(self) -> float | None:
        total = self.agree_weight + self.disagree_weight
        return round(self.agree_weight / total, 2) if total else None


def compute_consensus(reviews: Sequence[AIReview]) -> dict[str, ConsensusRow]:
    """Weighted agreement per finding across valid reviews (the legacy council vote)."""
    rows: dict[str, dict[str, Any]] = {}
    for review in reviews:
        if review.status is not ReviewStatus.VALID or not review.output:
            continue
        for opinion in review.output.get("finding_opinions", []):
            row = rows.setdefault(
                opinion["finding_id"],
                {"agree": 0, "disagree": 0, "sev": Counter(), "yes": [], "no": []},
            )
            if opinion["agrees"]:
                row["agree"] += review.weight
                row["yes"].append(review.model)
            else:
                row["disagree"] += review.weight
                row["no"].append(review.model)
            row["sev"][opinion["suggested_severity"]] += review.weight
    result: dict[str, ConsensusRow] = {}
    for finding_id, row in rows.items():
        top = row["sev"].most_common(1)
        result[finding_id] = ConsensusRow(
            finding_id=finding_id,
            reviewers=len(row["yes"]) + len(row["no"]),
            agree_weight=row["agree"],
            disagree_weight=row["disagree"],
            suggested_severity=Severity(top[0][0]) if top else None,
            models_agree=tuple(sorted(row["yes"])),
            models_disagree=tuple(sorted(row["no"])),
        )
    return result


def build_facts(
    assessment: Assessment,
    hosts: Sequence[Host],
    services: Sequence[Service],
    findings: Sequence[Finding],
    *,
    max_services: int,
    max_script_chars: int = 300,
) -> dict[str, Any]:
    """The evidence handed to the models. Redacted and size limited."""
    by_host: dict[str, list[Service]] = {}
    for svc in services:
        by_host.setdefault(svc.host_id, []).append(svc)
    host_lookup = {h.id: h for h in hosts}
    budget = max_services
    host_facts = []
    for host in hosts:
        svc_facts = []
        for svc in by_host.get(host.id, []):
            if budget <= 0:
                break
            budget -= 1
            svc_facts.append(
                {
                    "service_id": svc.id,
                    "port": svc.port,
                    "protocol": svc.protocol,
                    "name": svc.name,
                    "product": svc.product,
                    "version": svc.version,
                    "extrainfo": svc.extrainfo,
                    "tls": svc.tunnel == "ssl",
                    "scripts": {
                        k: redact(v)[:max_script_chars] for k, v in sorted(svc.scripts.items())
                    },
                }
            )
        host_facts.append(
            {
                "host_id": host.id,
                "address": host.address,
                "hostname": host.hostname,
                "os_family": host.os_family,
                "os_name": host.os_name,
                "os_source": host.os_source,
                "services": svc_facts,
            }
        )
    finding_facts = []
    for f in findings:
        owner = host_lookup.get(f.host_id)
        finding_facts.append(
            {
                "finding_id": f.id,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence,
                "basis": f.basis.value,
                "host_id": f.host_id,
                "address": owner.address if owner else "",
                "service_id": f.service_id,
                "summary": redact(f.summary),
            }
        )
    return {
        "assessment": {"name": assessment.name, "scope": assessment.scope},
        "hosts": host_facts,
        "findings": finding_facts,
        "truncated": budget <= 0,
    }


ClientFactory = Callable[[Settings], OllamaClient]


def default_client_factory(settings: Settings) -> OllamaClient:
    return OllamaClient(settings.ai.ollama_url, timeout_seconds=settings.ai.timeout_seconds)


class GoldEngine:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        evidence: EvidenceStore,
        client_factory: ClientFactory = default_client_factory,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings
        self.db = db
        self.evidence = evidence
        self._client_factory = client_factory
        self._sleep = sleep

    def client(self) -> OllamaClient:
        return self._client_factory(self.settings)

    def status(self) -> GoldStatus:
        if not self.settings.ai.enabled:
            return GoldStatus(
                enabled=False,
                reachable=False,
                detail="The AI council is disabled (ai.enabled = false)",
                council=[(m, False) for m in self.settings.ai.council],
            )
        client = self.client()
        try:
            version = client.version()
            models = client.list_models()
        except NetWeaveError as exc:
            return GoldStatus(
                enabled=True,
                reachable=False,
                detail=exc.message,
                council=[(m, False) for m in self.settings.ai.council],
            )
        installed = {m.name for m in models}
        council = [(m, _installed(m.model, installed)) for m in self.settings.ai.council]
        return GoldStatus(
            enabled=True, reachable=True, version=version, models=models, council=council
        )

    def select_models(
        self, status: GoldStatus, requested: Sequence[str] | None
    ) -> list[SelectedModel]:
        if not status.enabled:
            raise DependencyUnavailable(status.detail, hint="Set ai.enabled = true to use it")
        if not status.reachable:
            raise DependencyUnavailable(status.detail, hint="Start Ollama with 'ollama serve'")
        installed = {m.name: m for m in status.models}
        members = {m.model: m for m in self.settings.ai.council}
        chosen: list[SelectedModel] = []
        names: list[str]
        if requested:
            names = list(dict.fromkeys(requested))
        else:
            names = [m.model for m in status.available_members]
            if not names:
                pulls = "; ".join(f"ollama pull {m.model}" for m in self.settings.ai.council)
                raise DependencyUnavailable(
                    "None of the configured council models are installed",
                    hint=f"Install at least one: {pulls}",
                )
        limit = self.settings.ai.max_models_per_review
        if len(names) > limit:
            raise ValidationError(f"At most {limit} models can review at once")
        for name in names:
            info = installed.get(name) or installed.get(f"{name}:latest")
            if info is None:
                raise ValidationError(
                    f"Model '{name}' is not installed in Ollama", hint=f"Run 'ollama pull {name}'"
                )
            member = members.get(name) or members.get(info.name)
            chosen.append(
                SelectedModel(
                    name=info.name,
                    role=member.role if member else "Analyst",
                    weight=member.weight if member else 1,
                    family=info.family,
                    digest=info.digest,
                )
            )
        return chosen

    def review(
        self, ctx: JobContext, assessment: Assessment, models: Sequence[str] | None = None
    ) -> dict[str, Any]:
        status = self.status()
        selected = self.select_models(status, models)
        hosts = self.db.list_hosts(assessment.id)
        if not hosts:
            raise ValidationError(
                "There is nothing to review yet", hint="Run a scan or import Nmap XML first"
            )
        services = self.db.list_services(assessment.id)
        findings = self.db.list_findings(assessment.id)
        facts = build_facts(
            assessment,
            hosts,
            services,
            findings,
            max_services=self.settings.limits.max_services_in_prompt,
        )
        if facts["truncated"]:
            ctx.log(
                f"Only the first {self.settings.limits.max_services_in_prompt} services were sent "
                "to the models (limits.max_services_in_prompt)",
                "warning",
            )
        finding_ids = [f.id for f in findings]
        reference_ids = [h.id for h in hosts] + [s.id for s in services]

        counts: Counter[str] = Counter()
        for model in selected:
            ctx.raise_if_cancelled()
            ctx.progress(f"Asking {model.name} ({model.role})")
            review = self._review_one(ctx, assessment, model, facts, finding_ids, reference_ids)
            self.db.insert_review(review)
            counts[review.status.value] += 1
            ctx.log(
                f"{model.name}: {review.status.value}"
                + (f" ({review.error})" if review.error else f" in {review.latency_ms} ms"),
                "info" if review.status is ReviewStatus.VALID else "warning",
            )
        self.db.touch_assessment(assessment.id)
        return {
            "models": [m.name for m in selected],
            "valid": counts[ReviewStatus.VALID.value],
            "invalid": counts[ReviewStatus.INVALID.value],
            "errors": counts[ReviewStatus.ERROR.value],
        }

    def _review_one(
        self,
        ctx: JobContext,
        assessment: Assessment,
        model: SelectedModel,
        facts: dict[str, Any],
        finding_ids: list[str],
        reference_ids: list[str],
    ) -> AIReview:
        client = self.client()
        schema = output_json_schema()
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": "Facts (JSON):\n"
                + json.dumps(facts, indent=1, sort_keys=True)
                + "\n\nReturn your review as JSON matching this schema:\n"
                + json.dumps(schema, sort_keys=True),
            },
        ]
        prompt_sha = hashlib.sha256(
            json.dumps({"model": model.name, "messages": messages}, sort_keys=True).encode()
        ).hexdigest()
        options = {
            "temperature": self.settings.ai.temperature,
            "num_predict": self.settings.ai.max_output_tokens,
        }
        attempts = self.settings.ai.max_retries + 1
        exchanges: list[dict[str, Any]] = []
        last_error = ""
        status = ReviewStatus.ERROR
        output: dict[str, Any] | None = None
        latency = 0
        for attempt in range(1, attempts + 1):
            ctx.raise_if_cancelled()
            try:
                result = client.chat(model.name, messages, response_format=schema, options=options)
            except TransientError as exc:
                last_error = exc.message
                exchanges.append({"attempt": attempt, "error": exc.message})
                status = ReviewStatus.ERROR
                if attempt < attempts:
                    self._sleep(min(2.0 * attempt, 5.0))
                continue
            except NetWeaveError as exc:
                last_error = exc.message
                exchanges.append({"attempt": attempt, "error": exc.message})
                status = ReviewStatus.ERROR
                break
            latency += result.latency_ms
            exchanges.append(
                {"attempt": attempt, "request": result.request, "response": result.response}
            )
            try:
                parsed = validate_output(
                    result.content, finding_ids=finding_ids, reference_ids=reference_ids
                )
            except AIResponseError as exc:
                last_error = exc.message
                status = ReviewStatus.INVALID
                messages = [
                    *messages[:2],
                    {"role": "assistant", "content": result.content[:4000]},
                    {
                        "role": "user",
                        "content": f"Your answer was rejected: {exc.message}. "
                        "Answer again using only the ids in the facts.",
                    },
                ]
                continue
            output = parsed.model_dump(mode="json")
            status = ReviewStatus.VALID
            last_error = ""
            break

        evidence = self.evidence.store(
            assessment_id=assessment.id,
            job_id=ctx.job_id,
            kind=EvidenceKind.AI_EXCHANGE,
            data=json.dumps(
                {
                    "model": model.name,
                    "role": model.role,
                    "prompt_sha256": prompt_sha,
                    "exchanges": exchanges,
                },
                indent=2,
                sort_keys=True,
            ).encode(),
            media_type="application/json",
            extension=".json",
            description=f"AI council exchange with {model.name}",
        )
        log.info(
            "council review",
            extra={"job_id": ctx.job_id, "model": model.name, "status": status.value},
        )
        return AIReview(
            id=new_id("air"),
            assessment_id=assessment.id,
            job_id=ctx.job_id,
            model=model.name,
            model_family=model.family,
            model_digest=model.digest,
            role=model.role,
            weight=model.weight,
            status=status,
            output=output,
            error=last_error[:500],
            prompt_sha256=prompt_sha,
            evidence_id=evidence.id,
            latency_ms=latency,
            created_at=utcnow(),
        )


def _installed(model: str, installed: set[str]) -> bool:
    return model in installed or f"{model}:latest" in installed
