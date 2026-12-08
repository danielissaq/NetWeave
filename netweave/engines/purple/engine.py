"""Purple engine: turns collected evidence into normalized findings."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from typing import Any

from netweave.core.database import Database
from netweave.core.models import Finding, Host, Service, Severity, new_id, utcnow
from netweave.engines.purple.rules import RULES, Match, Rule


def confidence_label(confidence: int) -> str:
    if confidence >= 70:
        return "high"
    if confidence >= 40:
        return "medium"
    return "low"


def risk_score(severity: Severity, confidence: int) -> float:
    """0 to 10. Severity weighted by confidence; used only for ordering."""
    weights = {
        Severity.INFO: 0.5,
        Severity.LOW: 3.0,
        Severity.MEDIUM: 5.5,
        Severity.HIGH: 8.0,
        Severity.CRITICAL: 10.0,
    }
    return round(weights[severity] * confidence / 100, 1)


def _fingerprint(rule: Rule, host: Host, service: Service | None) -> str:
    key = f"{rule.id}|{host.id}|{service.id if service else '-'}"
    return hashlib.sha256(key.encode()).hexdigest()[:24]


def _render(template: str, host: Host, service: Service | None, match: Match) -> str:
    values = {
        "address": host.address,
        "hostname": host.hostname or host.address,
        "port": service.port if service else "",
        "protocol": service.protocol if service else "",
        "service": service.name if service else "",
        "version": (service.display_version or "version unknown") if service else "",
        "detail": match.detail,
    }
    text = template.format(**values)
    text = re.sub(r"\s+\.", ".", text)
    text = re.sub(r"\.{2,}", ".", text)
    text = re.sub(r"\(\s*\)", "", text)
    return re.sub(r"\s{2,}", " ", text).strip()


def _build(
    rule: Rule, host: Host, service: Service | None, match: Match, assessment_id: str
) -> Finding:
    involved = list(match.services) or ([service] if service else [])
    evidence_ids = sorted({s.evidence_id for s in involved if s.evidence_id})
    now = utcnow()
    return Finding(
        id=new_id("fnd"),
        assessment_id=assessment_id,
        host_id=host.id,
        service_id=service.id if service else None,
        rule_id=rule.id,
        fingerprint=_fingerprint(rule, host, service),
        title=rule.title,
        severity=match.severity or rule.severity,
        confidence=match.confidence if match.confidence is not None else rule.confidence,
        basis=match.basis or rule.basis,
        summary=_render(rule.summary, host, service, match),
        rationale=rule.rationale,
        remediation=rule.remediation,
        verification=_render(rule.verification, host, service, match),
        false_positives=rule.false_positives,
        mitre=list(rule.mitre),
        evidence_ids=evidence_ids,
        created_at=now,
        updated_at=now,
    )


def evaluate(
    assessment_id: str,
    hosts: Sequence[Host],
    services: Sequence[Service],
    rules: Sequence[Rule] = RULES,
) -> list[Finding]:
    """Pure function: evidence in, findings out. Deterministic apart from ids."""
    by_host: dict[str, list[Service]] = {}
    for svc in services:
        by_host.setdefault(svc.host_id, []).append(svc)
    findings: list[Finding] = []
    for host in hosts:
        host_services = sorted(by_host.get(host.id, []), key=lambda s: (s.protocol, s.port))
        for rule in rules:
            if rule.service_match is not None:
                for svc in host_services:
                    match = rule.service_match(host, svc)
                    if match is not None:
                        findings.append(_build(rule, host, svc, match, assessment_id))
            if rule.host_match is not None:
                match = rule.host_match(host, host_services)
                if match is not None:
                    findings.append(_build(rule, host, None, match, assessment_id))
    return findings


class PurpleEngine:
    def __init__(self, db: Database) -> None:
        self.db = db

    def analyze(self, assessment_id: str) -> dict[str, Any]:
        hosts = self.db.list_hosts(assessment_id)
        services = self.db.list_services(assessment_id)
        findings = evaluate(assessment_id, hosts, services)
        changes = self.db.replace_findings(assessment_id, findings)
        by_severity: dict[str, int] = {s.value: 0 for s in Severity}
        for f in findings:
            by_severity[f.severity.value] += 1
        return {"findings": len(findings), "by_severity": by_severity, **changes}
