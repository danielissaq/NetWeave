from __future__ import annotations

import re
from datetime import UTC, datetime

from netweave.core.models import Basis, Host, Service, Severity
from netweave.engines.purple import RULES, confidence_label, evaluate, risk_score

NOW = datetime(2026, 12, 8, tzinfo=UTC)


def host(address: str = "10.10.11.5", **kw: object) -> Host:
    return Host(
        id=f"hst_{address}",
        assessment_id="asm_1",
        address=address,
        first_seen=NOW,
        last_seen=NOW,
        **kw,
    )  # type: ignore[arg-type]


def svc(port: int, name: str, h: Host | None = None, **kw: object) -> Service:
    h = h or host()
    return Service(
        id=f"svc_{port}",
        assessment_id="asm_1",
        host_id=h.id,
        port=port,
        name=name,
        evidence_id="ev_1",
        first_seen=NOW,
        last_seen=NOW,
        **kw,  # type: ignore[arg-type]
    )


def rule_ids(hosts: list[Host], services: list[Service]) -> list[str]:
    return sorted(f.rule_id for f in evaluate("asm_1", hosts, services))


def test_rule_catalogue_is_well_formed() -> None:
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert re.fullmatch(r"NW-(SVC|HOST)-\d{3}", rule.id)
        assert (rule.service_match is None) != (rule.host_match is None)
        assert 0 < rule.confidence <= 100
        assert rule.remediation and rule.verification and rule.false_positives and rule.rationale
        for ref in rule.mitre:
            assert ref.url.startswith("https://attack.mitre.org/techniques/T")


def test_no_services_no_findings() -> None:
    assert evaluate("asm_1", [host()], []) == []


def test_telnet_and_cleartext_ftp() -> None:
    h = host()
    found = rule_ids(
        [h], [svc(23, "telnet", h), svc(21, "ftp", h, product="vsftpd", version="3.0.3")]
    )
    assert "NW-SVC-001" in found and "NW-SVC-002" in found


def test_ftp_over_tls_is_not_cleartext() -> None:
    h = host()
    assert "NW-SVC-002" not in rule_ids([h], [svc(21, "ftp", h, tunnel="ssl")])


def test_anonymous_ftp_writable_is_critical() -> None:
    h = host()
    service = svc(
        21,
        "ftp",
        h,
        scripts={
            "ftp-anon": "Anonymous FTP login allowed (FTP code 230)\ndrwxrwxrwx uploads [NSE: writeable]"
        },
    )
    finding = next(f for f in evaluate("asm_1", [h], [service]) if f.rule_id == "NW-SVC-003")
    assert finding.severity is Severity.CRITICAL
    assert finding.basis is Basis.OBSERVED
    assert finding.evidence_ids == ["ev_1"]
    assert "writable" in finding.summary


def test_smb_signing_from_host_script() -> None:
    h = host(scripts={"smb2-security-mode": "3:1:1:\n  Message signing enabled but not required"})
    findings = evaluate("asm_1", [h], [svc(445, "microsoft-ds", h)])
    signing = next(f for f in findings if f.rule_id == "NW-HOST-003")
    assert signing.service_id is None
    assert signing.mitre[0].technique_id == "T1557.001"
    assert signing.evidence_ids == ["ev_1"]


def test_smb_signing_required_is_not_reported() -> None:
    h = host(scripts={"smb2-security-mode": "3:1:1:\n  Message signing enabled and required"})
    assert "NW-HOST-003" not in rule_ids([h], [svc(445, "microsoft-ds", h)])


def test_smb_exposure_is_one_finding_per_host() -> None:
    h = host()
    findings = [
        f
        for f in evaluate("asm_1", [h], [svc(139, "netbios-ssn", h), svc(445, "microsoft-ds", h)])
        if f.rule_id == "NW-SVC-004"
    ]
    assert len(findings) == 1
    assert "139/tcp" in findings[0].summary and "445/tcp" in findings[0].summary


def test_domain_controller_inference() -> None:
    h = host()
    finding = next(
        f
        for f in evaluate("asm_1", [h], [svc(88, "kerberos-sec", h), svc(389, "ldap", h)])
        if f.rule_id == "NW-HOST-001"
    )
    assert finding.basis is Basis.INFERRED


def test_redis_is_a_hypothesis_not_a_fact() -> None:
    h = host()
    finding = next(
        f for f in evaluate("asm_1", [h], [svc(6379, "redis", h)]) if f.rule_id == "NW-SVC-009"
    )
    assert finding.basis is Basis.HYPOTHESIS
    assert finding.confidence < 50
    assert "NOAUTH" in finding.verification


def test_winrm_on_httpapi_is_not_also_a_web_app() -> None:
    h = host()
    found = rule_ids([h], [svc(5985, "http", h, product="Microsoft HTTPAPI httpd", version="2.0")])
    assert "NW-SVC-006" in found
    assert "NW-SVC-011" not in found


def test_web_rule_mentions_tls_and_title() -> None:
    h = host()
    plain = next(
        f
        for f in evaluate("asm_1", [h], [svc(80, "http", h, scripts={"http-title": "Login"})])
        if f.rule_id == "NW-SVC-011"
    )
    assert "without TLS" in plain.summary and "Login" in plain.summary
    tls = next(
        f for f in evaluate("asm_1", [h], [svc(443, "https", h)]) if f.rule_id == "NW-SVC-011"
    )
    assert "over TLS" in tls.summary


def test_nfs_with_exports_is_observed_and_high() -> None:
    h = host()
    finding = next(
        f
        for f in evaluate(
            "asm_1", [h], [svc(2049, "nfs", h, scripts={"nfs-showmount": "/srv/backup *"})]
        )
        if f.rule_id == "NW-SVC-012"
    )
    assert finding.basis is Basis.OBSERVED and finding.severity is Severity.HIGH


def test_fingerprints_are_stable_and_ids_are_not_reused() -> None:
    h = host()
    services = [svc(22, "ssh", h, product="OpenSSH", version="8.2")]
    first = evaluate("asm_1", [h], services)
    second = evaluate("asm_1", [h], services)
    assert [f.fingerprint for f in first] == [f.fingerprint for f in second]
    assert {f.id for f in first}.isdisjoint({f.id for f in second})


def test_summaries_are_clean_sentences() -> None:
    h = host()
    for f in evaluate("asm_1", [h], [svc(5985, "wsman", h), svc(2049, "nfs", h)]):
        assert ". ." not in f.summary and "()" not in f.summary and not f.summary.endswith(" ")


def test_scores_and_labels() -> None:
    assert confidence_label(95) == "high"
    assert confidence_label(50) == "medium"
    assert confidence_label(10) == "low"
    assert risk_score(Severity.CRITICAL, 100) == 10.0
    assert risk_score(Severity.INFO, 50) == 0.2
    assert risk_score(Severity.HIGH, 40) < risk_score(Severity.HIGH, 90)
