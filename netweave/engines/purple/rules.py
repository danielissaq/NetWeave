"""Assessment rules.

Every rule looks only at collected evidence (hosts, services, Nmap script
output) and states how strongly its conclusion is supported:

* ``observed``: the fact is directly visible in the evidence.
* ``inferred``: a risk that follows from observed facts.
* ``hypothesis``: plausible but unverified; the ``verification`` text says
  how to check it by hand.

Rules never execute anything. Verification guidance is text for a human.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from netweave.core.models import Basis, Host, MitreReference, Service, Severity


def mitre(technique_id: str, name: str) -> MitreReference:
    return MitreReference(technique_id=technique_id, name=name)


@dataclass(frozen=True)
class Match:
    """A rule hit, optionally adjusting the rule's defaults."""

    detail: str = ""
    services: tuple[Service, ...] = ()
    severity: Severity | None = None
    confidence: int | None = None
    basis: Basis | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    confidence: int
    basis: Basis
    summary: str
    rationale: str
    remediation: str
    verification: str
    false_positives: str
    mitre: tuple[MitreReference, ...] = ()
    service_match: Callable[[Host, Service], Match | None] | None = None
    host_match: Callable[[Host, list[Service]], Match | None] | None = None
    tags: tuple[str, ...] = field(default=())


def _script(service: Service, script_id: str) -> str:
    return service.scripts.get(script_id, "")


def _is_tls(service: Service) -> bool:
    return service.tunnel == "ssl" or service.name in {
        "https",
        "ssl",
        "https-alt",
        "imaps",
        "pop3s",
    }


# -- service matchers ---------------------------------------------------------


def _telnet(_: Host, s: Service) -> Match | None:
    return Match() if s.name == "telnet" else None


def _ftp_cleartext(_: Host, s: Service) -> Match | None:
    return Match() if s.name == "ftp" and not _is_tls(s) else None


def _ftp_anonymous(_: Host, s: Service) -> Match | None:
    output = _script(s, "ftp-anon")
    lower = output.lower()
    if "anonymous ftp login allowed" in lower:
        writable = "writeable" in lower or "writable" in lower
        detail = "Nmap ftp-anon reported anonymous login is allowed"
        if writable:
            detail += " and listed writable content"
            return Match(detail=detail, severity=Severity.CRITICAL)
        return Match(detail=detail)
    return None


def _smb_services(services: list[Service]) -> tuple[Service, ...]:
    return tuple(s for s in services if s.name in {"microsoft-ds", "netbios-ssn", "smb"})


def _smb_signing(host: Host, services: list[Service]) -> Match | None:
    """SMB security mode is reported by Nmap as a host script, not a port script."""
    smb2 = host.scripts.get("smb2-security-mode", "").lower()
    smb1 = host.scripts.get("smb-security-mode", "").lower()
    for svc in services:
        smb2 = smb2 or _script(svc, "smb2-security-mode").lower()
        smb1 = smb1 or _script(svc, "smb-security-mode").lower()
    if "not required" in smb2:
        detail = "smb2-security-mode: message signing enabled but not required"
    elif "message_signing: disabled" in smb1:
        detail = "smb-security-mode: message signing disabled"
    else:
        return None
    return Match(detail=detail, services=_smb_services(services))


def _smb_exposed(_: Host, services: list[Service]) -> Match | None:
    smb = _smb_services(services)
    if not smb:
        return None
    ports = ", ".join(f"{s.port}/{s.protocol}" for s in smb)
    return Match(detail=f"ports {ports}", services=smb)


def _rdp(_: Host, s: Service) -> Match | None:
    return Match() if s.name == "ms-wbt-server" else None


def _winrm(_: Host, s: Service) -> Match | None:
    if s.name in {"wsman", "winrm"}:
        return Match(basis=Basis.OBSERVED, confidence=90)
    if s.port in {5985, 5986} and "httpapi" in s.product.lower():
        return Match(detail="Microsoft HTTPAPI on the standard WinRM port")
    return None


def _ssh(_: Host, s: Service) -> Match | None:
    return Match() if s.name == "ssh" else None


_DATABASES = {
    "mysql": "MySQL",
    "postgresql": "PostgreSQL",
    "ms-sql-s": "Microsoft SQL Server",
    "mongodb": "MongoDB",
    "redis": "Redis",
    "elasticsearch": "Elasticsearch",
    "couchdb": "CouchDB",
    "oracle-tns": "Oracle",
    "memcache": "Memcached",
    "memcached": "Memcached",
}


def _database(_: Host, s: Service) -> Match | None:
    if s.name in _DATABASES:
        return Match(detail=f"{_DATABASES[s.name]} reachable over the network")
    return None


def _redis(_: Host, s: Service) -> Match | None:
    return Match() if s.name == "redis" else None


def _docker(_: Host, s: Service) -> Match | None:
    product = s.product.lower()
    if "docker" in product and not _is_tls(s):
        return Match(detail=f"Product reported as {s.product}", basis=Basis.INFERRED, confidence=80)
    if s.port == 2375 and not _is_tls(s):
        return Match(detail="Port 2375 is the conventional unencrypted Docker API port")
    return None


def _web(_: Host, s: Service) -> Match | None:
    if not (s.name.startswith("http") or s.name == "https"):
        return None
    if s.port in {5985, 5986} and "httpapi" in s.product.lower():
        return None  # reported by the WinRM rule instead
    title = _script(s, "http-title").strip().splitlines()
    detail = "Served over TLS" if _is_tls(s) else "Served without TLS"
    if title and title[0].strip():
        detail += f"; page title '{title[0].strip()[:80]}'"
    return Match(detail=detail)


def _nfs(_: Host, s: Service) -> Match | None:
    if s.name not in {"nfs", "mountd", "nfs_acl"}:
        return None
    exports = _script(s, "nfs-showmount")
    if exports.strip():
        first = exports.strip().splitlines()[0][:120]
        return Match(
            detail=f"nfs-showmount listed exports (first: {first})",
            basis=Basis.OBSERVED,
            confidence=95,
            severity=Severity.HIGH,
        )
    return Match()


def _snmp(_: Host, s: Service) -> Match | None:
    return Match() if s.name == "snmp" else None


def _vnc(_: Host, s: Service) -> Match | None:
    return Match() if s.name.startswith("vnc") else None


# -- host matchers ------------------------------------------------------------


def _domain_controller(_: Host, services: list[Service]) -> Match | None:
    kerberos = [s for s in services if s.name in {"kerberos-sec", "kerberos"}]
    ldap = [
        s for s in services if s.name in {"ldap", "ldapssl", "globalcatLDAP", "globalcatLDAPssl"}
    ]
    if kerberos and ldap:
        return Match(services=tuple(kerberos + ldap))
    return None


def _versions(_: Host, services: list[Service]) -> Match | None:
    with_versions = [s for s in services if s.product and s.version]
    if not with_versions:
        return None
    listing = ", ".join(f"{s.port}/{s.protocol} {s.product} {s.version}" for s in with_versions[:8])
    more = f" and {len(with_versions) - 8} more" if len(with_versions) > 8 else ""
    return Match(detail=f"{listing}{more}", services=tuple(with_versions))


RULES: tuple[Rule, ...] = (
    Rule(
        id="NW-SVC-001",
        title="Telnet remote login exposed",
        severity=Severity.HIGH,
        confidence=90,
        basis=Basis.OBSERVED,
        summary="Telnet is listening on {address} port {port}/{protocol}.",
        rationale="Telnet carries usernames, passwords and the whole session in cleartext. "
        "Anyone on the network path can read or alter them.",
        remediation="Disable Telnet and use SSH. If it must remain, restrict it to an isolated "
        "management network.",
        verification="From an authorized host, connect with a Telnet client and confirm that a "
        "login prompt is presented.",
        false_positives="Some embedded devices expose Telnet only on a management interface; "
        "confirm it is reachable from the network you are assessing.",
        mitre=(mitre("T1021", "Remote Services"), mitre("T1040", "Network Sniffing")),
        service_match=_telnet,
    ),
    Rule(
        id="NW-SVC-002",
        title="FTP without encryption",
        severity=Severity.MEDIUM,
        confidence=85,
        basis=Basis.OBSERVED,
        summary="FTP without TLS is listening on {address} port {port}/{protocol} ({version}).",
        rationale="Plain FTP sends credentials and file contents in cleartext.",
        remediation="Replace FTP with SFTP or FTPS, or restrict access to trusted hosts.",
        verification="Connect with an FTP client and check whether AUTH TLS is offered before "
        "login.",
        false_positives="The server may support explicit TLS (AUTH TLS) that a version scan "
        "does not reveal.",
        mitre=(mitre("T1040", "Network Sniffing"),),
        service_match=_ftp_cleartext,
    ),
    Rule(
        id="NW-SVC-003",
        title="Anonymous FTP login allowed",
        severity=Severity.HIGH,
        confidence=95,
        basis=Basis.OBSERVED,
        summary="Anonymous FTP login is allowed on {address} port {port}/{protocol}. {detail}.",
        rationale="Anyone can read the exposed files without credentials; in CTF environments "
        "these often contain credentials, backups or configuration.",
        remediation="Disable anonymous access unless it is intentional, and never expose "
        "writable anonymous directories.",
        verification="Log in as 'anonymous' with any password, list the directories and note "
        "any that are writable.",
        false_positives="Some servers accept the anonymous login and then deny every command; "
        "confirm that a directory listing works.",
        mitre=(mitre("T1078.001", "Valid Accounts: Default Accounts"),),
        service_match=_ftp_anonymous,
    ),
    Rule(
        id="NW-HOST-003",
        title="SMB message signing not required",
        severity=Severity.MEDIUM,
        confidence=90,
        basis=Basis.OBSERVED,
        summary="{address} accepts unsigned SMB sessions ({detail}).",
        rationale="Without required signing, SMB authentication can be relayed to this host by "
        "an attacker who can intercept or coerce authentication.",
        remediation="Require SMB signing on servers and clients through group policy "
        "(Microsoft network server: Digitally sign communications (always)).",
        verification="Re-run 'nmap -p445 --script smb2-security-mode' or check the policy on "
        "the host.",
        false_positives="Signing not being required is the default on Windows workstations; "
        "the risk is highest on servers and domain controllers.",
        mitre=(
            mitre(
                "T1557.001",
                "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
            ),
        ),
        host_match=_smb_signing,
    ),
    Rule(
        id="NW-SVC-004",
        title="SMB file sharing exposed",
        severity=Severity.LOW,
        confidence=80,
        basis=Basis.OBSERVED,
        summary="SMB is reachable on {address} ({detail}).",
        rationale="SMB exposes file shares and remote administration interfaces; misconfigured "
        "shares or guest access are common entry points.",
        remediation="Limit SMB to the networks that need it, disable guest access and SMBv1, "
        "and review share permissions.",
        verification="List shares with a null session (smbclient -L //{address} -N) and check "
        "which ones are readable.",
        false_positives="Reachability alone is not a vulnerability; share permissions decide "
        "the real exposure.",
        mitre=(mitre("T1021.002", "Remote Services: SMB/Windows Admin Shares"),),
        host_match=_smb_exposed,
    ),
    Rule(
        id="NW-SVC-005",
        title="Remote Desktop exposed",
        severity=Severity.MEDIUM,
        confidence=85,
        basis=Basis.OBSERVED,
        summary="RDP is listening on {address} port {port}/{protocol}.",
        rationale="RDP is a frequent target for password guessing and has a history of serious "
        "pre-authentication vulnerabilities.",
        remediation="Put RDP behind a VPN or gateway, require Network Level Authentication and "
        "keep the host patched.",
        verification="Check whether Network Level Authentication is enforced "
        "(nmap -p {port} --script rdp-enum-encryption).",
        false_positives="Exposure on an internal lab network may be intended.",
        mitre=(mitre("T1021.001", "Remote Services: Remote Desktop Protocol"),),
        service_match=_rdp,
    ),
    Rule(
        id="NW-SVC-006",
        title="Windows Remote Management exposed",
        severity=Severity.MEDIUM,
        confidence=70,
        basis=Basis.INFERRED,
        summary="WinRM appears to be reachable on {address} port {port}/{protocol}. {detail}.",
        rationale="WinRM gives a remote PowerShell session to any account with valid "
        "credentials and the right group membership.",
        remediation="Restrict WinRM to administration hosts and require HTTPS (5986).",
        verification="Send an unauthenticated request to /wsman and check for a 401 response "
        "that advertises Negotiate or Kerberos.",
        false_positives="Other Microsoft HTTPAPI services can listen on these ports.",
        mitre=(mitre("T1021.006", "Remote Services: Windows Remote Management"),),
        service_match=_winrm,
    ),
    Rule(
        id="NW-SVC-007",
        title="SSH service exposed",
        severity=Severity.INFO,
        confidence=95,
        basis=Basis.OBSERVED,
        summary="SSH is listening on {address} port {port}/{protocol} ({version}).",
        rationale="SSH is a secure protocol, but it is the main login surface of this host and "
        "its version tells you which advisories apply.",
        remediation="Disable password authentication where possible and keep the server patched.",
        verification="Check which authentication methods are offered "
        "(nmap -p {port} --script ssh-auth-methods {address}).",
        false_positives="None; this is an inventory finding.",
        mitre=(mitre("T1021.004", "Remote Services: SSH"),),
        service_match=_ssh,
    ),
    Rule(
        id="NW-SVC-008",
        title="Database service reachable over the network",
        severity=Severity.MEDIUM,
        confidence=85,
        basis=Basis.OBSERVED,
        summary="{detail} on {address} port {port}/{protocol} ({version}).",
        rationale="Databases should normally only accept connections from the application "
        "servers that use them. Network exposure invites credential guessing and data theft.",
        remediation="Bind the database to localhost or a private interface and firewall the port.",
        verification="Try to connect with the matching client from an authorized host and "
        "check whether authentication is required.",
        false_positives="Exposure may be intentional on a dedicated database network.",
        service_match=_database,
    ),
    Rule(
        id="NW-SVC-009",
        title="Redis may accept unauthenticated commands",
        severity=Severity.HIGH,
        confidence=40,
        basis=Basis.HYPOTHESIS,
        summary="Redis on {address} port {port}/{protocol} may not require authentication.",
        rationale="Redis historically shipped without authentication; an open instance allows "
        "reading data and, in some configurations, writing files on the host.",
        remediation="Enable protected mode, require a password or ACL users, and bind to "
        "localhost.",
        verification="Run 'redis-cli -h {address} -p {port} INFO server'. A NOAUTH error means "
        "authentication is required and this hypothesis is false.",
        false_positives="Modern Redis versions enable protected mode by default.",
        service_match=_redis,
    ),
    Rule(
        id="NW-SVC-010",
        title="Docker API may be exposed without TLS",
        severity=Severity.CRITICAL,
        confidence=55,
        basis=Basis.HYPOTHESIS,
        summary="A Docker Engine API may be listening without TLS on {address} port "
        "{port}/{protocol}. {detail}.",
        rationale="An unauthenticated Docker API is equivalent to root on the host: anyone can "
        "start a privileged container that mounts the host file system.",
        remediation="Never expose the Docker socket over plain TCP. Use SSH or mutual TLS and a "
        "firewall.",
        verification="Request http://{address}:{port}/version from an authorized host. A JSON "
        "answer with an ApiVersion confirms the exposure.",
        false_positives="Another service may use port 2375.",
        mitre=(mitre("T1610", "Deploy Container"),),
        service_match=_docker,
    ),
    Rule(
        id="NW-SVC-011",
        title="Web application discovered",
        severity=Severity.INFO,
        confidence=90,
        basis=Basis.OBSERVED,
        summary="Web service on {address} port {port}/{protocol} ({version}). {detail}.",
        rationale="Web applications are the most common entry point in CTF machines and real "
        "networks alike; each one deserves manual review.",
        remediation="Keep the server and application patched, remove default content and "
        "serve sensitive applications over TLS only.",
        verification="Open the site in a browser, read robots.txt and the page source, and map "
        "the application before any automated testing.",
        false_positives="None; this is an inventory finding.",
        mitre=(mitre("T1190", "Exploit Public-Facing Application"),),
        service_match=_web,
    ),
    Rule(
        id="NW-SVC-012",
        title="NFS service exposed",
        severity=Severity.MEDIUM,
        confidence=70,
        basis=Basis.INFERRED,
        summary="NFS is reachable on {address} port {port}/{protocol}. {detail}",
        rationale="NFS exports are often readable, and sometimes writable, by any host that can "
        "reach them.",
        remediation="Export only to specific hosts, avoid no_root_squash and firewall the service.",
        verification="List exports with 'showmount -e {address}' and review their access options.",
        false_positives="Exports may be restricted to specific client addresses.",
        mitre=(mitre("T1039", "Data from Network Shared Drive"),),
        service_match=_nfs,
    ),
    Rule(
        id="NW-SVC-013",
        title="SNMP may use a default community string",
        severity=Severity.MEDIUM,
        confidence=35,
        basis=Basis.HYPOTHESIS,
        summary="SNMP is listening on {address} port {port}/{protocol}.",
        rationale="SNMP v1 and v2c rely on community strings that are frequently left at "
        "'public', exposing system details, users and network configuration.",
        remediation="Use SNMPv3 with authentication, or disable SNMP.",
        verification="Query the host with snmpwalk using the 'public' community; no answer "
        "means this hypothesis is not confirmed.",
        false_positives="SNMPv3 only agents will not answer community based queries.",
        mitre=(mitre("T1602.001", "Data from Configuration Repository: SNMP (MIB Dump)"),),
        service_match=_snmp,
    ),
    Rule(
        id="NW-SVC-014",
        title="VNC remote desktop exposed",
        severity=Severity.MEDIUM,
        confidence=80,
        basis=Basis.OBSERVED,
        summary="VNC is listening on {address} port {port}/{protocol}.",
        rationale="VNC often relies on a single shared password and weak or no encryption.",
        remediation="Tunnel VNC over SSH or a VPN and require strong authentication.",
        verification="Check the supported security types (nmap -p {port} --script vnc-info).",
        false_positives="Exposure on an isolated lab network may be intended.",
        mitre=(mitre("T1021.005", "Remote Services: VNC"),),
        service_match=_vnc,
    ),
    Rule(
        id="NW-HOST-001",
        title="Host looks like an Active Directory domain controller",
        severity=Severity.INFO,
        confidence=75,
        basis=Basis.INFERRED,
        summary="{address} exposes both Kerberos and LDAP, which together indicate a domain "
        "controller.",
        rationale="Domain controllers hold every domain account. Kerberos and LDAP enumeration "
        "are the usual next steps in an authorized assessment.",
        remediation="Ensure anonymous LDAP binds are disabled and that accounts do not have "
        "Kerberos pre-authentication disabled.",
        verification="Read the LDAP root DSE (nmap -p 389 --script ldap-rootdse {address}) to "
        "confirm the domain name and controller role.",
        false_positives="Samba, FreeIPA and other Kerberos plus LDAP stacks match as well.",
        mitre=(
            mitre("T1558", "Steal or Forge Kerberos Tickets"),
            mitre("T1087.002", "Account Discovery: Domain Account"),
        ),
        host_match=_domain_controller,
    ),
    Rule(
        id="NW-HOST-002",
        title="Software versions disclosed",
        severity=Severity.INFO,
        confidence=90,
        basis=Basis.OBSERVED,
        summary="{address} reveals software versions: {detail}.",
        rationale="Exact versions let anyone look up known vulnerabilities; they are also the "
        "starting point for your own advisory research.",
        remediation="Check each version against vendor advisories and suppress version banners "
        "where the software allows it.",
        verification="Look up each product and version in the vendor's security advisories or "
        "a CVE database. Version strings can be inaccurate, so confirm before relying on them.",
        false_positives="Backported patches (common on Debian and Red Hat) fix vulnerabilities "
        "without changing the version string.",
        mitre=(mitre("T1592.002", "Gather Victim Host Information: Software"),),
        host_match=_versions,
    ),
)
