"""Nmap XML parser.

Turns Nmap ``-oX`` output into a :class:`ScanObservation`. Designed for three
kinds of input:

* complete files from a finished scan,
* truncated files from a cancelled or timed out scan (partial recovery),
* files a user imports for offline analysis (which may be hostile).

Parsing uses ``defusedxml`` and refuses documents that declare entities, so an
imported file cannot trigger entity expansion or external entity loading.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import defusedxml.ElementTree as SafeET
from defusedxml import DefusedXmlException

from netweave.core.exceptions import MalformedScanError
from netweave.core.models import ObservedHost, ObservedService, ScanObservation

_HOST_BLOCK = re.compile(rb"<host\b.*?</host>", re.S)
_NMAPRUN_TAG = re.compile(rb"<nmaprun\b[^>]*>", re.S)
_KEEP_PORT_STATES = {"open", "open|filtered"}

_OS_FAMILY_MAP = {
    "linux": "Linux",
    "windows": "Windows",
    "freebsd": "BSD",
    "openbsd": "BSD",
    "netbsd": "BSD",
    "mac os x": "Apple",
    "macos": "Apple",
    "ios": "Apple",
    "android": "Linux",
}

_WINDOWS_SERVICES = {
    "microsoft-ds",
    "msrpc",
    "netbios-ssn",
    "ms-wbt-server",
    "wsman",
    "winrm",
    "ms-sql-s",
    "globalcatlog",
    "kpasswd5",
}
_LINUX_SERVICES = {"nfs", "rpcbind", "mountd", "nlockmgr"}
_WINDOWS_WORDS = ("windows", "microsoft", "iis", "win32", "win64")
_LINUX_WORDS = ("ubuntu", "debian", "centos", "red hat", "fedora", "alpine", "linux", "kali")


def normalize_os_family(raw: str) -> str:
    key = raw.strip().lower()
    if not key:
        return "Unknown"
    for needle, family in _OS_FAMILY_MAP.items():
        if key.startswith(needle):
            return family
    return "Other"


def guess_os_family(services: list[ObservedService]) -> tuple[str, int]:
    """Heuristic OS family from services when Nmap OS detection is absent.

    Kept from NetWeave 9.x, extended to use Nmap's per service ``ostype``.
    Returns (family, confidence 0..100). Confidence is deliberately capped
    below what Nmap fingerprinting reports.
    """
    scores = {"Windows": 0, "Linux": 0}
    for svc in services:
        ostype = svc.ostype.lower()
        if "windows" in ostype:
            scores["Windows"] += 5
        elif "linux" in ostype or "unix" in ostype:
            scores["Linux"] += 5
        if svc.name in _WINDOWS_SERVICES:
            scores["Windows"] += 2
        if svc.name in _LINUX_SERVICES:
            scores["Linux"] += 2
        text = f"{svc.product} {svc.version} {svc.extrainfo}".lower()
        if any(w in text for w in _WINDOWS_WORDS):
            scores["Windows"] += 3
        if any(w in text for w in _LINUX_WORDS):
            scores["Linux"] += 3
    win, lin = scores["Windows"], scores["Linux"]
    if win == lin:
        return "Unknown", 0
    family = "Windows" if win > lin else "Linux"
    margin = abs(win - lin)
    return family, min(75, 35 + 5 * margin)


def _epoch(value: str | None) -> datetime | None:
    if not value or not value.isdigit():
        return None
    return datetime.fromtimestamp(int(value), UTC)


def _text_attr(elem: ET.Element | None, name: str) -> str:
    if elem is None:
        return ""
    return (elem.get(name) or "").strip()


def _parse_service(port_elem: ET.Element, max_script_chars: int) -> ObservedService | None:
    state_elem = port_elem.find("state")
    state = _text_attr(state_elem, "state")
    if state not in _KEEP_PORT_STATES:
        return None
    try:
        port = int(port_elem.get("portid", ""))
    except ValueError:
        return None
    if not 0 <= port <= 65535:
        return None
    svc = port_elem.find("service")
    cpes = [c.text.strip() for c in svc.findall("cpe") if c.text] if svc is not None else []
    scripts: dict[str, str] = {}
    for script in port_elem.findall("script"):
        script_id = _text_attr(script, "id")
        if script_id:
            scripts[script_id] = (script.get("output") or "").strip()[:max_script_chars]
    return ObservedService(
        port=port,
        protocol=(port_elem.get("protocol") or "tcp").lower(),
        state=state,
        reason=_text_attr(state_elem, "reason"),
        name=_text_attr(svc, "name") or "unknown",
        product=_text_attr(svc, "product"),
        version=_text_attr(svc, "version"),
        extrainfo=_text_attr(svc, "extrainfo"),
        ostype=_text_attr(svc, "ostype"),
        tunnel=_text_attr(svc, "tunnel"),
        cpes=cpes,
        scripts=scripts,
    )


def _parse_host(host_elem: ET.Element, max_script_chars: int) -> ObservedHost | None:
    state = _text_attr(host_elem.find("status"), "state") or "up"
    if state != "up":
        return None
    address = ""
    for addrtype in ("ipv4", "ipv6"):
        for addr in host_elem.findall("address"):
            if addr.get("addrtype") == addrtype and addr.get("addr"):
                address = str(addr.get("addr"))
                break
        if address:
            break
    if not address:
        return None

    hostname = ""
    names = host_elem.findall("hostnames/hostname")
    for preferred in ("user", "PTR"):
        for name in names:
            if name.get("type") == preferred and name.get("name"):
                hostname = str(name.get("name"))
                break
        if hostname:
            break

    services: list[ObservedService] = []
    ports_elem = host_elem.find("ports")
    if ports_elem is not None:
        for port_elem in ports_elem.findall("port"):
            service = _parse_service(port_elem, max_script_chars)
            if service is not None:
                services.append(service)

    host_scripts: dict[str, str] = {}
    for script in host_elem.findall("hostscript/script"):
        script_id = _text_attr(script, "id")
        if script_id:
            host_scripts[script_id] = (script.get("output") or "").strip()[:max_script_chars]

    os_name, os_family, os_accuracy, os_source = "", "Unknown", 0, "none"
    matches = host_elem.findall("os/osmatch")
    if matches:

        def accuracy(m: ET.Element) -> int:
            try:
                return int(m.get("accuracy", "0"))
            except ValueError:
                return 0

        best = max(matches, key=accuracy)
        os_name = _text_attr(best, "name")
        os_accuracy = max(0, min(100, accuracy(best)))
        osclass = best.find("osclass")
        os_family = normalize_os_family(_text_attr(osclass, "osfamily") or os_name)
        os_source = "nmap"
    if os_source == "none":
        family, confidence = guess_os_family(services)
        if family != "Unknown":
            os_family, os_accuracy, os_source = family, confidence, "heuristic"

    return ObservedHost(
        address=address,
        hostname=hostname,
        state=state,
        os_name=os_name,
        os_family=os_family,
        os_accuracy=os_accuracy,
        os_source=os_source,
        scripts=host_scripts,
        services=sorted(services, key=lambda s: (s.protocol, s.port)),
    )


def _fromstring(data: bytes) -> ET.Element:
    try:
        return SafeET.fromstring(data, forbid_dtd=False, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        raise MalformedScanError(
            "Refusing to parse XML that declares entities or external references",
            hint="Nmap never produces these; the file may have been tampered with",
        ) from exc


def parse_nmap_xml(data: bytes, *, max_script_chars: int = 4000) -> ScanObservation:
    """Parse Nmap XML. Truncated documents are recovered host by host."""
    if not data.strip():
        raise MalformedScanError("The scan output is empty")
    if b"<!ENTITY" in data:
        raise MalformedScanError(
            "Refusing to parse XML that declares entities",
            hint="Nmap never produces these; the file may have been tampered with",
        )

    warnings: list[str] = []
    try:
        root = _fromstring(data)
    except ET.ParseError:
        return _recover_partial(data, max_script_chars)

    if root.tag != "nmaprun":
        raise MalformedScanError(
            f"This is XML, but not Nmap XML (root element <{root.tag}>)",
            hint="Export scans with 'nmap -oX file.xml'",
        )

    hosts: list[ObservedHost] = []
    for host_elem in root.findall("host"):
        host = _parse_host(host_elem, max_script_chars)
        if host is not None:
            hosts.append(host)

    finished = root.find("runstats/finished")
    complete = finished is not None and finished.get("exit", "success") != "error"
    if finished is None:
        warnings.append("The scan did not finish; results may be incomplete")
    elif finished.get("exit") == "error":
        warnings.append(f"Nmap reported an error: {finished.get('errormsg', 'unknown error')}")

    return ScanObservation(
        scanner_version=root.get("version", ""),
        args=root.get("args", ""),
        started_at=_epoch(root.get("start")),
        finished_at=_epoch(finished.get("time")) if finished is not None else None,
        complete=complete,
        hosts=hosts,
        warnings=warnings,
    )


def _recover_partial(data: bytes, max_script_chars: int) -> ScanObservation:
    tag = _NMAPRUN_TAG.search(data)
    if tag is None:
        raise MalformedScanError(
            "The file is not valid Nmap XML",
            hint="Check that it was produced with 'nmap -oX' and is not an HTML or text report",
        )
    try:
        run = _fromstring(tag.group(0) + b"</nmaprun>")
    except ET.ParseError as exc:
        raise MalformedScanError(f"The Nmap XML header is damaged: {exc}") from exc

    hosts: list[ObservedHost] = []
    skipped = 0
    for block in _HOST_BLOCK.findall(data):
        try:
            host = _parse_host(_fromstring(block), max_script_chars)
        except ET.ParseError:
            skipped += 1
            continue
        if host is not None:
            hosts.append(host)

    warnings = ["The scan output was incomplete; recovered every complete host record"]
    if skipped:
        warnings.append(f"{skipped} damaged host record(s) were skipped")
    return ScanObservation(
        scanner_version=run.get("version", ""),
        args=run.get("args", ""),
        started_at=_epoch(run.get("start")),
        complete=False,
        hosts=hosts,
        warnings=warnings,
    )
