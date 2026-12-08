"""Security primitives: authorized scope, redaction and safe file handling.

Scope rules (enforced for every scan, from the CLI, the API and the dashboard):

* An assessment has an explicit scope: a list of IP addresses or CIDR networks.
* Scope entries must not be public internet addresses unless the operator set
  ``general.allow_public_targets = true``. Private, loopback, link local and
  carrier grade NAT ranges (used by CTF VPNs) are allowed.
* A scan target may be an IP address, a CIDR network or a hostname. Hostnames
  are resolved first and every resolved address must be inside the scope; Nmap
  then receives the resolved addresses, never the hostname, so a DNS answer
  cannot change between the check and the scan.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import socket
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from netweave.core.exceptions import ResourceLimitExceeded, ScopeViolation, ValidationError

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str], list[str]]

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def _is_public(network: IPNetwork) -> bool:
    return network.network_address.is_global or network.broadcast_address.is_global


def _forbidden_reason(network: IPNetwork) -> str | None:
    addr = network.network_address
    if network.prefixlen == 0:
        return "a network covering the whole address space is never a valid scope"
    if addr.is_multicast:
        return "multicast addresses cannot be scanned"
    if addr.is_unspecified:
        return "the unspecified address cannot be scanned"
    if addr.is_loopback:
        return None
    if addr.is_reserved:
        return "reserved addresses cannot be scanned"
    return None


def parse_scope_entry(entry: str, *, allow_public: bool) -> IPNetwork:
    """Validate one scope entry and return it as a normalized network."""
    text = entry.strip()
    if not text:
        raise ValidationError("Scope entries cannot be empty")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ValidationError(
            f"'{text}' is not an IP address or CIDR network",
            hint="Use entries like 10.10.11.5 or 10.10.0.0/16; hostnames are resolved at scan time",
        ) from exc
    reason = _forbidden_reason(network)
    if reason:
        raise ScopeViolation(f"Scope entry {text} rejected: {reason}")
    if _is_public(network) and not allow_public:
        raise ScopeViolation(
            f"Scope entry {text} contains public internet addresses",
            hint=(
                "NetWeave only scans private lab ranges by default. If you have written "
                "authorization, set general.allow_public_targets = true in the config file"
            ),
        )
    return network


def normalize_scope(entries: Iterable[str], *, allow_public: bool) -> list[str]:
    networks: list[IPNetwork] = []
    for raw in entries:
        for piece in re.split(r"[\s,]+", raw):
            if piece:
                networks.append(parse_scope_entry(piece, allow_public=allow_public))
    if not networks:
        raise ValidationError("An assessment needs at least one scope entry")
    unique = sorted(set(networks), key=lambda n: (n.version, n.network_address, n.prefixlen))
    return [str(n) for n in unique]


def system_resolver(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValidationError(f"Could not resolve hostname '{hostname}': {exc.strerror}") from exc
    return sorted({str(info[4][0]) for info in infos})


@dataclass(frozen=True)
class ResolvedTarget:
    """A scan target after validation. ``nmap_targets`` is what Nmap receives."""

    original: str
    nmap_targets: tuple[str, ...]
    address_count: int


class Scope:
    """The authorized address space of one assessment."""

    def __init__(self, entries: Iterable[str], *, allow_public: bool) -> None:
        self.allow_public = allow_public
        self.networks: list[IPNetwork] = [
            parse_scope_entry(e, allow_public=allow_public) for e in entries
        ]
        if not self.networks:
            raise ValidationError("An assessment needs at least one scope entry")

    def contains_address(self, address: IPAddress) -> bool:
        return any(address.version == net.version and address in net for net in self.networks)

    def contains_network(self, network: IPNetwork) -> bool:
        return any(
            network.version == net.version and network.subnet_of(net)  # type: ignore[arg-type]
            for net in self.networks
        )

    def resolve(
        self, target: str, *, max_addresses: int, resolver: Resolver = system_resolver
    ) -> ResolvedTarget:
        """Validate a target against this scope and return what Nmap may scan."""
        text = target.strip()
        if not text:
            raise ValidationError("Target cannot be empty")
        if text.startswith("-"):
            raise ValidationError("Targets cannot start with '-'")

        network: IPNetwork | None
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            network = None

        if network is not None:
            if network.num_addresses > max_addresses:
                raise ResourceLimitExceeded(
                    f"{text} covers {network.num_addresses} addresses; "
                    f"the limit is {max_addresses}",
                    hint="Scan a smaller network or raise scan.max_targets",
                )
            if not self.contains_network(network):
                raise ScopeViolation(
                    f"{text} is outside the authorized scope ({', '.join(map(str, self.networks))})"
                )
            if _is_public(network) and not self.allow_public:
                raise ScopeViolation(f"{text} is a public address and public targets are disabled")
            label = str(network.network_address) if network.num_addresses == 1 else str(network)
            return ResolvedTarget(text, (label,), network.num_addresses)

        if not _HOSTNAME_RE.match(text):
            raise ValidationError(f"'{text}' is not a valid IP address, network or hostname")
        addresses = [ipaddress.ip_address(a) for a in resolver(text)]
        if not addresses:
            raise ValidationError(f"Hostname '{text}' did not resolve to any address")
        outside = [str(a) for a in addresses if not self.contains_address(a)]
        if outside:
            raise ScopeViolation(
                f"{text} resolves to {', '.join(outside)}, which is outside the authorized scope"
            )
        if any(a.is_global for a in addresses) and not self.allow_public:
            raise ScopeViolation(
                f"{text} resolves to a public address and public targets are disabled"
            )
        if len(addresses) > max_addresses:
            raise ResourceLimitExceeded(f"{text} resolves to more than {max_addresses} addresses")
        return ResolvedTarget(text, tuple(str(a) for a in addresses), len(addresses))


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

REDACTED = "[REDACTED]"

_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S
        ),
        f"-----BEGIN PRIVATE KEY-----{REDACTED}-----END PRIVATE KEY-----",
    ),
    (
        re.compile(r"(?i)\b(authorization\s*:\s*(?:basic|bearer|token)\s+)[^\s\"'<>]+"),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(
            r"(?i)\b((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[=:]\s*)"
            r"(?!\[REDACTED\])[^\s\"'<>,;&]+"
        ),
        rf"\1{REDACTED}",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b"), REDACTED),
    (re.compile(r"\$(?:1|2[abxy]?|5|6|y|gy|7)\$[^\s:\"'<>]{8,}"), REDACTED),
    (re.compile(r"(?i)\b(https?://[^\s:/@\"'<>]+:)[^\s@/\"'<>]+(@)"), rf"\1{REDACTED}\2"),
]


def redact(text: str) -> str:
    """Remove credentials, tokens, private keys and password hashes from text.

    Applied at every output boundary: logs, reports, AI prompts and the
    dashboard. Raw evidence files on disk are never modified, so their
    SHA 256 hashes stay valid.
    """
    if not text:
        return text
    for pattern, replacement in _REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIR_MODE)
    with contextlib.suppress(PermissionError):  # not our directory; leave it alone
        path.chmod(PRIVATE_DIR_MODE)
    return path


def write_private_file(path: Path, data: bytes) -> None:
    """Atomically write ``data`` to ``path`` with mode 0600."""
    ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=path.suffix)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.chmod(PRIVATE_FILE_MODE)
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


@contextmanager
def private_temp_dir(parent: Path) -> Iterator[Path]:
    """A fresh 0700 directory under ``parent`` that is removed afterwards."""
    ensure_private_dir(parent)
    directory = Path(tempfile.mkdtemp(dir=parent, prefix="job-"))
    try:
        yield directory
    finally:
        for child in directory.iterdir():
            child.unlink(missing_ok=True)
        directory.rmdir()


def safe_child(root: Path, relative: str) -> Path:
    """Join ``relative`` onto ``root`` and refuse anything that escapes ``root``."""
    candidate = (root / relative).resolve()
    if not candidate.is_relative_to(root.resolve()):
        raise ValidationError("Refusing to access a path outside the data directory")
    return candidate
