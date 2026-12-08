from __future__ import annotations

import pytest

from netweave.core.exceptions import ResourceLimitExceeded, ScopeViolation, ValidationError
from netweave.core.security import Scope, normalize_scope, parse_scope_entry, redact


def resolver(mapping: dict[str, list[str]]):  # type: ignore[no-untyped-def]
    def resolve(name: str) -> list[str]:
        return mapping[name]

    return resolve


class TestScopeEntries:
    @pytest.mark.parametrize(
        "entry",
        [
            "10.10.11.5",
            "10.10.0.0/16",
            "192.168.1.0/24",
            "127.0.0.1",
            "100.64.0.0/10",
            "fd00::/64",
            "::1",
        ],
    )
    def test_private_lab_ranges_are_accepted(self, entry: str) -> None:
        parse_scope_entry(entry, allow_public=False)

    @pytest.mark.parametrize("entry", ["8.8.8.8", "1.0.0.0/8", "10.0.0.0/7"])
    def test_public_ranges_need_opt_in(self, entry: str) -> None:
        with pytest.raises(ScopeViolation, match="public"):
            parse_scope_entry(entry, allow_public=False)
        parse_scope_entry(entry, allow_public=True)

    @pytest.mark.parametrize("entry", ["0.0.0.0/0", "::/0", "224.0.0.1", "0.0.0.0", "240.0.0.0/4"])
    def test_dangerous_ranges_are_never_accepted(self, entry: str) -> None:
        with pytest.raises(ScopeViolation):
            parse_scope_entry(entry, allow_public=True)

    @pytest.mark.parametrize(
        "entry", ["lantern.thm", "10.10.11.5;id", "10.10.11.0/33", "--script", ""]
    )
    def test_non_addresses_are_rejected(self, entry: str) -> None:
        with pytest.raises(ValidationError):
            parse_scope_entry(entry, allow_public=False)

    def test_normalize_splits_dedupes_and_sorts(self) -> None:
        assert normalize_scope(
            ["10.10.11.0/24, 10.10.10.5", "10.10.11.7/24"], allow_public=False
        ) == [
            "10.10.10.5/32",
            "10.10.11.0/24",
        ]

    def test_empty_scope_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            normalize_scope(["  ", ""], allow_public=False)


class TestScopeResolution:
    scope = Scope(["10.10.11.0/24", "fd00::/64"], allow_public=False)

    def test_ip_inside_scope(self) -> None:
        resolved = self.scope.resolve("10.10.11.23", max_addresses=256)
        assert resolved.nmap_targets == ("10.10.11.23",)

    def test_network_inside_scope(self) -> None:
        resolved = self.scope.resolve("10.10.11.16/28", max_addresses=256)
        assert resolved.nmap_targets == ("10.10.11.16/28",)
        assert resolved.address_count == 16

    @pytest.mark.parametrize("target", ["10.10.12.1", "10.10.0.0/16", "192.168.1.1", "fd01::1"])
    def test_outside_scope_is_refused(self, target: str) -> None:
        with pytest.raises(ScopeViolation, match="outside"):
            self.scope.resolve(target, max_addresses=1 << 20)

    def test_network_larger_than_limit(self) -> None:
        with pytest.raises(ResourceLimitExceeded):
            self.scope.resolve("10.10.11.0/24", max_addresses=16)

    def test_hostname_resolved_and_checked(self) -> None:
        resolved = self.scope.resolve(
            "lantern.thm", max_addresses=10, resolver=resolver({"lantern.thm": ["10.10.11.23"]})
        )
        # Nmap receives the address, never the hostname (no DNS rebinding window).
        assert resolved.nmap_targets == ("10.10.11.23",)

    def test_hostname_resolving_outside_scope(self) -> None:
        with pytest.raises(ScopeViolation, match="outside"):
            self.scope.resolve(
                "evil.thm",
                max_addresses=10,
                resolver=resolver({"evil.thm": ["10.10.11.23", "93.184.216.34"]}),
            )

    @pytest.mark.parametrize(
        "target", ["-sC", "--script=x", "10.10.11.1 -oN /tmp/x", "a;b", "$(id)", "x" * 300]
    )
    def test_injection_shaped_targets_are_rejected(self, target: str) -> None:
        with pytest.raises((ValidationError, ScopeViolation)):
            self.scope.resolve(target, max_addresses=10, resolver=resolver({}))

    def test_public_scope_target_needs_opt_in_at_scan_time_too(self) -> None:
        scope = Scope(["93.184.216.0/24"], allow_public=True)
        assert scope.resolve("93.184.216.34", max_addresses=10).nmap_targets == ("93.184.216.34",)


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("/backup?password=hunter2", "hunter2"),
        ("passwd: s3cr3t!", "s3cr3t!"),
        ("api_key=abcd1234efgh", "abcd1234efgh"),
        ("Authorization: Bearer eyJhbGciOi.abc", "eyJhbGciOi.abc"),
        (
            "root:$6$saltsalt$abcdefghijklmnopqrstuv:19000:0:99999:7:::",
            "$6$saltsalt$abcdefghijklmnopqrstuv",
        ),
        ("AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
        ("http://admin:pa55@10.10.11.5/", "pa55"),
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3\n-----END OPENSSH PRIVATE KEY-----",
            "AAAAB3",
        ),
        (
            "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ),
    ],
)
def test_redaction_removes_secrets(text: str, secret: str) -> None:
    result = redact(text)
    assert secret not in result
    assert "[REDACTED]" in result


def test_redaction_keeps_ordinary_text() -> None:
    text = "OpenSSH 8.2p1 Ubuntu 4ubuntu0.5; Apache httpd 2.4.41; port 22/tcp open"
    assert redact(text) == text
    assert redact(redact("password=x1")) == redact("password=x1")
