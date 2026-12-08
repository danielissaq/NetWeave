from __future__ import annotations

import pytest

from netweave.core.exceptions import MalformedScanError
from netweave.core.models import ObservedService
from netweave.engines.cyan.parser import guess_os_family, normalize_os_family, parse_nmap_xml
from tests.conftest import nmap_fixture


def test_complete_linux_scan() -> None:
    obs = parse_nmap_xml(nmap_fixture("linux_ctf.xml"))
    assert obs.complete is True
    assert obs.scanner_version == "7.94SVN"
    assert obs.warnings == []
    (host,) = obs.hosts
    assert host.address == "10.10.11.23"
    assert host.hostname == "lantern.thm"
    assert (host.os_family, host.os_accuracy, host.os_source) == ("Linux", 95, "nmap")
    assert host.os_name == "Linux 4.15 - 5.8"
    ports = [(s.port, s.protocol) for s in host.services]
    # Closed port 111 is excluded; results are sorted.
    assert ports == [(21, "tcp"), (22, "tcp"), (80, "tcp"), (6379, "tcp"), (8443, "tcp")]
    ftp = host.services[0]
    assert ftp.name == "ftp" and ftp.product == "vsftpd" and ftp.version == "3.0.3"
    assert "Anonymous FTP login allowed" in ftp.scripts["ftp-anon"]
    assert ftp.cpes == ["cpe:/a:vsftpd:vsftpd:3.0.3"]
    assert host.services[-1].tunnel == "ssl"


def test_windows_host_scripts_and_heuristic_os() -> None:
    (host,) = parse_nmap_xml(nmap_fixture("windows_dc.xml")).hosts
    assert host.hostname == "dc01.vault.local"
    assert "not required" in host.scripts["smb2-security-mode"]
    # No OS fingerprint in the file, so the family is estimated from services.
    assert host.os_source == "heuristic"
    assert host.os_family == "Windows"
    assert 35 <= host.os_accuracy <= 75


def test_real_nmap_output_from_this_project() -> None:
    obs = parse_nmap_xml(nmap_fixture("real_localhost.xml"))
    (host,) = obs.hosts
    assert host.address == "127.0.0.1"
    (svc,) = host.services
    assert svc.name == "http" and svc.product == "SimpleHTTPServer"
    assert svc.scripts["http-title"] == "Directory listing for /"


def test_truncated_scan_is_recovered_host_by_host() -> None:
    obs = parse_nmap_xml(nmap_fixture("partial_truncated.xml"))
    assert obs.complete is False
    assert [h.address for h in obs.hosts] == ["10.10.11.23"]
    assert any("incomplete" in w for w in obs.warnings)


def test_scan_without_open_ports() -> None:
    obs = parse_nmap_xml(nmap_fixture("no_hosts.xml"))
    assert obs.complete is True
    assert obs.hosts[0].services == []


@pytest.mark.parametrize(
    ("fixture", "message"),
    [
        ("not_nmap.xml", "not Nmap XML"),
        ("garbage.xml", "not valid Nmap XML"),
        ("entity_bomb.xml", "entities"),
    ],
)
def test_bad_input_is_rejected(fixture: str, message: str) -> None:
    with pytest.raises(MalformedScanError, match=message):
        parse_nmap_xml(nmap_fixture(fixture))


def test_empty_input_is_rejected() -> None:
    with pytest.raises(MalformedScanError, match="empty"):
        parse_nmap_xml(b"   ")


def test_external_entity_is_rejected() -> None:
    xxe = b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>'
    with pytest.raises(MalformedScanError):
        parse_nmap_xml(xxe)


def test_script_output_is_truncated() -> None:
    obs = parse_nmap_xml(nmap_fixture("linux_ctf.xml"), max_script_chars=10)
    assert all(len(v) <= 10 for s in obs.hosts[0].services for v in s.scripts.values())


def test_invalid_port_numbers_are_skipped() -> None:
    xml = (
        b'<nmaprun version="7.94"><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
        b'<ports><port protocol="tcp" portid="99999"><state state="open"/></port>'
        b'<port protocol="tcp" portid="abc"><state state="open"/></port>'
        b'<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports>'
        b'</host><runstats><finished time="1" exit="success"/></runstats></nmaprun>'
    )
    (host,) = parse_nmap_xml(xml).hosts
    assert [s.port for s in host.services] == [22]


def test_down_hosts_and_hosts_without_address_are_ignored() -> None:
    xml = (
        b'<nmaprun><host><status state="down"/><address addr="10.0.0.2" addrtype="ipv4"/></host>'
        b'<host><status state="up"/></host><runstats><finished exit="success"/></runstats></nmaprun>'
    )
    assert parse_nmap_xml(xml).hosts == []


def test_nmap_error_exit_is_reported() -> None:
    xml = b'<nmaprun><runstats><finished exit="error" errormsg="boom"/></runstats></nmaprun>'
    obs = parse_nmap_xml(xml)
    assert obs.complete is False
    assert "boom" in obs.warnings[0]


@pytest.mark.parametrize(
    ("raw", "family"),
    [
        ("Linux", "Linux"),
        ("Windows", "Windows"),
        ("FreeBSD", "BSD"),
        ("Mac OS X", "Apple"),
        ("embedded", "Other"),
        ("", "Unknown"),
    ],
)
def test_normalize_os_family(raw: str, family: str) -> None:
    assert normalize_os_family(raw) == family


def test_guess_os_family() -> None:
    win = [
        ObservedService(port=445, name="microsoft-ds"),
        ObservedService(port=3389, name="ms-wbt-server", ostype="Windows"),
    ]
    lin = [
        ObservedService(
            port=22, name="ssh", product="OpenSSH", extrainfo="Ubuntu Linux", ostype="Linux"
        )
    ]
    assert guess_os_family(win)[0] == "Windows"
    assert guess_os_family(lin)[0] == "Linux"
    assert guess_os_family([]) == ("Unknown", 0)
    assert guess_os_family(win)[1] <= 75
