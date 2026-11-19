import pytest

from analysis import netsafe
from analysis.netsafe import SsrfBlocked, literal_ip, resolve_public


@pytest.mark.parametrize("host", [
    "127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.9.9", "169.254.169.254", "100.64.0.1",
    "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "[::1]",
    "2130706433",      # decimal form of 127.0.0.1
    "0x7f.1",          # hex/short form
    "0177.0.0.1",      # octal form
])
def test_private_and_obfuscated_addresses_blocked(host):
    with pytest.raises(SsrfBlocked):
        resolve_public(host)


def test_public_literal_allowed_and_allow_private_flag():
    assert resolve_public("8.8.8.8") == ["8.8.8.8"]
    assert resolve_public("127.0.0.1", allow_private=True) == ["127.0.0.1"]  # tests only


def test_literal_ip_parsing():
    assert str(literal_ip("2130706433")) == "127.0.0.1"
    assert literal_ip("example.com") is None
    assert literal_ip("1e100.net") is None  # looks numeric-ish but is a hostname


def test_domain_resolving_to_private_is_blocked(monkeypatch):
    monkeypatch.setattr(netsafe.dns_raw, "a_records", lambda h: ["10.0.0.9"])
    monkeypatch.setattr(netsafe.dns_raw, "aaaa_records", lambda h: [])
    with pytest.raises(SsrfBlocked):
        resolve_public("evil.example")


def test_one_private_among_public_blocks(monkeypatch):
    monkeypatch.setattr(netsafe.dns_raw, "a_records", lambda h: ["8.8.8.8", "192.168.1.1"])
    monkeypatch.setattr(netsafe.dns_raw, "aaaa_records", lambda h: [])
    with pytest.raises(SsrfBlocked):
        resolve_public("mixed.example")
