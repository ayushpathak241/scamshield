"""Auth-check tests: DMARC logic is tested with a fake DNS; MX/PTR also run live."""
import pytest

from analysis import auth_checks, dns_raw
from analysis.auth_checks import (
    aligned,
    check_dmarc,
    parse_authentication_results,
    parse_dmarc,
)
from analysis.mime import parse_bytes


def fake_dns(monkeypatch, records):
    monkeypatch.setattr(dns_raw, "txt_records", lambda name: records.get(name, []))


def test_parse_dmarc_tags():
    t = parse_dmarc("v=DMARC1; p=reject; rua=mailto:a@x.example; aspf=s")
    assert t["p"] == "reject" and t["aspf"] == "s" and t["rua"] == "mailto:a@x.example"


def test_alignment_modes():
    assert aligned("mail.bank.co.in", "bank.co.in", "r")
    assert not aligned("mail.bank.co.in", "bank.co.in", "s")
    assert not aligned("evil.example", "bank.co.in", "r")


def test_dmarc_pass_via_spf_relaxed(monkeypatch):
    fake_dns(monkeypatch, {"_dmarc.bank.example": ["v=DMARC1; p=reject"]})
    r = check_dmarc("bank.example", {"result": "pass", "domain": "mail.bank.example"}, {"signatures": []})
    assert r["result"] == "pass" and r["policy"] == "reject" and r["spf_aligned"]


def test_dmarc_fail_when_spf_passes_but_unaligned(monkeypatch):
    fake_dns(monkeypatch, {"_dmarc.bank.example": ["v=DMARC1; p=quarantine"]})
    # SPF passed for the attacker's own domain, but From says bank.example
    r = check_dmarc("bank.example", {"result": "pass", "domain": "evil.example"}, {"signatures": []})
    assert r["result"] == "fail" and r["policy"] == "quarantine"


def test_dmarc_pass_via_dkim_and_org_domain_fallback(monkeypatch):
    fake_dns(monkeypatch, {"_dmarc.bank.example": ["v=DMARC1; p=none; sp=reject"]})
    sigs = {"signatures": [{"domain": "bank.example", "result": "pass"}]}
    r = check_dmarc("news.bank.example", {"result": "fail"}, sigs)
    assert r["result"] == "pass" and r["found_at"] == "_dmarc.bank.example" and r["policy"] == "reject"


def test_dmarc_none_when_no_record(monkeypatch):
    fake_dns(monkeypatch, {})
    assert check_dmarc("nodmarc.example", {"result": "none"}, {"signatures": []})["result"] == "none"


def test_authentication_results_parsing_and_comparison():
    msg = parse_bytes(b"Authentication-Results: mx.google.com;\r\n dkim=pass header.i=@x.example;\r\n"
                      b" spf=softfail (domain...) smtp.mailfrom=a@x.example;\r\n dmarc=fail (p=REJECT)\r\n\r\nhi")
    theirs = parse_authentication_results(msg)
    assert theirs == {"dkim": "pass", "spf": "softfail", "dmarc": "fail"}
    rows = auth_checks.compare_with_server({"spf": "fail", "dkim": "pass", "dmarc": "fail"}, theirs)
    assert {r["check"]: r["agree"] for r in rows} == {"spf": False, "dkim": True, "dmarc": True}


def test_pick_sending_hop_is_last_public():
    hops = [{"ip": "8.8.8.8", "ip_info": {"scope": "public"}},
            {"ip": "10.0.0.1", "ip_info": {"scope": "private"}}]
    assert auth_checks.pick_sending_hop(hops)["ip"] == "8.8.8.8"
    assert auth_checks.pick_sending_hop([]) is None


def test_no_dkim_header_gives_none():
    msg = parse_bytes(b"From: a@b.example\r\n\r\nhi")
    assert auth_checks.check_dkim(msg, b"x")["result"] == "none"


@pytest.fixture(scope="module")
def net():
    try:
        dns_raw.resolve("example.com", "A", timeout=2)
    except dns_raw.DnsError:
        pytest.skip("no outbound DNS")


def test_live_mx_and_ptr(net):
    assert auth_checks.check_mx("gmail.com")["has_mx"] is True
    assert auth_checks.check_mx("this-domain-does-not-exist-scamshield.invalid")["has_mx"] is False
    ptr = auth_checks.check_ptr("8.8.8.8")
    assert "dns.google" in ptr["ptr"] and ptr["forward_confirmed"] is True


def test_live_spf_pass_and_fail(net):
    ok = auth_checks.check_spf("209.85.220.69", "a@google.com", "mail-sor-f69.google.com")
    assert ok["result"] == "pass" and ok["domain"] == "google.com"
    # an IP not authorised by google.com's SPF record (google ends in -all/~all)
    bad = auth_checks.check_spf("203.0.113.9", "a@google.com", "evil.example")
    assert bad["result"] in ("fail", "softfail")
