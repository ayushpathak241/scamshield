import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from analysis import dns_raw, rdap


def make_client(created_days_ago=None, status=200):
    created = (datetime.now(UTC) - timedelta(days=created_days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ") if created_days_ago is not None else None

    def handler(request: httpx.Request):
        if request.url.host == "data.iana.org":
            return httpx.Response(200, json={"services": [[["xyz", "com"], ["https://rdap.test/"]]]})
        assert request.url.path == "/domain/scam-example.xyz"  # query is for the registrable domain
        if status != 200:
            return httpx.Response(status, json={})
        events = [{"eventAction": "registration", "eventDate": created}] if created else []
        events.append({"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"})
        return httpx.Response(200, json={"events": events, "status": ["active"], "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Test Registrar Ltd"]]]}]})
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def no_cache_file(tmp_path, monkeypatch):
    monkeypatch.setattr(rdap, "CACHE_FILE", tmp_path / "rdap.json")


@pytest.mark.parametrize("days,flag", [(2, "domain_very_new"), (15, "domain_new"), (60, "domain_recent"), (900, None)])
def test_age_flags(days, flag):
    r = rdap.lookup_domain("login.scam-example.xyz", client=make_client(days))
    assert r["registered"] and r["registrar"] == "Test Registrar Ltd" and abs(r["age_days"] - days) <= 1
    assert {f["code"] for f in r["flags"]} == ({flag} if flag else set())


def test_not_registered_and_server_error_and_no_rdap_for_tld():
    assert rdap.lookup_domain("scam-example.xyz", client=make_client(status=404))["registered"] is False
    r = rdap.lookup_domain("scam-example.xyz", client=make_client(status=500))
    assert r["available"] is False and r["flags"] == []  # failure lowers confidence, never crashes
    assert "no RDAP server" in rdap.lookup_domain("thing.nosuchtld", client=make_client(1))["reason"]


def test_invalid_names_rejected_without_network():
    assert rdap.lookup_domain("../../etc/passwd")["available"] is False
    assert rdap.lookup_domain("bad domain.com")["available"] is False


def test_bootstrap_is_cached(tmp_path):
    client = make_client(100)
    rdap.lookup_domain("scam-example.xyz", client=client)
    assert "services" in json.loads((tmp_path / "rdap.json").read_text())


@pytest.fixture(scope="module")
def net():
    try:
        dns_raw.resolve("example.com", timeout=2)
    except dns_raw.DnsError:
        pytest.skip("offline")


def test_live_rdap_com_and_in(net, monkeypatch):
    monkeypatch.undo()  # use the real cache location for live runs
    g = rdap.lookup_domain("www.google.com")
    assert g["registered"] and g["age_days"] > 9000 and g["flags"] == []  # registered 1997
    s = rdap.lookup_domain("mail.sbi.co.in")
    assert s["available"] and s["age_days"] > 3000  # .in registry (NIXI) answers RDAP
