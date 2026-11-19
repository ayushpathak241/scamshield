from pathlib import Path

import pytest

from analysis.headers import analyze_headers, classify_ip, geolocate
from analysis.mime import parse_bytes

FIX = Path(__file__).parent / "fixtures"


def load(name):
    return parse_bytes((FIX / name).read_bytes())


def test_received_chain_order_and_delays():
    h = analyze_headers(load("sample_phish_bank.eml"), geo=False)
    hops = h["hops"]
    assert [x["ip"] for x in hops] == ["8.8.8.8", "203.0.113.45", "10.0.0.7"]
    assert hops[0]["delay_seconds"] is None
    assert hops[1]["delay_seconds"] == 12   # 09:59:58 -> 10:00:10
    assert hops[2]["delay_seconds"] == 20   # 10:00:10 -> 10:00:30
    assert h["total_delay_seconds"] == 32
    assert h["origin_ip"] == "8.8.8.8"      # first *public* IP
    assert not h["headers_limited"]


def test_ip_classification():
    assert classify_ip("10.0.0.7")["scope"] == "private"
    assert classify_ip("192.168.1.20")["note"].startswith("RFC1918")
    assert classify_ip("8.8.8.8")["scope"] == "public"
    assert classify_ip("2001:db8::1")["version"] == 6
    assert classify_ip("127.0.0.1")["scope"] == "loopback"
    assert classify_ip("203.0.113.45")["scope"] == "reserved"  # documentation range


def test_domain_mismatches():
    codes = {m["code"] for m in analyze_headers(load("sample_phish_bank.eml"), geo=False)["mismatches"]}
    assert codes == {"return_path_mismatch", "reply_to_mismatch", "message_id_mismatch"}
    assert analyze_headers(load("sample_clean.eml"), geo=False)["mismatches"] == []


def test_ipv6_hop_and_no_headers():
    h = analyze_headers(load("sample_clean.eml"), geo=False)
    assert h["hops"][0]["ip"] == "2001:db8::1"
    empty = analyze_headers(parse_bytes(b"From: a@b.example\r\n\r\nhi"), geo=False)
    assert empty["headers_limited"] is True


def test_geolocate_real_db():
    from app.config import settings
    if not Path(settings.geolite2_db_path).exists():
        pytest.skip("GeoLite2 database not downloaded")
    assert geolocate("8.8.8.8")["country"] == "United States"
    assert geolocate("10.0.0.7") is None
