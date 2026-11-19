"""Unit tests for the hand-written DNS resolver, plus live cross-checks vs dnspython."""
import struct

import dns.resolver
import pytest

from analysis import dns_raw
from analysis.dns_raw import DnsError, build_query, decode_name, parse_response


def _response(qid=0x1234, tc=0, answers=b"", ancount=0, rcode=0, name="example.com", qtype=1):
    flags = 0x8180 | (tc << 9) | rcode
    head = struct.pack("!HHHHHH", qid, flags, 1, ancount, 0, 0)
    return head + dns_raw.encode_name(name) + struct.pack("!HH", qtype, 1) + answers


def test_build_query_exact_bytes():
    q = build_query("example.com", "A", qid=0x1234)
    assert q == bytes.fromhex("123401000001000000000000" "076578616d706c6503636f6d00" "00010001")


def test_underscore_and_idn_names_encode():
    assert dns_raw.encode_name("_dmarc.example.com").startswith(b"\x06_dmarc")
    assert b"xn--" in dns_raw.encode_name("bücher.example")


def test_parse_a_record_with_name_compression():
    # answer name is a pointer (0xC00C) to the question name at offset 12
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
    parsed = parse_response(_response(answers=rr, ancount=1))
    ans = parsed["answers"][0]
    assert ans["name"] == "example.com" and ans["data"] == "93.184.216.34" and ans["ttl"] == 300
    assert parsed["header"]["qr"] == 1 and parsed["header"]["rcode_name"] == "NOERROR"


def test_parse_mx_and_multistring_txt():
    mx_data = struct.pack("!H", 10) + b"\x04mail\xc0\x0c"  # mail + pointer to example.com
    mx = b"\xc0\x0c" + struct.pack("!HHIH", 15, 1, 60, len(mx_data)) + mx_data
    txt_data = b"\x05v=spf" + b"\x04 ip4"
    txt = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(txt_data)) + txt_data
    parsed = parse_response(_response(answers=mx + txt, ancount=2))
    assert parsed["answers"][0]["data"] == {"preference": 10, "host": "mail.example.com"}
    assert parsed["answers"][1]["data"]["text"] == "v=spf ip4"  # strings concatenated


def test_pointer_loop_and_truncated_packet_rejected():
    loop = b"\xc0\x0c"  # pointer to itself at offset 12
    with pytest.raises(DnsError):
        decode_name(b"\x00" * 12 + loop, 12)
    with pytest.raises(DnsError):
        parse_response(b"\x12\x34\x81")


def test_tcp_fallback_when_truncated(monkeypatch):
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])

    def fake_udp(server, query, timeout):
        return _response(qid=struct.unpack("!H", query[:2])[0], tc=1)

    def fake_tcp(server, query, timeout):
        return _response(qid=struct.unpack("!H", query[:2])[0], answers=rr, ancount=1)

    monkeypatch.setattr(dns_raw, "_udp_exchange", fake_udp)
    monkeypatch.setattr(dns_raw, "_tcp_exchange", fake_tcp)
    result = dns_raw.resolve("example.com", "A", servers=["192.0.2.1"])
    assert result["transport"] == "tcp" and result["tc_retry"] is True
    assert result["response"]["answers"][0]["data"] == "1.2.3.4"


# --- live tests (skipped when offline) --------------------------------------
@pytest.fixture(scope="module")
def net():
    try:
        dns_raw.resolve("example.com", "A", timeout=2)
    except DnsError:
        pytest.skip("no outbound DNS (UDP 53)")


def _dnspython(name, rtype):
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = ["8.8.8.8"]
    return r.resolve(name, rtype)


def test_live_matches_dnspython(net):
    assert sorted(dns_raw.a_records("dns.google")) == sorted(str(x) for x in _dnspython("dns.google", "A"))
    assert dns_raw.mx_records("gmail.com") == sorted(
        (x.preference, str(x.exchange).rstrip(".")) for x in _dnspython("gmail.com", "MX"))
    mine = {t for t in dns_raw.txt_records("gmail.com") if t.startswith("v=spf1")}
    theirs = {b"".join(x.strings).decode() for x in _dnspython("gmail.com", "TXT")
              if b"".join(x.strings).startswith(b"v=spf1")}
    assert mine == theirs


def test_live_ptr_and_aaaa_and_nxdomain(net):
    assert "dns.google" in dns_raw.ptr_records("8.8.8.8")
    assert any(":" in ip for ip in dns_raw.aaaa_records("dns.google"))
    assert dns_raw.a_records("this-domain-does-not-exist-scamshield.invalid") == []


def test_live_tcp_equals_udp(net):
    udp = dns_raw.resolve("gmail.com", "MX")
    tcp = dns_raw.resolve("gmail.com", "MX", force_tcp=True)
    assert tcp["transport"] == "tcp"
    # servers rotate record order (round robin), so compare as sorted lists
    assert sorted(r["text"] for r in udp["response"]["answers"]) == sorted(r["text"] for r in tcp["response"]["answers"])
