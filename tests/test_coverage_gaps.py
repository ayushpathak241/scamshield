"""Offline tests for error paths and orchestration in modules that only had live coverage."""
import datetime
import socket
import ssl
import struct
import subprocess
import threading
from email import message_from_bytes, policy
from typing import ClassVar

import dkim
import icmplib
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from analysis import auth_checks, dns_raw, netsafe, network, pipeline, threat_feeds, tls_cert
from analysis.dns_raw import DnsError
from analysis.mime import parse_bytes


# ===================================================================== auth_checks
def msg(raw: bytes):
    return message_from_bytes(raw, policy=policy.default)


def test_spf_wrapper_success_and_library_failure(monkeypatch):
    monkeypatch.setattr(auth_checks.spf, "check2", lambda ip, mf, helo: ("softfail", "not authorised"))
    r = auth_checks.check_spf("1.2.3.4", "a@x.example", "h.example")
    assert r == {"result": "softfail", "detail": "not authorised", "ip": "1.2.3.4", "domain": "x.example"}

    def boom(*a):
        raise RuntimeError("dns exploded")
    monkeypatch.setattr(auth_checks.spf, "check2", boom)
    assert auth_checks.check_spf("1.2.3.4", "a@x.example", "h")["result"] == "temperror"      # never crashes a scan


def test_dkim_dns_hook(monkeypatch):
    monkeypatch.setattr(dns_raw, "txt_records", lambda name: ["v=DKIM1; p=KEY"] if name == "sel._domainkey.x.example" else [])
    assert auth_checks._dkim_dns(b"sel._domainkey.x.example.") == b"v=DKIM1; p=KEY"
    assert auth_checks._dkim_dns(b"missing._domainkey.x.example") is None

    def fail(name):
        raise DnsError("timeout")
    monkeypatch.setattr(dns_raw, "txt_records", fail)
    assert auth_checks._dkim_dns(b"a.b") is None and auth_checks._dkim_dns(b"\xff\xfe") is None


class FakeDkim:
    outcomes: ClassVar[list] = []

    def __init__(self, raw):
        pass

    def verify(self, idx=0, dnsfunc=None):
        outcome = FakeDkim.outcomes[idx]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def test_dkim_each_signature_is_judged_separately(monkeypatch):
    monkeypatch.setattr(auth_checks.dkim, "DKIM", FakeDkim)
    FakeDkim.outcomes = [False, dkim.ValidationError("bad hash"), True, RuntimeError("weird")]
    raw = b"".join(f"DKIM-Signature: v=1; a=rsa-sha256; d=d{i}.example; s=sel{i}; b=xx\r\n".encode() for i in range(4)) + b"From: a@b.c\r\n\r\nhi"
    r = auth_checks.check_dkim(msg(raw), raw)
    assert [s["result"] for s in r["signatures"]] == ["fail", "fail", "pass", "error"] and r["result"] == "pass"
    assert r["signatures"][0]["domain"] == "d0.example" and r["signatures"][1]["detail"] == "bad hash"
    FakeDkim.outcomes = [False]
    one = b"DKIM-Signature: v=1; d=x.example; s=a; b=y\r\nFrom: a@b.c\r\n\r\nhi"
    assert auth_checks.check_dkim(msg(one), one)["result"] == "fail"


def test_mx_and_ptr_failure_paths(monkeypatch):
    def fail(name):
        raise DnsError("SERVFAIL")
    monkeypatch.setattr(dns_raw, "mx_records", fail)
    assert auth_checks.check_mx("x.example")["has_mx"] is None
    monkeypatch.setattr(dns_raw, "mx_records", lambda d: [])
    monkeypatch.setattr(dns_raw, "a_records", lambda d: ["1.2.3.4"])
    monkeypatch.setattr(dns_raw, "aaaa_records", lambda d: [])
    assert auth_checks.check_mx("x.example") == {"has_mx": False, "implicit_mx_via_address": True, "mx": []}
    monkeypatch.setattr(dns_raw, "ptr_records", fail)
    assert auth_checks.check_ptr("1.2.3.4")["forward_confirmed"] is None
    monkeypatch.setattr(dns_raw, "ptr_records", lambda ip: ["host.example"])
    assert auth_checks.check_ptr("1.2.3.4")["forward_confirmed"] is True
    monkeypatch.setattr(dns_raw, "a_records", lambda d: ["9.9.9.9"])
    assert auth_checks.check_ptr("1.2.3.4")["forward_confirmed"] is False                       # PTR does not point back to the IP


def test_run_auth_checks_orchestration(monkeypatch):
    monkeypatch.setattr(auth_checks, "check_spf", lambda ip, mf, helo: {"result": "pass", "domain": "bank.example", "ip": ip})
    monkeypatch.setattr(auth_checks, "check_dkim", lambda m, raw: {"result": "none", "signatures": []})
    monkeypatch.setattr(auth_checks, "check_dmarc", lambda d, s, k: {"result": "fail", "policy": "reject"})
    monkeypatch.setattr(auth_checks, "check_mx", lambda d: {"has_mx": True, "mx": []})
    monkeypatch.setattr(auth_checks, "check_ptr", lambda ip: {"ip": ip, "ptr": [], "forward_confirmed": False})
    raw = (b"Authentication-Results: mx.google.com; spf=pass; dkim=none; dmarc=fail\r\nReturn-Path: <bounce@bank.example>\r\n"
           b"From: Bank <alerts@bank.example>\r\n\r\nhi")
    hops = [{"ip": "8.8.8.8", "ip_info": {"scope": "public"}, "from_host": "mail.bank.example"}]
    out = auth_checks.run_auth_checks(msg(raw), raw, hops)
    assert out["sending_ip"] == "8.8.8.8" and out["mail_from"] == "bounce@bank.example" and out["helo"] == "mail.bank.example"
    assert {c["check"]: c["agree"] for c in out["comparison"]} == {"spf": True, "dkim": True, "dmarc": True}
    # no Return-Path and no hops: falls back to postmaster@<from domain>, and judges nothing it cannot judge
    bare = b"From: a@zzz.example\r\n\r\nhi"
    out2 = auth_checks.run_auth_checks(msg(bare), bare, [])
    assert out2["mail_from"] == "postmaster@zzz.example" and out2["spf"]["result"] == "none" and out2["ptr"]["forward_confirmed"] is None


def test_dmarc_lookup_error_and_strict_alignment(monkeypatch):
    def fail(name):
        raise DnsError("timeout")
    monkeypatch.setattr(dns_raw, "txt_records", fail)
    assert auth_checks.check_dmarc("x.example", {"result": "pass"}, {"signatures": []})["result"] == "temperror"


# ===================================================================== network
def test_ping_and_traceroute_failure_paths(monkeypatch):
    class Reply:
        is_alive, packets_sent, packets_received, packet_loss, min_rtt, avg_rtt, max_rtt = True, 2, 2, 0.0, 1.0, 2.0, 3.0
    monkeypatch.setattr(network.icmplib, "ping", lambda *a, **k: Reply())
    assert network.do_ping("8.8.8.8")["rtt_avg"] == 2.0

    def boom(*a, **k):
        raise icmplib.NameLookupError("x")
    monkeypatch.setattr(network.icmplib, "ping", boom)
    assert "error" in network.do_ping("8.8.8.8")
    monkeypatch.setattr(network.icmplib, "traceroute", boom)
    assert network.do_traceroute("8.8.8.8")["error"].startswith("NameLookupError")


def test_traceroute_falls_back_to_system_tool_on_permission_error(monkeypatch):
    def denied(*a, **k):
        raise icmplib.SocketPermissionError(privileged=False)
    monkeypatch.setattr(network.icmplib, "traceroute", denied)
    sample = " 1  192.168.1.1  2.1 ms\n 2  *\n 3  8.8.8.8  20.0 ms\n"
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout=sample, stderr="")
    monkeypatch.setattr(network.subprocess, "run", fake_run)
    monkeypatch.setattr(network.shutil, "which", lambda name: f"/usr/sbin/{name}")
    r = network.do_traceroute("8.8.8.8")
    assert r["method"] == "system traceroute" and r["responding_hops"] == 2 and "note" not in r
    assert seen["cmd"][:2] == ["/usr/sbin/traceroute", "-n"] and seen["cmd"][-1] == "8.8.8.8"          # argument list, never a shell string
    assert network.do_traceroute("2001:db8::1")["method"] == "system traceroute" and seen["cmd"][0].endswith("traceroute6")
    monkeypatch.setattr(network.shutil, "which", lambda name: None)
    assert "not found" in network.do_traceroute("8.8.8.8")["error"]
    monkeypatch.setattr(network.shutil, "which", lambda name: "/usr/sbin/traceroute")
    monkeypatch.setattr(network.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired("t", 1)))
    assert network.do_traceroute("8.8.8.8")["error"] == "timed out"


def test_traceroute_rejects_a_non_ip_argument():
    with pytest.raises(ValueError):
        network._system_traceroute("8.8.8.8; rm -rf /", 5)                          # only validated IPs can reach the command line


def test_port_states(monkeypatch):
    def refuse(*a, **k):
        raise ConnectionRefusedError
    monkeypatch.setattr(network.socket, "create_connection", refuse)
    assert network.check_port("1.2.3.4", 80)["state"] == "closed"
    monkeypatch.setattr(network.socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(TimeoutError()))
    assert network.check_port("1.2.3.4", 80)["state"] == "filtered"
    monkeypatch.setattr(network.socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("no route")))
    assert network.check_port("1.2.3.4", 80)["state"] == "error"


def test_analyze_network_flags_dead_hosts_and_handles_resolution_errors(monkeypatch):
    monkeypatch.setattr(netsafe, "resolve_public", lambda host, allow_private=False: ["8.8.8.8"])
    monkeypatch.setattr(network, "do_ping", lambda ip: {"is_alive": False})
    monkeypatch.setattr(network, "check_port", lambda ip, port: {"port": port, "state": "filtered"})
    monkeypatch.setattr(network, "do_traceroute", lambda ip: {"hops": []})
    dead = network.analyze_network("gone.example")
    assert dead["flags"][0]["code"] == "host_unreachable" and "traceroute" in dead
    assert "traceroute" not in network.analyze_network("gone.example", do_trace=False)
    monkeypatch.setattr(network, "check_port", lambda ip, port: {"port": port, "state": "open"})
    assert network.analyze_network("up.example")["flags"] == []
    monkeypatch.setattr(netsafe, "resolve_public", lambda *a, **k: (_ for _ in ()).throw(netsafe.NetError("no DNS")))
    assert network.analyze_network("nx.example") == {"host": "nx.example", "error": "no DNS", "flags": []}
    monkeypatch.undo()                                                                              # real guard from here on
    assert network.analyze_network("x.example", ip="10.0.0.1")["flags"][0]["code"] == "ssrf_blocked"   # a supplied IP is guarded too


# ===================================================================== dns_raw
class FakeSock:
    def __init__(self, data=b""):
        self.data, self.sent = data, b""

    def sendall(self, b):
        self.sent += b

    def recv(self, n):
        chunk, self.data = self.data[:n], self.data[n:]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def response_packet(qid, answers=b"", an=0, rcode=0, name="example.com", qtype=1):
    head = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, an, 0, 0)
    return head + dns_raw.encode_name(name) + struct.pack("!HH", qtype, 1) + answers


def test_name_encoding_errors_and_unsupported_types():
    for bad in ("a..b.com", "x" * 64 + ".com"):
        with pytest.raises(DnsError):
            dns_raw.encode_name(bad)
    assert dns_raw.encode_name("") == b"\x00" and dns_raw.encode_name("a.b.") == b"\x01a\x01b\x00"
    with pytest.raises(DnsError):
        dns_raw.build_query("a.com", "BOGUS")
    with pytest.raises(DnsError):
        dns_raw.decode_name(b"\x00" * 12 + b"\x80\x00", 12)                         # reserved label type


def test_record_types_soa_aaaa_and_unknown():
    soa = (dns_raw.encode_name("ns.example.com") + dns_raw.encode_name("admin.example.com") + struct.pack("!IIIII", 7, 3600, 600, 86400, 300))
    rr = lambda t, data: b"\xc0\x0c" + struct.pack("!HHIH", t, 1, 60, len(data)) + data  # noqa: E731
    answers = rr(6, soa) + rr(28, bytes(15) + b"\x01") + rr(99, b"\xde\xad")
    parsed = dns_raw.parse_response(response_packet(1, answers, an=3))
    soa_rr, aaaa, unknown = parsed["answers"]
    assert soa_rr["data"]["serial"] == 7 and soa_rr["data"]["mname"] == "ns.example.com" and aaaa["data"] == "::1" and unknown["data"] == "dead"


def test_tcp_exchange_framing_and_short_reads(monkeypatch):
    query = dns_raw.build_query("example.com", qid=0x1234)
    reply = response_packet(0x1234)
    sock = FakeSock(struct.pack("!H", len(reply)) + reply)
    monkeypatch.setattr(dns_raw.socket, "create_connection", lambda *a, **k: sock)
    assert dns_raw._tcp_exchange("8.8.8.8", query, 3) == reply
    assert sock.sent[:2] == struct.pack("!H", len(query)) and sock.sent[2:] == query          # 2-byte length prefix on the wire
    monkeypatch.setattr(dns_raw.socket, "create_connection", lambda *a, **k: FakeSock(b"\x00"))
    with pytest.raises(DnsError, match="closed early"):
        dns_raw._tcp_exchange("8.8.8.8", query, 3)


def test_resolve_failure_modes(monkeypatch):
    def always_timeout(server, query, timeout):
        raise TimeoutError
    monkeypatch.setattr(dns_raw, "_udp_exchange", always_timeout)
    with pytest.raises(DnsError, match="all DNS servers failed"):
        dns_raw.resolve("example.com", servers=["192.0.2.1", "192.0.2.2"], retries=0)
    monkeypatch.setattr(dns_raw, "_udp_exchange", lambda s, q, t: response_packet(0x0001))      # wrong transaction id
    with pytest.raises(DnsError):
        dns_raw.resolve("example.com", servers=["192.0.2.1"], retries=0)
    monkeypatch.setattr(dns_raw, "_udp_exchange", lambda s, q, t: response_packet(struct.unpack("!H", q[:2])[0], rcode=2))
    with pytest.raises(DnsError, match="SERVFAIL"):
        dns_raw.a_records("example.com")
    monkeypatch.setattr(dns_raw, "_udp_exchange", lambda s, q, t: response_packet(struct.unpack("!H", q[:2])[0], rcode=3))
    assert dns_raw.a_records("nx.example") == []                                                 # NXDOMAIN is an empty answer, not an error


def test_hexdump_format_and_helpers(monkeypatch):
    dump = dns_raw.hexdump(b"ABC\x00" + bytes(range(32, 45)))
    assert dump.splitlines()[0].startswith("0000  41 42 43 00 20 21") and dump.splitlines()[0].endswith("ABC. !\"#$%&'()*+")
    assert dns_raw.hexdump(b"x" * 20).count("\n") == 1


# ===================================================================== tls_cert
def make_cert(directory, name, not_before, not_after, san=True):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(not_before).not_valid_after(not_after))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    (directory / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / f"{name}.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                              serialization.NoEncryption()))
    return directory / f"{name}.crt", directory / f"{name}.key"


def serve_tls(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                context.wrap_socket(conn, server_side=True).close()
            except (ssl.SSLError, OSError):
                conn.close()
    threading.Thread(target=loop, daemon=True).start()
    return listener


@pytest.mark.parametrize("days_before,days_after,expected", [
    (400, -1, "cert_expired"), (-5, 30, "cert_not_yet_valid"), (20, 60, "cert_new"), (2, 60, "cert_very_new")])
def test_certificate_validity_flags(tmp_path, days_before, days_after, expected):
    now = datetime.datetime.now(datetime.UTC)
    cert, key = make_cert(tmp_path, "valid.test", now - datetime.timedelta(days=days_before), now + datetime.timedelta(days=days_after))
    listener = serve_tls(cert, key)
    try:
        r = tls_cert.inspect_tls("valid.test", port=listener.getsockname()[1], allow_private=True, connect_ip="127.0.0.1")
        assert expected in {f["code"] for f in r["flags"]}
    finally:
        listener.close()


def test_common_name_is_used_when_there_is_no_san(tmp_path):
    now = datetime.datetime.now(datetime.UTC)
    cert, key = make_cert(tmp_path, "cn-only.test", now - datetime.timedelta(days=100), now + datetime.timedelta(days=100), san=False)
    listener = serve_tls(cert, key)
    try:
        r = tls_cert.inspect_tls("cn-only.test", port=listener.getsockname()[1], allow_private=True, connect_ip="127.0.0.1")
        assert r["san"] == [] and r["hostname_match"] is True and r["subject_cn"] == "cn-only.test"
    finally:
        listener.close()


def test_tls_inspector_error_paths(monkeypatch):
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()                                                                                # nothing listens here any more
    r = tls_cert.inspect_tls("x.test", port=port, allow_private=True, connect_ip="127.0.0.1", timeout=2)
    assert "error" in r and r["flags"][0]["code"] == "tls_unavailable"
    monkeypatch.setattr(netsafe, "resolve_public", lambda *a, **k: (_ for _ in ()).throw(netsafe.NetError("no such host")))
    assert tls_cert.inspect_tls("nx.test") == {"host": "nx.test", "error": "no such host", "flags": []}
    monkeypatch.undo()
    assert tls_cert.inspect_tls("x.test", connect_ip="10.0.0.1")["flags"][0]["code"] == "ssrf_blocked"   # explicit private IP refused


# ===================================================================== pipeline (stubbed network)
def test_online_pipeline_with_stubs_uses_feeds_and_safe_browsing(db, monkeypatch):
    threat_feeds._replace_feed(db, "openphish", ["http://listed.example/login"])
    monkeypatch.setattr(pipeline, "run_auth_checks", lambda m, raw, hops: {})
    monkeypatch.setattr(pipeline, "lookup_domain", lambda d: {"domain": d, "available": True, "flags": [], "registered": True})
    monkeypatch.setattr(pipeline, "_deep_link", lambda lk: {"trace": {"hops": [], "flags": [], "final_url": "http://final.example/"}})
    seen = {}

    def fake_sb(urls):
        seen["urls"] = urls
        return {"available": True, "results": {}}
    monkeypatch.setattr(pipeline.threat_feeds, "check_safe_browsing", fake_sb)
    raw = (b"From: a@unknown.example\r\nSubject: hello\r\nContent-Type: text/plain\r\n\r\nSee http://listed.example/login now")
    checks = pipeline.analyze_email(raw, session=db)
    assert checks["feeds_empty"] is False and checks["links"][0]["feeds"]["listed"] is True
    assert checks["risk"]["verdict"] == "Scam" and "threat_intelligence_match" in checks["risk"]["overrides"]
    assert seen["urls"] == ["http://listed.example/login", "http://final.example/"]            # original and final URL both checked


def test_pipeline_survives_a_crashing_check(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("check exploded")
    monkeypatch.setattr(pipeline, "run_auth_checks", boom)
    monkeypatch.setattr(pipeline, "lookup_domain", boom)
    monkeypatch.setattr(pipeline.threat_feeds, "check_safe_browsing", boom)
    raw = b"From: a@unknown.example\r\nSubject: hi\r\n\r\nplain text with www.example.org/page"
    checks = pipeline.analyze_email(raw)
    assert checks["auth"] == {"error": "RuntimeError"} and checks["risk"]["verdict"] in ("Safe", "Suspicious", "Scam")


def test_headerless_input_skips_sender_checks(monkeypatch):
    monkeypatch.setattr(pipeline, "run_auth_checks", lambda *a: pytest.fail("a pasted link has no sender to authenticate"))
    checks = pipeline.analyze_email(parse_bytes(b"Subject: Link\r\n\r\nLink to check: http://x.example/a").as_bytes(), headerless=True)
    assert checks["auth"] == {} and checks["headers"]["headers_limited"] is True
