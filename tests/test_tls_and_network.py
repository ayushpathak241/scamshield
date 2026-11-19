import datetime
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from analysis import dns_raw, network
from analysis.tls_cert import hostname_matches, inspect_tls


def test_hostname_matching_rules():
    assert hostname_matches("www.example.com", "*.example.com")
    assert not hostname_matches("a.b.example.com", "*.example.com")  # one label only
    assert not hostname_matches("example.com", "*.example.com")
    assert hostname_matches("Example.COM.", "example.com")


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "scam.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("scam.test")]), critical=False)
            .sign(key, hashes.SHA256()))
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                               serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "c.pem", d / "k.pem")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(conn, server_side=True).close()
            except (ssl.SSLError, OSError):
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()[1]
    listener.close()


def test_self_signed_certificate_detected(tls_server):
    r = inspect_tls("scam.test", port=tls_server, allow_private=True, connect_ip="127.0.0.1")
    codes = {f["code"] for f in r["flags"]}
    assert r["self_signed"] is True and r["trusted"] is False and r["hostname_match"] is True
    assert "cert_self_signed" in codes and "cert_very_new" in codes
    assert r["tls_version"] in ("TLSv1.2", "TLSv1.3") and r["subject_cn"] == "scam.test"


def test_hostname_mismatch_detected(tls_server):
    r = inspect_tls("paypal.test", port=tls_server, allow_private=True, connect_ip="127.0.0.1")
    assert "cert_hostname_mismatch" in {f["code"] for f in r["flags"]}


def test_tls_ssrf_guard():
    assert "ssrf_blocked" in {f["code"] for f in inspect_tls("127.0.0.1")["flags"]}


# ---- network ------------------------------------------------------------------
def test_port_states_local():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    assert network.check_port("127.0.0.1", port)["state"] == "open"
    s.close()
    assert network.check_port("127.0.0.1", port)["state"] == "closed"  # RST after close


def test_network_ssrf_guard():
    assert "ssrf_blocked" in {f["code"] for f in network.analyze_network("127.0.0.1")["flags"]}


@pytest.fixture(scope="module")
def net():
    try:
        dns_raw.resolve("example.com", timeout=2)
    except dns_raw.DnsError:
        pytest.skip("offline")


def test_live_tls_google_trusted_h2(net):
    r = inspect_tls("www.google.com")
    assert r["trusted"] is True and r["hostname_match"] and r["alpn"] == "h2"
    assert not [f for f in r["flags"] if f["severity"] == "high"]


def test_live_ping_and_ports(net):
    ping = network.do_ping("8.8.8.8", count=2)
    if "error" in ping:
        pytest.skip(f"ICMP not permitted here: {ping['error']}")
    assert ping["is_alive"] and ping["rtt_avg"] > 0
    assert network.check_port("8.8.8.8", 443)["state"] == "open"


def test_parse_traceroute_output():
    sample = """traceroute to 8.8.8.8 (8.8.8.8), 20 hops max, 40 byte packets
 1  192.168.1.1  2.314 ms
 2  *
 3  10.20.30.1  11.5 ms
 4  8.8.8.8  20.1 ms
"""
    hops = network.parse_traceroute_output(sample)
    assert [h["distance"] for h in hops] == [1, 2, 3, 4]
    assert hops[1]["address"] is None and hops[0]["avg_rtt"] == 2.314
    assert hops[3]["address"] == "8.8.8.8" and hops[3]["packets_received"] == 1


def test_traceroute_without_replies_explains_itself(monkeypatch):
    stars = {"method": "system traceroute", "hops": [{"distance": i, "address": None} for i in (1, 2, 3)]}
    monkeypatch.setattr(network, "_traceroute", lambda ip, max_hops: dict(stars))
    r = network.do_traceroute("8.8.8.8")
    assert r["responding_hops"] == 0 and "filters ICMP" in r["note"]
