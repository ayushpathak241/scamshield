import logging
from email.message import EmailMessage
from typing import ClassVar

import pytest
from sqlalchemy import select

from analysis import dns_raw
from app.config import settings
from app.routers import inbox, tools
from db.models import Scan
from protocols.pop3_raw import Pop3Error

PUBLIC_IP = "93.184.216.34"
SECRET = "S3cr3t-app-pass-xyz"


def make_msg(subject, html=None, text="hello", attach=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Date"] = "Bank <alerts@bank.example>", "me@example.com", subject, "Wed, 18 Nov 2026 10:00:00 +0530"
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    if attach:
        m.add_attachment(attach, maintype="application", subtype="pdf", filename="KYC.pdf.exe")
    return m.as_bytes()


class FakeClient:
    """Stands in for protocols.pop3_raw.Pop3Client."""
    mailbox: ClassVar[dict] = {}

    def __init__(self, *a, **kw):
        self.log = [("C", "USER x"), ("C", "PASS ********")]
        self.args = (a, kw)

    def close(self): ...
    def quit(self): ...
    def tls_info(self): return {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "subject_cn": "pop.example.test"}
    def stat(self): return len(self.mailbox), sum(len(v[1]) for v in self.mailbox.values())
    def uidl(self): return [(n, uid) for n, (uid, _) in sorted(self.mailbox.items())]
    def list_messages(self): return [(n, len(raw)) for n, (_, raw) in sorted(self.mailbox.items())]
    def retr(self, n): return self.mailbox[n][1]
    def top(self, n, lines=0): return self.mailbox[n][1].split(b"\n\n")[0] + b"\n"
    def connect(self): ...
    def user(self, name): self.log.append(("C", f"USER {name}"))
    def pass_(self, pw): ...


@pytest.fixture
def mail(monkeypatch):
    FakeClient.mailbox = {1: ("UID-A", make_msg("First")), 2: ("UID-B", make_msg("Second")), 3: ("UID-C", make_msg("Third"))}
    monkeypatch.setattr(inbox, "open_pop", lambda box: FakeClient())
    monkeypatch.setattr(inbox.netsafe, "resolve_public", lambda host, allow_private=False: [PUBLIC_IP])
    inbox.SESSIONS._data.clear()
    return FakeClient


def connect(client, headers, **kw):
    body = {"host": "pop.example.test", "email": "me@example.test", "password": SECRET, **kw}
    return client.post("/api/inbox/connect", json=body, headers=headers)


@pytest.fixture
def alice(client, make_user, login):
    make_user("alice@example.com")
    return login("alice@example.com")


# ---------------- connect / session ----------------------------------------------------------------------------
def test_inbox_requires_login(client, mail):
    assert connect(client, {}).status_code == 401
    assert client.get("/api/inbox/messages?token=x").status_code == 401


def test_connect_never_echoes_or_logs_the_password(client, mail, alice, caplog):
    caplog.set_level(logging.DEBUG)
    r = connect(client, alice)
    assert r.status_code == 200 and r.json()["message_count"] == 3 and r.json()["tls"]["version"] == "TLSv1.3"
    assert SECRET not in r.text and SECRET not in caplog.text
    token = r.json()["token"]
    assert SECRET not in client.get(f"/api/inbox/messages?token={token}", headers=alice).text


def test_connect_is_ssrf_guarded_and_fixed_to_pop3s(client, mail, alice, monkeypatch):
    monkeypatch.undo()                                      # use the REAL guard for this test
    for host in ("127.0.0.1", "localhost", "169.254.169.254", "10.0.0.5", "2130706433"):
        assert connect(client, alice, host=host).status_code == 422, host
    seen = {}

    class Spy(FakeClient):
        def __init__(self, host, port, **kw):
            super().__init__()
            seen.update(host=host, port=port, kw=kw)
    monkeypatch.setattr(inbox, "Pop3Client", Spy)
    monkeypatch.setattr(inbox.netsafe, "resolve_public", lambda host, allow_private=False: [PUBLIC_IP])
    monkeypatch.setattr(inbox, "open_pop", inbox.open_pop.__wrapped__ if hasattr(inbox.open_pop, "__wrapped__") else inbox.open_pop)
    box = inbox.Mailbox(1, "pop.example.test", PUBLIC_IP, "me@example.test", SECRET, False)
    inbox.open_pop(box)
    assert seen["port"] == 995 and seen["kw"]["connect_ip"] == PUBLIC_IP       # TLS port only, pinned to the validated IP


def test_wrong_password_is_a_clean_401(client, alice, monkeypatch):
    class Rejecting(FakeClient):
        def pass_(self, pw):
            raise Pop3Error("-ERR [AUTH] invalid credentials")
    monkeypatch.setattr(inbox, "Pop3Client", Rejecting)
    monkeypatch.setattr(inbox.netsafe, "resolve_public", lambda host, allow_private=False: [PUBLIC_IP])
    r = connect(client, alice)
    assert r.status_code == 401 and SECRET not in r.text


def test_sessions_are_private_to_their_user_and_can_be_dropped(client, mail, alice, make_user, login):
    token = connect(client, alice).json()["token"]
    make_user("bob@example.com")
    bob = login("bob@example.com")
    assert client.get(f"/api/inbox/messages?token={token}", headers=bob).status_code == 401      # stolen token is useless
    assert client.delete(f"/api/inbox/session?token={token}", headers=alice).status_code == 200
    assert client.get(f"/api/inbox/messages?token={token}", headers=alice).status_code == 401


def test_sessions_expire(client, mail, alice):
    token = connect(client, alice).json()["token"]
    inbox.SESSIONS._data[token].expires = 0                  # long past
    assert client.get(f"/api/inbox/messages?token={token}", headers=alice).status_code == 401
    assert token not in inbox.SESSIONS._data                 # and the password is gone from memory


# ---------------- listing / scanning ---------------------------------------------------------------------------
def test_list_newest_first_with_badges_and_scan_flow(client, mail, alice, db):
    token = connect(client, alice).json()["token"]
    rows = client.get(f"/api/inbox/messages?token={token}&limit=2", headers=alice).json()["messages"]
    assert [r["subject"] for r in rows] == ["Third", "Second"] and all(r["status"] == "not_scanned" for r in rows)
    assert rows[0]["from"].startswith("Bank")
    q = client.post("/api/inbox/scan", json={"token": token, "uids": ["UID-C", "UID-C", "NOPE"]}, headers=alice)
    assert q.status_code == 202 and [x["uid"] for x in q.json()["queued"]] == ["UID-C"]
    scan = db.scalar(select(Scan))
    assert scan.source == "inbox" and scan.status == "queued" and scan.user_id is not None
    assert "UID-C" not in scan.source_uid and len(scan.source_uid) == 40                  # hashed, not the raw UID
    again = client.post("/api/inbox/scan", json={"token": token, "uids": ["UID-C"]}, headers=alice).json()
    assert again["queued"][0]["id"] == q.json()["queued"][0]["id"]                         # no duplicate scan
    assert db.query(Scan).count() == 1
    rows = client.get(f"/api/inbox/messages?token={token}", headers=alice).json()["messages"]
    assert next(r for r in rows if r["uid"] == "UID-C")["status"] == "queued"
    assert client.post("/api/inbox/scan", json={"token": token, "uids": [f"u{i}" for i in range(16)]}, headers=alice).status_code == 422


def test_oversized_messages_are_not_downloaded(client, mail, alice, monkeypatch):
    monkeypatch.setattr(inbox, "MAX_MESSAGE_BYTES", 10)
    token = connect(client, alice).json()["token"]
    monkeypatch.setattr(FakeClient, "retr", lambda self, n: pytest.fail("must not download an oversized message"))
    assert client.post("/api/inbox/scan", json={"token": token, "uids": ["UID-A"]}, headers=alice).json()["queued"] == []


# ---------------- opening a mail safely --------------------------------------------------------------------------
HOSTILE = ("<p onclick='steal()'>Hello <b>KYC</b></p><script>alert(1)</script><style>body{background:url(http://t.example/p)}</style>"
           "<img src='http://tracker.example/pixel.gif' onerror='alert(2)'><a href='javascript:evil()'>click me</a>"
           "<a href='http://sbi-kyc.example/login'>https://www.onlinesbi.sbi</a><form action='http://x.example'><input name=p></form>"
           "<iframe src='http://x.example'></iframe><svg onload=alert(3)></svg><!-- secret comment -->")


def test_open_message_is_sanitised_and_attachments_only_described(client, mail, alice):
    FakeClient.mailbox[4] = ("UID-H", make_msg("Hostile", html=HOSTILE, attach=b"MZ" + bytes(60)))
    token = connect(client, alice).json()["token"]
    out = client.get(f"/api/inbox/message?token={token}&uid=UID-H", headers=alice).json()
    html = out["html"].lower()
    for bad in ("<script", "alert(", "onclick", "onerror", "onload", "<img", "<style", "<form", "<input", "<iframe", "<svg",
                "javascript:", "href=", "http://tracker", "secret comment", "steal()"):
        assert bad not in html, bad
    assert "hello" in html and "<b>kyc</b>" in html and "click me" in html            # harmless formatting and text survive
    assert out["attachments"][0]["filename"] == "KYC.pdf.exe" and len(out["attachments"][0]["sha256"]) == 64
    assert "content" not in out["attachments"][0]                                      # bytes are never sent to the browser
    assert out["links"] == ["hxxp://sbi-kyc[.]example/login", "hxxp://x[.]example"] or all(link.startswith("hxxp") for link in out["links"])


def test_open_unknown_message_404(client, mail, alice):
    token = connect(client, alice).json()["token"]
    assert client.get(f"/api/inbox/message?token={token}&uid=nope", headers=alice).status_code == 404


# ---------------- DNS inspector -------------------------------------------------------------------------------
def test_dns_query_validation_and_result(client, monkeypatch):
    for body in ({"name": "bad name!", "qtype": "A"}, {"name": "a.com", "qtype": "ZZZ"}, {"name": "a.com", "server": "10.0.0.1"},
                 {"name": "a.com", "server": "127.0.0.1"}, {"name": "x" * 300}):
        assert client.post("/api/dns/query", json=body).status_code == 422, body
    called = {}

    def fake_resolve(name, qtype, servers, force_tcp, timeout):
        called.update(name=name, qtype=qtype, servers=servers, tcp=force_tcp)
        return {"server": servers[0], "transport": "udp", "response": {"answers": []}, "query_hex": "00", "response_hex": "00"}
    monkeypatch.setattr(tools.dns_raw, "resolve", fake_resolve)
    r = client.post("/api/dns/query", json={"name": "Example.com.", "qtype": "MX", "server": "1.1.1.1", "tcp": True})
    assert r.status_code == 200 and called == {"name": "Example.com", "qtype": "MX", "servers": ["1.1.1.1"], "tcp": True}
    monkeypatch.setattr(tools.dns_raw, "resolve", lambda *a, **k: (_ for _ in ()).throw(dns_raw.DnsError("timeout")))
    assert client.post("/api/dns/query", json={"name": "a.com"}).status_code == 502


def test_dns_query_rate_limit(client, monkeypatch):
    monkeypatch.setattr(tools.dns_raw, "resolve", lambda *a, **k: {"ok": 1})
    codes = [client.post("/api/dns/query", json={"name": "a.com"}).status_code for _ in range(32)]
    assert codes[:30] == [200] * 30 and codes[30:] == [429, 429]


# ---------------- protocol lab ---------------------------------------------------------------------------------
def test_port_check_guards(client, monkeypatch):
    assert client.post("/api/lab/port", json={"host": "example.com", "port": 6379}).status_code == 422     # not a listed port
    assert client.post("/api/lab/port", json={"host": "127.0.0.1", "port": 80}).status_code == 422          # loopback blocked
    assert client.post("/api/lab/port", json={"host": "192.168.1.1", "port": 22}).status_code == 422
    monkeypatch.setattr(tools.netsafe, "resolve_public", lambda host, allow_private=False: [PUBLIC_IP])
    monkeypatch.setattr(tools, "check_port", lambda ip, port, timeout: {"port": port, "state": "open", "connect_ms": 12.5})
    r = client.post("/api/lab/port", json={"host": "example.com", "port": 443}).json()
    assert r == {"host": "example.com", "ip": PUBLIC_IP, "service": "HTTPS", "port": 443, "state": "open", "connect_ms": 12.5}


def test_pop3_lab_returns_masked_conversation(client, alice, monkeypatch):
    class Lab(FakeClient):
        def pass_(self, pw): self.log.append(("C", "PASS ********"))
        def stat(self):
            self.log.append(("S", "+OK 3 1000"))
            return (3, 1000)
    monkeypatch.setattr(tools, "Pop3Client", Lab)
    monkeypatch.setattr(tools.netsafe, "resolve_public", lambda host, allow_private=False: [PUBLIC_IP])
    r = client.post("/api/lab/pop3", json={"host": "pop.example.test", "email": "me@example.test", "password": SECRET}, headers=alice)
    assert r.status_code == 200 and r.json()["ok"] and r.json()["stat"] == [3, 1000] and r.json()["tls"]["version"] == "TLSv1.3"
    assert SECRET not in r.text and any(x["text"] == "PASS ********" for x in r.json()["log"])
    assert client.post("/api/lab/pop3", json={"host": "pop.example.test", "email": "a@b.c", "password": "x"}).status_code == 401
    monkeypatch.undo()                                       # real SSRF guard from here on
    assert client.post("/api/lab/pop3", json={"host": "127.0.0.1", "email": "a@b.c", "password": "x"}, headers=alice).status_code == 422


def test_trace_needs_login_and_guards_hosts(client, alice):
    assert client.post("/api/network/trace", json={"host": "example.com"}).status_code == 401
    r = client.post("/api/network/trace", json={"host": "127.0.0.1"}, headers=alice).json()
    assert r["flags"][0]["code"] == "ssrf_blocked"


def test_public_config(client, monkeypatch):
    monkeypatch.setattr(settings, "gmail_address", "check@scamshield.example")
    assert client.get("/api/public-config").json() == {"forward_address": "check@scamshield.example"}


# ---------------- Phase 10: SMTP lab + DNS cross-check -----------------------------------------------------------
class FakeSmtp:
    instances: ClassVar[list] = []
    fail_at: ClassVar[str | None] = None

    def __init__(self, host, port, **kw):
        self.host, self.port, self.kw = host, port, kw
        self.log, self.capabilities, self.sent = [], {"STARTTLS": "", "AUTH": "LOGIN PLAIN"}, None
        FakeSmtp.instances.append(self)

    def _step(self, name, text):
        self.log.append(("C", text))
        if FakeSmtp.fail_at == name:
            from protocols.smtp_raw import SmtpError
            raise SmtpError(f"{name} failed: 535 5.7.8 bad credentials", 535)

    def connect(self): self.log.append(("S", "220 fake"))
    def ehlo(self): self.log.append(("C", "EHLO"))
    def starttls(self): self.log.append(("C", "STARTTLS"))
    def tls_info(self): return {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "subject_cn": "smtp.example.test", "issuer": "Test CA"}
    def auth_login(self, u, p):
        self._step("auth", "AUTH LOGIN")
        self.log.append(("C", "********"))

    def mail_from(self, a):
        self.log.append(("C", f"MAIL FROM:<{a}>"))
        self.mail = a

    def rcpt_to(self, a):
        self.log.append(("C", f"RCPT TO:<{a}>"))
        self.rcpt = a

    def data(self, message):
        self.sent = message
        self.log.append(("C", "DATA"))

    def rset(self): self.log.append(("C", "RSET"))
    def quit(self): self.log.append(("C", "QUIT"))
    def close(self): ...


@pytest.fixture
def smtp_lab(monkeypatch):
    FakeSmtp.instances, FakeSmtp.fail_at = [], None
    monkeypatch.setattr(tools, "Smtp", FakeSmtp)
    monkeypatch.setattr(tools.netsafe, "resolve_public", lambda host, allow_private=False: [PUBLIC_IP])


def smtp_body(**kw):
    return {"host": "smtp.example.test", "email": "me@example.test", "password": SECRET, **kw}


def test_smtp_lab_requires_login_and_guards_the_host(client, alice, smtp_lab, monkeypatch):
    assert client.post("/api/lab/smtp", json=smtp_body()).status_code == 401
    monkeypatch.undo()
    assert client.post("/api/lab/smtp", json=smtp_body(host="127.0.0.1"), headers=alice).status_code == 422
    assert client.post("/api/lab/smtp", json=smtp_body(email="not-an-email"), headers=alice).status_code == 422


def test_smtp_lab_dry_run_sends_nothing_and_always_uses_port_587(client, alice, smtp_lab):
    r = client.post("/api/lab/smtp", json=smtp_body(), headers=alice).json()
    assert r["ok"] and r["sent"] is False and r["port"] == 587 and r["tls"]["version"] == "TLSv1.3"
    fake = FakeSmtp.instances[0]
    assert fake.port == 587 and fake.kw["connect_ip"] == PUBLIC_IP and fake.sent is None and ("C", "RSET") in fake.log
    assert SECRET not in client.post("/api/lab/smtp", json=smtp_body(), headers=alice).text       # password never echoed


def test_smtp_lab_recipient_is_always_the_sender_and_text_is_fixed(client, alice, smtp_lab):
    """Anti-abuse: a user cannot choose a recipient or a message, so the endpoint cannot be used to send spam."""
    r = client.post("/api/lab/smtp", json={**smtp_body(send=True), "to": "victim@example.com", "message": "buy pills"}, headers=alice).json()
    fake = FakeSmtp.instances[0]
    assert r["sent"] is True and fake.rcpt == fake.mail == "me@example.test"
    assert b"victim@example.com" not in fake.sent and b"buy pills" not in fake.sent
    assert b"X-ScamShield-Lab: test" in fake.sent and b"To: me@example.test" in fake.sent


def test_smtp_lab_failure_is_reported_cleanly_and_rate_limited(client, alice, smtp_lab):
    FakeSmtp.fail_at = "auth"
    r = client.post("/api/lab/smtp", json=smtp_body(), headers=alice).json()
    assert r["ok"] is False and "535" in r["error"] and SECRET not in str(r)
    codes = [client.post("/api/lab/smtp", json=smtp_body(), headers=alice).status_code for _ in range(5)]
    assert 429 in codes and codes[0] == 200


def test_dns_crosscheck_normalisation_and_comparison(client, monkeypatch):
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype
    mx = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX, "10 Mail.Example.com.")
    txt = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, '"v=spf1 " "ip4:1.2.3.4 -all"')
    assert tools._theirs(mx) == "10 mail.example.com" and tools._theirs(txt) == "v=spf1 ip4:1.2.3.4 -all"
    assert tools._ours({"type": "MX", "text": "10 Mail.Example.com.", "data": {"preference": 10, "host": "Mail.Example.com"}}) == "10 mail.example.com"
    assert tools._ours({"type": "TXT", "text": '"a" "b"', "data": {"text": "ab", "strings": ["a", "b"]}}) == "ab"

    class FakeResolver:
        nameservers: ClassVar[list] = []
        lifetime = 0
        def __init__(self, configure=False): ...
        def resolve(self, name, qtype): return [mx]
    monkeypatch.setattr(tools.dns.resolver, "Resolver", FakeResolver)
    same = tools.crosscheck("x.com", "MX", "8.8.8.8", [{"type": "MX", "text": "10 mail.example.com", "data": {"preference": 10, "host": "mail.example.com"}}])
    assert same["match"] is True and same["dnspython"] == 1
    diff = tools.crosscheck("x.com", "MX", "8.8.8.8", [{"type": "MX", "text": "20 other.example.com", "data": {}}])
    assert diff["match"] is False and diff["only_ours"] == ["20 other.example.com"] and diff["only_dnspython"] == ["10 mail.example.com"]
