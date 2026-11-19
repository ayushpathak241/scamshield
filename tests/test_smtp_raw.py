"""Raw SMTP/POP3 clients against local lab servers (no internet): STARTTLS, AUTH LOGIN, dot-stuffing, safety rules."""
import ssl

import pytest

from protocols import lab_servers
from protocols.pop3_raw import Pop3Client
from protocols.smtp_raw import MAX_MESSAGE_BYTES, Smtp, SmtpError, _address

MSG = b"From: a@lab.test\r\nTo: b@lab.test\r\nSubject: hi\r\n\r\nline one\r\n.\r\n.dotted\r\nlast line\r\n"


@pytest.fixture
def tls_server(lab_cert):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*lab_cert)
    server = lab_servers.start_server(lab_servers.LabSmtpHandler, tls_context=context)
    yield server
    server.shutdown()


@pytest.fixture
def plain_server():
    server = lab_servers.start_server(lab_servers.LabSmtpHandler)
    yield server
    server.shutdown()


def trusting(lab_cert):
    return ssl.create_default_context(cafile=str(lab_cert[0]))


def client(server, lab_cert=None, **kw):
    ctx = trusting(lab_cert) if lab_cert else None
    return Smtp("lab.test", server.server_address[1], timeout=5, connect_ip="127.0.0.1", context=ctx, **kw)


def commands(smtp):
    return [t for d, t in smtp.log if d == "C"]


def test_full_starttls_submission_with_dot_stuffing(tls_server, lab_cert):
    smtp = client(tls_server, lab_cert)
    smtp.submit(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD, "a@lab.test", "b@lab.test", MSG)
    sent = commands(smtp)
    assert [c.split(" ")[0] for c in sent[:3]] == ["EHLO", "STARTTLS", "EHLO"]
    assert sent[3] == "AUTH LOGIN" and "MAIL FROM:<a@lab.test>" in sent and "RCPT TO:<b@lab.test>" in sent and "DATA" in sent
    assert sent[-1] == "QUIT" and smtp.tls is True
    assert ".." in sent and "..dotted" in sent                     # the lone "." and ".dotted" lines were stuffed on the wire
    got = tls_server.received[0]
    assert got["from"] == "a@lab.test" and got["to"] == ["b@lab.test"]
    assert got["data"].split("\r\n")[-3:] == [".", ".dotted", "last line"]   # ...and un-stuffed again by the server, none lost


def test_tls_details_and_capabilities(tls_server, lab_cert):
    smtp = client(tls_server, lab_cert)
    smtp.connect()
    assert "STARTTLS" in smtp.ehlo() and "LOGIN" in smtp.capabilities["AUTH"]
    smtp.starttls()
    info = smtp.tls_info()
    assert info["version"] in ("TLSv1.2", "TLSv1.3") and info["subject_cn"] == "lab.test"
    smtp.close()


def test_password_is_masked_in_the_log(tls_server, lab_cert):
    import base64
    smtp = client(tls_server, lab_cert)
    smtp.submit(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD, "a@lab.test", "b@lab.test", MSG)
    text = "\n".join(t for _, t in smtp.log)
    assert "********" in text and lab_servers.LAB_PASSWORD not in text
    assert base64.b64encode(lab_servers.LAB_PASSWORD.encode()).decode() not in text


def test_credentials_are_never_sent_without_tls(plain_server):
    smtp = client(plain_server)
    smtp.connect()
    smtp.ehlo()
    with pytest.raises(SmtpError, match="without TLS"):
        smtp.auth_login(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD)
    assert "AUTH LOGIN" not in commands(smtp)                       # nothing was even attempted on the wire
    smtp.close()


def test_insecure_auth_works_only_when_explicitly_allowed(plain_server):
    smtp = client(plain_server, allow_insecure_auth=True)
    smtp.submit(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD, "a@lab.test", "b@lab.test", MSG, use_starttls=False)
    assert len(plain_server.received) == 1 and smtp.tls is False


def test_starttls_not_offered_and_certificate_not_trusted(plain_server, tls_server):
    smtp = client(plain_server)
    smtp.connect()
    smtp.ehlo()
    with pytest.raises(SmtpError, match="STARTTLS"):
        smtp.starttls()
    smtp.close()
    untrusting = client(tls_server)                                   # default trust store does not know our test CA
    untrusting.connect()
    untrusting.ehlo()
    with pytest.raises(ssl.SSLCertVerificationError):
        untrusting.starttls()                                          # a bad certificate is refused, never ignored
    untrusting.close()


def test_wrong_password_and_dry_run(tls_server, lab_cert):
    bad = client(tls_server, lab_cert)
    with pytest.raises(SmtpError) as err:
        bad.submit(lab_servers.LAB_USER, "wrong-password", "a@lab.test", "b@lab.test", MSG)
    assert err.value.code == 535
    dry = client(tls_server, lab_cert)
    dry.submit(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD, "a@lab.test", "b@lab.test", None)   # message=None: stop at RSET
    assert "RSET" in commands(dry) and "DATA" not in commands(dry) and tls_server.received == []


@pytest.mark.parametrize("bad", ["a@b.c>\r\nRCPT TO:<x@y.z", "a@b.c\nQUIT", "a b@c.d", "<a@b.c>", "no-at-sign", "a@@b.c", "", "x" * 300 + "@b.c"])
def test_command_injection_and_malformed_addresses_are_refused(bad):
    with pytest.raises(SmtpError):
        _address(bad, "address")


def test_injection_attempt_never_reaches_the_wire(tls_server, lab_cert):
    smtp = client(tls_server, lab_cert)
    smtp.connect()
    smtp.ehlo()
    smtp.starttls()
    smtp.ehlo()
    smtp.auth_login(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD)
    sent_before = len(smtp.log)
    with pytest.raises(SmtpError):
        smtp.mail_from("a@lab.test>\r\nRCPT TO:<victim@example.com")
    assert len(smtp.log) == sent_before                                # refused locally: no bytes sent
    with pytest.raises(SmtpError):
        smtp.auth_login("user\r\nQUIT", "x")
    smtp.close()


def test_size_cap_and_server_errors(plain_server):
    smtp = client(plain_server, allow_insecure_auth=True)
    smtp.connect()
    smtp.ehlo()
    smtp.auth_login(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD)
    smtp.mail_from("a@lab.test")
    smtp.rcpt_to("b@lab.test")
    with pytest.raises(SmtpError, match="too large"):
        smtp.data(b"x" * (MAX_MESSAGE_BYTES + 1))
    with pytest.raises(SmtpError) as err:
        smtp._cmd("BOGUS")                                              # the lab server answers 502
    assert err.value.code == 502
    smtp.close()


def test_mail_requires_authentication_on_the_server(plain_server):
    smtp = client(plain_server)
    smtp.connect()
    smtp.ehlo()
    with pytest.raises(SmtpError) as err:
        smtp.mail_from("a@lab.test")
    assert err.value.code == 530
    smtp.close()


# ---------------- the raw POP3 client against the lab POP3 server ----------------------------------------------------
def test_pop3_client_against_lab_server():
    server = lab_servers.start_server(lab_servers.LabPop3Handler)
    try:
        pop = Pop3Client("127.0.0.1", server.server_address[1], timeout=5, use_tls=False)
        pop.connect()
        pop.user(lab_servers.LAB_USER)
        pop.pass_(lab_servers.LAB_PASSWORD)
        assert pop.stat()[0] == 1 and pop.list_messages()[0][0] == 1 and pop.uidl() == [(1, "LabId0001")]
        assert b"Subject: URGENT: KYC expiring" in pop.top(1, 0)
        full = pop.retr(1)
        assert b"\r\n.starts with a dot on purpose" in full            # dot-unstuffing restored the leading "."
        assert pop.tls_info() is None
        text = "\n".join(t for _, t in pop.log)
        assert "PASS ********" in text and lab_servers.LAB_PASSWORD not in text
        pop.quit()
    finally:
        server.shutdown()
