import smtplib
from email import message_from_bytes, policy
from email.message import EmailMessage
from pathlib import Path
from typing import ClassVar

import pytest
from sqlalchemy import select

from analysis.mime import parse_bytes
from app.config import settings
from db.models import AuditLog, Job, Scan
from reports.email_report import render
from reports.pdf_report import build_pdf
from worker import mail_loop
from worker import main as worker_main
from worker.main import tick

PHISH = (Path(__file__).parent / "fixtures" / "sample_phish_bank.eml").read_bytes()
OURS = "check@scamshield.example"
AUTH_OK = "mx.google.com; dkim=pass header.i=@vit.example; spf=pass smtp.mailfrom=vit.example; dmarc=pass (p=NONE) header.from=vit.example"
AUTH_BAD = "mx.google.com; dkim=fail; spf=softfail; dmarc=fail (p=REJECT) header.from=vit.example"


def make_mail(sender="student@vit.example", auth=AUTH_OK, attach=True, subject="Fwd: is this a scam?", headers=None, msgid="<m1@vit.example>"):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"], msg["Message-ID"] = sender, OURS, subject, msgid
    if auth:
        msg["Authentication-Results"] = auth
    for k, v in (headers or {}).items():
        msg[k] = v
    if attach:
        msg.set_content("is this a scam?")
        msg.add_attachment(parse_bytes(PHISH), filename="original.eml")
    else:
        msg.set_content("Please check:\n---------- Forwarded message ---------\nFrom: SBI Alerts <alerts@sbi-kyc-update.example>\n"
                        "Subject: URGENT KYC expiring\n\nDear customer verify your KYC at http://sbi-kyc-update.example/login now")
    return msg.as_bytes()


class FakePop:
    def __init__(self, messages):  # {uid: raw bytes}
        self.uids, self.raw, self.quit_called = list(messages), list(messages.values()), False

    def uidl(self):
        return b"+OK", [f"{i} {u}".encode() for i, u in enumerate(self.uids, 1)], 0

    def list(self):
        return b"+OK", [f"{i} {len(r)}".encode() for i, r in enumerate(self.raw, 1)], 0

    def retr(self, n):
        return b"+OK", self.raw[n - 1].replace(b"\r\n", b"\n").split(b"\n"), 0

    def quit(self):
        self.quit_called = True


class FakeSmtp:
    sent: ClassVar[list] = []
    fail_times = 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def send_message(self, msg):
        if FakeSmtp.fail_times > 0:
            FakeSmtp.fail_times -= 1
            raise smtplib.SMTPServerDisconnected("connection lost")
        FakeSmtp.sent.append(msg)


@pytest.fixture(autouse=True)
def baselined(db):
    """Most tests want the normal running state, so mark the first-start baseline as already done."""
    db.add(AuditLog(action=mail_loop.BASELINE_ACTION))
    db.commit()


@pytest.fixture(autouse=True)
def configured(monkeypatch):
    for k, v in {"gmail_address": OURS, "gmail_app_password": "app-password-not-real", "scan_offline": True,
                 "forward_allowed_domains": "", "forward_allow_self_reply": False, "reply_per_sender_per_hour": 10,
                 "reply_per_day": 200}.items():
        monkeypatch.setattr(settings, k, v)
    monkeypatch.setattr(worker_main, "PERIODIC", {})
    monkeypatch.setattr(mail_loop, "_default_smtp", FakeSmtp)
    FakeSmtp.sent, FakeSmtp.fail_times = [], 0


def poll(db, messages):
    return mail_loop.poll_once(db, lambda: FakePop(messages))


def drain(db, limit=20):
    for _ in range(limit):
        if tick(db, "t") is None:
            return


def make_ready(db, kinds=("scan_email", "send_report")):
    """Skip retry back-off so tests do not wait."""
    for job in db.scalars(select(Job).where(Job.kind.in_(kinds))):
        job.run_after = job.created_at
    db.commit()


def test_forward_as_attachment_full_cycle(db):
    assert poll(db, {"UID1": make_mail()}) == {"fetched": 1, "queued": 1}
    scan = db.scalar(select(Scan))
    assert scan.source == "forward" and scan.status == "queued" and scan.source_uid == "UID1"
    assert "student@vit.example" not in (scan.submitter_hash or "")           # address is not stored on the scan
    assert db.scalar(select(Job)).payload["reply_to"] == "student@vit.example"
    drain(db)
    db.refresh(scan)
    assert scan.status == "done" and scan.verdict == "Scam" and scan.subject.startswith("URGENT: KYC")  # analysed the INNER mail
    assert scan.replied_at is not None and len(FakeSmtp.sent) == 1
    reply = FakeSmtp.sent[0]
    assert reply["To"] == "student@vit.example" and reply["Subject"].startswith("ScamShield result: Scam (100/100)")
    assert reply["In-Reply-To"] == "<m1@vit.example>" and reply["Auto-Submitted"] == "auto-replied"   # loop prevention
    kinds = [p.get_content_type() for p in reply.walk() if not p.is_multipart()]
    assert kinds == ["text/plain", "text/html", "application/pdf"]
    pdf = next(p for p in reply.iter_attachments())
    assert pdf.get_filename() == "ScamShield-report.pdf" and pdf.get_content().startswith(b"%PDF")
    html = reply.get_body(("html",)).get_content()
    assert "यह धोखाधड़ी लगती है" in html and "ही फसवणूक वाटते" in html            # Hindi + Marathi headlines
    assert "Forward as attachment" not in html                                   # they did it correctly: no nagging
    assert all("reply_to" not in (j.payload or {}) for j in db.scalars(select(Job)))   # PII scrubbed after finishing


def test_normal_forward_is_analysed_but_marked_limited_with_instructions(db):
    poll(db, {"UID2": make_mail(attach=False)})
    drain(db)
    scan = db.scalar(select(Scan))
    assert scan.status == "done" and scan.verdict in ("Suspicious", "Scam")
    reply = FakeSmtp.sent[0]
    html = reply.get_body(("html",)).get_content()
    assert "Forward as attachment" in html and "अटैचमेंट के रूप में फ़ॉरवर्ड" in html and "अटॅचमेंट म्हणून फॉरवर्ड" in html
    text = reply.get_body(("plain",)).get_content()
    assert "Forward as attachment" in text
    from app.services.scans import load_results
    risk = load_results(db, scan)["risk"]
    assert "headers_limited" in [lim["code"] for lim in risk["limitations"]]
    assert "no_from_domain" not in {r["code"] for r in risk["reasons"]}          # the forwarder's own address is not judged


def test_unauthenticated_sender_gets_no_reply_and_is_remembered(db):
    assert poll(db, {"UID3": make_mail(auth=AUTH_BAD)}) == {"fetched": 1, "queued": 0}
    scan = db.scalar(select(Scan))
    assert scan.status == "ignored" and scan.error == "sender not authenticated" and scan.raw_email is None
    assert db.scalar(select(Job)) is None
    assert poll(db, {"UID3": make_mail(auth=AUTH_BAD)}) == {"fetched": 0, "queued": 0}    # not looked at twice
    assert make_mail(auth=None) and poll(db, {"UID4": make_mail(auth=None)})["queued"] == 0   # forged mails with no Gmail verdict


@pytest.mark.parametrize("headers,sender,reason", [
    ({}, OURS, "message from ourselves"),
    ({"Auto-Submitted": "auto-replied"}, "someone@vit.example", "automatic message (loop prevention)"),
    ({"Precedence": "bulk"}, "someone@vit.example", "bulk/list/automatic mail"),
    ({"List-Id": "<list.example>"}, "someone@vit.example", "bulk/list/automatic mail"),
    ({}, "noreply@vit.example", "no-reply address"),
    ({}, "MAILER-DAEMON@vit.example", "no-reply address"),
    ({}, "not-an-address", "invalid sender address"),
])
def test_never_answers_robots_lists_or_itself(db, headers, sender, reason):
    poll(db, {"UIDX": make_mail(sender=sender, headers=headers)})
    scan = db.scalar(select(Scan))
    assert scan.status == "ignored" and scan.error == reason and FakeSmtp.sent == []


def test_our_own_reply_is_never_answered_even_in_self_test_mode(db, monkeypatch):
    monkeypatch.setattr(settings, "forward_allow_self_reply", True)           # testing switch on
    poll(db, {"A": make_mail(sender=OURS)})                                    # a self-forward is accepted in test mode
    assert db.scalar(select(Scan)).status == "queued"
    drain(db)
    our_reply = FakeSmtp.sent[0].as_bytes()
    assert poll(db, {"B": our_reply})["queued"] == 0                           # ... but its Auto-Submitted header stops the loop
    assert db.scalars(select(Scan).where(Scan.source_uid == "B")).one().error == "automatic message (loop prevention)"


def test_allowed_domains(db, monkeypatch):
    monkeypatch.setattr(settings, "forward_allowed_domains", "vit.edu, college.example")
    poll(db, {"U1": make_mail(sender="a@gmail.example")})
    poll(db, {"U2": make_mail(sender="b@vit.edu", msgid="<2@x>")})
    statuses = {s.source_uid: s.status for s in db.scalars(select(Scan))}
    assert statuses == {"U1": "ignored", "U2": "queued"}


def test_duplicates_and_pop_session_closed(db):
    pops = []

    def factory():
        pops.append(FakePop({"D1": make_mail(), "D2": make_mail(msgid="<2@x>")}))
        return pops[-1]
    assert mail_loop.poll_once(db, factory)["queued"] == 2
    assert mail_loop.poll_once(db, factory) == {"fetched": 0, "queued": 0}
    assert db.scalar(select(__import__("sqlalchemy").func.count()).select_from(Scan)) == 2 and all(p.quit_called for p in pops)


def test_rate_limits(db, monkeypatch):
    monkeypatch.setattr(settings, "reply_per_sender_per_hour", 3)
    results = [poll(db, {f"R{i}": make_mail(msgid=f"<{i}@x>")})["queued"] for i in range(5)]
    assert results == [1, 1, 1, 0, 0]                                          # 4th and 5th from the same person: ignored
    assert poll(db, {"other": make_mail(sender="friend@vit.example")})["queued"] == 1   # a different person is unaffected
    monkeypatch.setattr(settings, "reply_per_day", 4)
    assert poll(db, {"late": make_mail(sender="third@vit.example")})["queued"] == 0
    assert db.scalars(select(Scan).where(Scan.source_uid == "late")).one().error == "daily reply limit reached"


def test_oversized_message_skipped_without_downloading(db, monkeypatch):
    monkeypatch.setattr(mail_loop, "MAX_MESSAGE_BYTES", 100)
    pop = FakePop({"BIG": make_mail()})
    pop.retr = lambda n: pytest.fail("a message over the size limit must not be downloaded")
    assert mail_loop.poll_once(db, lambda: pop)["queued"] == 0
    assert db.scalar(select(Scan)).error == "message too large"


def test_missing_credentials_is_a_quiet_noop(db, monkeypatch):
    monkeypatch.setattr(settings, "gmail_app_password", "")
    assert "skipped" in mail_loop.poll_once(db, lambda: pytest.fail("must not connect"))


def test_smtp_failure_is_retried_then_succeeds(db):
    poll(db, {"S1": make_mail()})
    FakeSmtp.fail_times = 1
    drain(db)
    job = db.scalars(select(Job).where(Job.kind == "send_report")).one()
    assert job.status == "queued" and job.attempts == 1 and FakeSmtp.sent == []   # waiting to retry, nothing lost
    make_ready(db)
    drain(db)
    assert job.status == "done" and len(FakeSmtp.sent) == 1


def test_analysis_failure_sends_an_apology_not_silence(db, monkeypatch):
    from worker import handlers
    monkeypatch.setattr(handlers, "analyze_email", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    poll(db, {"F1": make_mail()})
    for _ in range(3):
        make_ready(db)
        drain(db)
    assert db.scalar(select(Scan)).status == "failed"
    assert len(FakeSmtp.sent) == 1
    apology = FakeSmtp.sent[0]
    assert apology["Subject"].startswith("ScamShield could not check your email") and not list(apology.iter_attachments())
    assert "boom" not in apology.as_string()                                    # internals not leaked
    assert "क्षमा करें" in apology.get_content() and "क्षमस्व" in apology.get_content()


# ---------------- report content safety ----------------------------------------------------------------------------
def test_report_escapes_hostile_content_and_defangs_links():
    hostile = PHISH.replace(b"URGENT: KYC expiring - verify within 24 hours", b"<script>alert(1)</script> <b>x</b>")
    from analysis.pipeline import analyze_email
    checks = analyze_email(hostile, offline=True)
    html, _text = render(checks)
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert 'href="' not in html                                                   # the report contains no clickable links at all
    assert "hxxp://sbi-kyc-update[.]example" in html and "http://sbi-kyc-update" not in html
    assert build_pdf(checks).startswith(b"%PDF")


def test_pdf_survives_non_latin_text():
    from analysis.pipeline import analyze_email
    raw = b"Subject: =?utf-8?B?4KSF4KSX4KSw4KSC4KSk?= hello\r\nFrom: a@b.example\r\n\r\nplain text"
    checks = analyze_email(raw, offline=True)
    assert build_pdf(checks).startswith(b"%PDF")


def test_clean_header_blocks_injection():
    assert "\r" not in mail_loop.clean_header("Hello\r\nBcc: evil@example.com") and "\n" not in mail_loop.clean_header("a\nb")
    assert len(mail_loop.clean_header("x" * 500)) == 120
    reply = mail_loop.build_failure_reply("a@b.example", "Hi\r\nBcc: evil@example.com", "<x@y>\r\nBcc: z@z.example")
    parsed = message_from_bytes(reply.as_bytes(), policy=policy.default)
    assert parsed["Bcc"] is None


# ---------------- first-start baseline and staleness ---------------------------------------------------------------
def test_first_start_baselines_existing_mail_without_downloading_or_replying(db):
    db.query(AuditLog).delete()
    db.commit()
    pop = FakePop({"OLD1": make_mail(sender="support@maxmind.example"), "OLD2": make_mail(sender="auth@abuse.example")})
    pop.retr = lambda n: pytest.fail("baseline must not download any message")
    assert mail_loop.poll_once(db, lambda: pop) == {"baseline": 2}
    assert {s.status for s in db.scalars(select(Scan))} == {"ignored"} and db.scalar(select(Job)) is None
    assert FakeSmtp.sent == []
    # from now on, new mail is handled normally; the baselined mail is never touched again
    both = {"OLD1": make_mail(), "OLD2": make_mail(), "NEW1": make_mail(msgid="<n@x>")}
    assert mail_loop.poll_once(db, lambda: FakePop(both)) == {"fetched": 1, "queued": 1}


def test_baseline_on_an_empty_mailbox_still_arms_the_loop(db):
    db.query(AuditLog).delete()
    db.commit()
    assert mail_loop.poll_once(db, lambda: FakePop({})) == {"baseline": 0}
    assert poll(db, {"FIRST": make_mail()})["queued"] == 1               # the very first real forward is not swallowed


def test_old_mail_is_ignored(db, monkeypatch):
    from datetime import UTC, datetime, timedelta
    from email.utils import format_datetime
    old = make_mail(headers={"Date": format_datetime(datetime.now(UTC) - timedelta(days=5))})
    fresh = make_mail(headers={"Date": format_datetime(datetime.now(UTC) - timedelta(hours=2))}, msgid="<f@x>")
    poll(db, {"OLD": old})
    poll(db, {"FRESH": fresh})
    assert {s.source_uid: s.status for s in db.scalars(select(Scan))} == {"OLD": "ignored", "FRESH": "queued"}
    assert db.scalars(select(Scan).where(Scan.source_uid == "OLD")).one().error == "message is too old"


def test_self_sent_mail_needs_the_test_switch_because_gmail_adds_no_auth_headers(db, monkeypatch):
    """Real Gmail behaviour: mail sent to yourself has no Authentication-Results. Only test mode accepts it."""
    unauth_self = make_mail(sender=OURS, auth=None)
    assert poll(db, {"S0": unauth_self})["queued"] == 0
    assert db.scalars(select(Scan).where(Scan.source_uid == "S0")).one().error in ("message from ourselves", "sender not authenticated")
    monkeypatch.setattr(settings, "forward_allow_self_reply", True)
    assert poll(db, {"S1": make_mail(sender=OURS, auth=None, msgid="<s1@x>")})["queued"] == 1
    # ... but the switch never lets an external forger through, even one claiming to be us
    assert poll(db, {"S2": make_mail(sender=OURS, auth=AUTH_BAD, msgid="<s2@x>")})["queued"] == 1  # own address + test mode
    monkeypatch.setattr(settings, "forward_allow_self_reply", False)
    assert poll(db, {"S3": make_mail(sender="someone@vit.example", auth=None, msgid="<s3@x>")})["queued"] == 0
