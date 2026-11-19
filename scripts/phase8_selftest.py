"""REAL end-to-end test of the forward-to-check loop, using the ScamShield Gmail account itself as the "user".

It sends ONE message (a synthetic scam mail forwarded as an attachment) from the ScamShield mailbox to the
same mailbox, then runs the loop in-process: POP3 receive -> analyse -> HTML+PDF reply over SMTP -> fetch the
reply again over POP3 and inspect it. Only the ScamShield mailbox itself is ever written to.

Run with a throw-away database:   DATABASE_URL=sqlite:////tmp/selftest.db python scripts/phase8_selftest.py
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from email import message_from_bytes, policy
from email.message import EmailMessage

from sqlalchemy import select

from analysis.mime import parse_bytes
from app.config import settings
from db.models import Scan
from db.session import SessionLocal
from worker import mail_loop
from worker.main import tick

settings.forward_allow_self_reply = True  # TEST MODE: the ScamShield account plays the user
OUT = Path("/private/tmp/claude-501/-Users-rishi-Documents-Coding/f165263d-10cb-4b0f-9e68-ed3cf3bd5965/scratchpad")


def main() -> int:
    db = SessionLocal()
    print("1. baseline poll (existing mailbox contents are marked seen, nothing is downloaded or answered)")
    print("  ", mail_loop.poll_once(db))

    tag = time.strftime("%H%M%S")
    # Gmail's SMTP refuses executables even when nested in a forward (552 5.7.0), so drop the .exe attachment of
    # the synthetic fixture for this test; links, lookalike domains and header mismatches remain.
    fixture = Path("tests/fixtures/sample_phish_bank.eml").read_bytes()
    inner = parse_bytes(fixture.split(b"--OUTER\nContent-Type: application/pdf")[0] + b"--OUTER--\n")
    outer = EmailMessage()
    outer["From"], outer["To"] = settings.gmail_address, settings.gmail_address
    outer["Subject"] = f"Fwd: ScamShield self-test {tag}"
    outer.set_content("Is this a scam? (self-test: forwarded as an attachment)")
    outer.add_attachment(inner, filename="original.eml")
    print(f"2. sending the forwarded mail over SMTP (STARTTLS) as 'Fwd: ScamShield self-test {tag}'")
    t0 = time.time()
    mail_loop.send_message(outer)

    print("3. polling Gmail over POP3 until it arrives")
    queued = 0
    while time.time() - t0 < 150 and not queued:
        time.sleep(8)
        queued = mail_loop.poll_once(db).get("queued", 0)
        print(f"   t+{time.time() - t0:.0f}s queued={queued}")
    if not queued:
        print("FAILED: the forwarded mail never arrived")
        return 1
    t_arrived = time.time() - t0

    print("4. worker: analyse + send the reply")
    while True:
        outcome = tick(db, "selftest")
        if outcome is None:
            break
    scan = db.scalar(select(Scan).where(Scan.source == "forward", Scan.status == "done"))
    print(f"   verdict={scan.verdict} score={scan.score} subject={scan.subject!r} replied_at={'set' if scan.replied_at else 'NOT SET'}")
    if not scan.replied_at:
        return 1

    print("5. fetching our own reply back over POP3 to inspect it")
    reply = None
    known = {s.source_uid for s in db.scalars(select(Scan)) if s.source_uid}
    for _ in range(15):
        for uid, raw in mail_loop.fetch_new(known):
            msg = message_from_bytes(raw, policy=policy.default)
            if str(msg["Subject"]).startswith("ScamShield result"):
                reply = (uid, raw, msg)
        if reply:
            break
        time.sleep(6)
    if not reply:
        print("FAILED: the reply did not arrive")
        return 1
    uid, raw, msg = reply
    pdf = next(msg.iter_attachments())
    (OUT / "selftest_reply.eml").write_bytes(raw)
    (OUT / "selftest_report.pdf").write_bytes(pdf.get_content())
    html = msg.get_body(("html",)).get_content()
    print(f"   subject  : {msg['Subject']}")
    print(f"   headers  : Auto-Submitted={msg['Auto-Submitted']} In-Reply-To={msg['In-Reply-To'] is not None}")
    print(f"   parts    : {[p.get_content_type() for p in msg.walk() if not p.is_multipart()]}")
    print(f"   pdf      : {pdf.get_filename()} {len(pdf.get_content())} bytes, starts {pdf.get_content()[:5]}")
    print(f"   hindi/marathi in html: {'यह धोखाधड़ी' in html} / {'फसवणूक' in html}")
    print(f"   total time from sending the forward to having the report in the mailbox: ~{time.time() - t0:.0f}s "
          f"(mail arrived after {t_arrived:.0f}s)")

    print("6. loop prevention: the loop now sees its own reply and must ignore it")
    mail_loop.poll_once(db)
    own = db.scalar(select(Scan).where(Scan.source_uid == uid))
    print(f"   status={own.status} reason={own.error!r}")
    return 0 if own and own.status == "ignored" else 1


if __name__ == "__main__":
    raise SystemExit(main())
