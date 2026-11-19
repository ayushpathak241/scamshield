"""REAL test of both raw protocol clients against Gmail: SMTP send (STARTTLS + AUTH LOGIN) then POP3 fetch (TLS).

Sends ONE message from the ScamShield mailbox to the same mailbox. Run:  python scripts/phase10_selftest.py
"""
import sys
import time
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from email import message_from_bytes, policy

from app.config import settings
from protocols.pop3_raw import Pop3Client, Pop3Error
from protocols.smtp_raw import Smtp


def show(title, log, limit=40):
    print(f"\n=== {title} ===")
    for direction, text in log[:limit]:
        print(f"{direction}: {text[:100]}")


def main() -> int:
    me, tag = settings.gmail_address, time.strftime("%H%M%S")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = me, me, f"Raw SMTP self-test {tag}"
    msg["Date"], msg["Message-ID"] = format_datetime(datetime.now(UTC)), make_msgid(domain="scamshield.local")
    msg.set_content("Sent by the hand-written SMTP client.\n.A line that starts with a dot.\nEnd.\n")

    smtp = Smtp(settings.smtp_host, settings.smtp_port, timeout=20)
    smtp.connect()
    smtp.ehlo()
    smtp.starttls()
    smtp.ehlo()
    print("TLS after STARTTLS:", smtp.tls_info())
    print("Server offers:", list(smtp.capabilities))
    smtp.auth_login(me, settings.gmail_app_password)
    smtp.mail_from(me)
    smtp.rcpt_to(me)
    smtp.data(msg.as_bytes())
    log = list(smtp.log)
    smtp.quit()
    show(f"SMTP conversation (smtp.gmail.com:587), subject 'Raw SMTP self-test {tag}'", log)
    assert not any(settings.gmail_app_password in text for _, text in log), "password leaked into the log!"

    print("\nWaiting for the message to arrive, then fetching it with the raw POP3 client...")
    found = None
    for attempt in range(12):
        time.sleep(5)
        pop = Pop3Client(settings.pop3_host, settings.pop3_port, timeout=20)
        try:
            pop.connect()
            pop.user("recent:" + me)
            pop.pass_(settings.gmail_app_password)
            for number, _size in pop.list_messages()[-6:]:
                headers = message_from_bytes(pop.top(number, 0), policy=policy.default)
                if str(headers["Subject"]) == f"Raw SMTP self-test {tag}":
                    found = pop.retr(number)
                    break
            pop.quit()
        except Pop3Error as exc:
            print(f"  attempt {attempt + 1}: POP3 said {str(exc)[:50]} (Gmail sometimes needs a pause)")
        if found:
            break
        print(f"  attempt {attempt + 1}: not there yet")
    if not found:
        print("FAILED: the message did not arrive")
        return 1
    got = message_from_bytes(found, policy=policy.default)
    body = got.get_content()
    print(f"\nPOP3 fetched it: {len(found)} bytes, subject={got['Subject']!r}")
    print("dot-stuffing round trip intact:", ".A line that starts with a dot." in body)
    print("Gmail's headers:", [h for h in ("Received", "DKIM-Signature", "Authentication-Results") if got[h]])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
