"""Forward-to-check mail loop: poll Gmail (POP3), decide whom to answer, queue analysis, reply (SMTP).

Protocols: POP3S (TLS, port 995) to receive, SMTP + STARTTLS (port 587) to send; the standard-library
`poplib`/`smtplib` are used here for robustness (our raw socket clients are in protocols/ for the Protocol Lab).

Why this is safe to run on a public address (an open "reply to whoever mails me" robot is an abuse magnet):
  * Reply only if Gmail's own Authentication-Results says the sender is genuine (DMARC pass, or SPF+DKIM pass),
    so nobody can make us mail a third party by forging a From address (no backscatter).
  * Never answer ourselves, no-reply/mailer-daemon addresses, mailing lists or auto-generated mail; our own replies
    carry `Auto-Submitted: auto-replied`, which breaks any reply loop.
  * Per-sender (10/hour) and global (200/day) reply caps; optional sender-domain allow-list.
  * Each Gmail message is remembered by its POP3 UIDL, so a crash never loses or duplicates one. We log in as
    `recent:<address>` so Gmail re-lists the last 30 days even if a message was already downloaded once.
  * Passwords stay in memory; nothing here logs addresses, subjects or secrets.
"""
import contextlib
import hashlib
import logging
import poplib
import re
import smtplib
import ssl
from datetime import UTC, timedelta
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr, parsedate_to_datetime

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from analysis.auth_checks import parse_authentication_results
from app.config import settings
from app.security import EMAIL_RE, audit
from app.services.scans import DuplicateScan, create_scan, new_public_id
from db.models import AuditLog, Scan, User, utcnow
from reports.email_report import render as render_html
from reports.pdf_report import build_pdf

log = logging.getLogger("scamshield.mail")
MAX_PER_POLL = 10
MAX_MESSAGE_BYTES = 15 * 1024 * 1024
NO_REPLY_PREFIXES = ("noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon", "postmaster", "bounce")


# --------------------------------------------------------------------------------------------- receiving
def _default_pop() -> poplib.POP3_SSL:
    pop = poplib.POP3_SSL(settings.pop3_host, settings.pop3_port, timeout=30)
    pop.user("recent:" + settings.gmail_address)
    pop.pass_(settings.gmail_app_password)
    return pop


def list_uids(pop_factory=None) -> list[str]:
    """UIDLs only: nothing is downloaded (used for the first-start baseline)."""
    pop = (pop_factory or _default_pop)()
    try:
        return [ln.decode().split()[1] for ln in pop.uidl()[1]]
    finally:
        with contextlib.suppress(poplib.error_proto, OSError):
            pop.quit()


def fetch_new(known_uids: set[str], pop_factory=None, limit: int = MAX_PER_POLL) -> list[tuple[str, bytes | None]]:
    """Return up to `limit` messages whose UIDL we have not seen: [(uid, raw_bytes or None if too large)]."""
    pop = (pop_factory or _default_pop)()
    try:
        uids = [(int(n), uid) for n, uid in (ln.decode().split()[:2] for ln in pop.uidl()[1])]
        sizes = {int(n): int(size) for n, size in (ln.decode().split()[:2] for ln in pop.list()[1])}
        out = []
        for number, uid in [(n, u) for n, u in uids if u not in known_uids][:limit]:
            if sizes.get(number, 0) > MAX_MESSAGE_BYTES:
                out.append((uid, None))
                continue
            out.append((uid, b"\r\n".join(pop.retr(number)[1]) + b"\r\n"))
        return out
    finally:
        with contextlib.suppress(poplib.error_proto, OSError):
            pop.quit()


# --------------------------------------------------------------------------------------------- deciding
def sender_address(msg) -> str:
    return parseaddr(str(msg["From"] or ""))[1].strip().lower()


def submitter_hash(address: str) -> str:
    """Pseudonymous id for rate limiting; the address itself is not kept in the scans table."""
    return hashlib.sha256(f"{settings.jwt_secret}:{address}".encode()).hexdigest()


def outer_authenticated(msg) -> bool:
    """Trust only the Authentication-Results line that Gmail itself added (the top-most one)."""
    result = parse_authentication_results(msg)
    return result.get("dmarc") == "pass" or (result.get("spf") == "pass" and result.get("dkim") == "pass")


def _sent_time(msg):
    """The Date header as naive UTC (the convention of our database), or None if missing/unreadable."""
    try:
        sent = parsedate_to_datetime(str(msg["Date"])) if msg["Date"] else None
    except (TypeError, ValueError):
        return None
    if sent is not None and sent.tzinfo is not None:
        sent = sent.astimezone(UTC).replace(tzinfo=None)
    return sent


def decide(msg) -> tuple[str, str]:
    """-> (sender_address, ignore_reason). An empty reason means: answer this sender."""
    address = sender_address(msg)
    if not EMAIL_RE.match(address):
        return address, "invalid sender address"
    local, domain = address.rsplit("@", 1)
    if address == settings.gmail_address.lower() and not settings.forward_allow_self_reply:
        return address, "message from ourselves"
    auto = str(msg.get("Auto-Submitted", "")).strip().lower()
    if auto and auto != "no":
        return address, "automatic message (loop prevention)"
    if str(msg.get("Precedence", "")).lower() in ("bulk", "junk", "list") or msg.get("List-Id") or msg.get("X-Auto-Response-Suppress"):
        return address, "bulk/list/automatic mail"
    if local.startswith(NO_REPLY_PREFIXES):
        return address, "no-reply address"
    sent = _sent_time(msg)
    if sent is not None and utcnow() - sent > timedelta(hours=settings.forward_max_age_hours):
        return address, "message is too old"
    allowed = {d.strip().lower() for d in settings.forward_allowed_domains.split(",") if d.strip()}
    if allowed and domain not in allowed:
        return address, "sender domain not allowed"
    # Gmail adds no Authentication-Results to mail you send to yourself (internal delivery). In the test mode
    # that lets the account play the user, such self-sent mail is accepted: only the account holder can send it.
    self_test = settings.forward_allow_self_reply and address == settings.gmail_address.lower()
    if not outer_authenticated(msg) and not self_test:
        return address, "sender not authenticated"
    return address, ""


def over_limits(db: Session, sender_hash: str) -> str:
    now = utcnow()
    per_sender = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.submitter_hash == sender_hash, Scan.source == "forward", Scan.status != "ignored",
        Scan.created_at >= now - timedelta(hours=1)))
    if per_sender >= settings.reply_per_sender_per_hour:
        return "sender rate limit"
    per_day = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.source == "forward", Scan.status != "ignored", Scan.created_at >= now - timedelta(days=1)))
    return "daily reply limit reached" if per_day >= settings.reply_per_day else ""


def record_ignored(db: Session, uid: str, reason: str, sender_hash: str | None) -> None:
    db.add(Scan(public_id=new_public_id(), source="forward", input_type="eml", status="ignored", error=reason,
                source_uid=uid, submitter_hash=sender_hash, raw_email=None))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()  # another poller recorded this message a moment ago
        return
    audit(db, None, "forward_ignored", reason)  # reason only: no address, no subject


def handle_incoming(db: Session, uid: str, raw: bytes | None) -> str:
    """Decide what to do with one downloaded message. Returns 'queued' or 'ignored: <reason>'."""
    if raw is None:
        record_ignored(db, uid, "message too large", None)
        return "ignored: message too large"
    msg = message_from_bytes(raw, policy=policy.default)
    address, reason = decide(msg)
    sender_hash = submitter_hash(address) if address else None
    if not reason:
        reason = over_limits(db, sender_hash)
    if reason:
        record_ignored(db, uid, reason, sender_hash)
        return f"ignored: {reason}"
    user = db.scalar(select(User).where(User.email == address))  # link to an account if the sender has one
    try:
        create_scan(db, raw, "forward", "eml", user, headerless=False, source_uid=uid, submitter_hash=sender_hash,
                    extra_payload={"forward": True, "reply_to": address, "in_reply_to": str(msg["Message-ID"] or ""),
                                   "orig_subject": str(msg["Subject"] or "")[:200]})
    except DuplicateScan:
        return "ignored: already handled by another poller"  # two workers raced: only the first one replies
    return "queued"


BASELINE_ACTION = "mail_baseline_done"


def poll_once(db: Session, pop_factory=None) -> dict:
    if not (settings.gmail_address and settings.gmail_app_password):
        return {"skipped": "no Gmail credentials configured"}
    known = set(db.scalars(select(Scan.source_uid).where(Scan.source_uid.is_not(None))))
    if not db.scalar(select(AuditLog.id).where(AuditLog.action == BASELINE_ACTION)):
        # First run ever: the mailbox may already hold genuine mail from other services (Google alerts, newsletters).
        # Mark all of it as seen WITHOUT downloading it, so we never answer anything but mail that arrives from now on.
        existing = [u for u in list_uids(pop_factory) if u not in known]
        for uid in existing:
            record_ignored(db, uid, "existing mail when the loop was first started", None)
        audit(db, None, BASELINE_ACTION, f"{len(existing)} existing messages skipped")
        return {"baseline": len(existing)}
    outcomes = [handle_incoming(db, uid, raw) for uid, raw in fetch_new(known, pop_factory)]
    return {"fetched": len(outcomes), "queued": outcomes.count("queued")}


# --------------------------------------------------------------------------------------------- replying
def clean_header(text: str, limit: int = 120) -> str:
    """Strip control characters (blocks header injection) and shorten."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text or "").strip()[:limit]


def _base_reply(to: str, subject: str, in_reply_to: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"ScamShield <{settings.gmail_address}>"
    msg["To"] = to
    msg["Subject"] = clean_header(subject, 160)
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain="scamshield.local")
    if in_reply_to:
        msg["In-Reply-To"] = clean_header(in_reply_to, 200)
        msg["References"] = clean_header(in_reply_to, 200)
    msg["Auto-Submitted"] = "auto-replied"       # RFC 3834: other auto-responders must not answer this
    msg["X-Auto-Response-Suppress"] = "All"
    msg["Precedence"] = "bulk"
    return msg


def build_report_reply(to: str, checks: dict, orig_subject: str, in_reply_to: str,
                       forward_without_attachment: bool) -> EmailMessage:
    risk = checks["risk"]
    html, text = render_html(checks, forward_without_attachment)
    msg = _base_reply(to, f"ScamShield result: {risk['verdict']} ({risk['score']}/100) - {clean_header(orig_subject, 80)}", in_reply_to)
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    msg.add_attachment(build_pdf(checks), maintype="application", subtype="pdf", filename="ScamShield-report.pdf")
    return msg


def build_failure_reply(to: str, orig_subject: str, in_reply_to: str) -> EmailMessage:
    from analysis import i18n
    msg = _base_reply(to, f"ScamShield could not check your email - {clean_header(orig_subject, 80)}", in_reply_to)
    msg.set_content("\n\n".join(i18n.REPLY_TEXT["failed"][lang] for lang in i18n.LANGS))
    return msg


def _default_smtp() -> smtplib.SMTP:
    smtp = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30)
    smtp.ehlo()
    smtp.starttls(context=ssl.create_default_context())
    smtp.ehlo()
    smtp.login(settings.gmail_address, settings.gmail_app_password)
    return smtp


def send_message(msg: EmailMessage, smtp_factory=None) -> None:
    with (smtp_factory or _default_smtp)() as smtp:
        smtp.send_message(msg)
