"""Job handlers. Each takes (db_session, payload). Raise an exception to trigger a retry."""
import logging
from datetime import timedelta

from sqlalchemy import delete, update

from analysis import threat_feeds
from analysis.pipeline import analyze_email, extract_forwarded
from app.config import settings
from app.services.scans import load_results, record_iocs, store_results
from db.models import Job, Scan, utcnow
from worker import mail_loop, queue

log = logging.getLogger("scamshield.worker")
RAW_EMAIL_RETENTION = timedelta(days=30)


def scan_email(db, payload: dict) -> None:
    scan = db.get(Scan, payload["scan_id"])
    if scan is None or scan.raw_email is None:
        raise LookupError("scan or its raw e-mail no longer exists")
    scan.status = "running"
    db.commit()
    raw, headerless, was_attachment = scan.raw_email, payload.get("headerless", False), True
    if payload.get("forward"):
        # "Forward as attachment" keeps the original headers inside a message/rfc822 part. A normal forward
        # loses them: then we can only judge the visible text and links (headerless), and we say so in the reply.
        raw, was_attachment = extract_forwarded(scan.raw_email)
        headerless = not was_attachment
    checks = analyze_email(raw, offline=settings.scan_offline or payload.get("offline", False),
                           session=db, headerless=headerless)
    checks["meta"]["forwarded_as_attachment"] = was_attachment if payload.get("forward") else None
    store_results(db, scan, checks)
    record_iocs(db, checks)
    if payload.get("forward"):
        queue.enqueue(db, "send_report", {k: payload[k] for k in ("reply_to", "in_reply_to", "orig_subject") if k in payload}
                      | {"scan_id": scan.id, "forward_without_attachment": not was_attachment}, max_attempts=4)


def scan_email_failed(db, payload: dict, error: str) -> None:
    scan = db.get(Scan, payload.get("scan_id"))
    if scan:
        scan.status, scan.error = "failed", "Analysis failed after several attempts."
        db.commit()
    if payload.get("forward") and payload.get("reply_to"):
        queue.enqueue(db, "send_report", {"scan_id": payload.get("scan_id"), "failed": True, "reply_to": payload["reply_to"],
                                          "in_reply_to": payload.get("in_reply_to", ""), "orig_subject": payload.get("orig_subject", "")},
                      max_attempts=4)


def send_report(db, payload: dict) -> None:
    """E-mail the result (HTML + PDF) back to the person who forwarded the message."""
    to = payload["reply_to"]
    if payload.get("failed"):
        mail_loop.send_message(mail_loop.build_failure_reply(to, payload.get("orig_subject", ""), payload.get("in_reply_to", "")))
        return
    scan = db.get(Scan, payload["scan_id"])
    checks = load_results(db, scan)
    msg = mail_loop.build_report_reply(to, checks, payload.get("orig_subject") or checks["meta"]["subject"],
                                       payload.get("in_reply_to", ""), payload.get("forward_without_attachment", False))
    mail_loop.send_message(msg)
    scan.replied_at = utcnow()
    db.commit()


def refresh_feeds(db, payload: dict) -> None:
    for result in threat_feeds.refresh_if_stale(db):
        log.info("feed refresh: %s", {k: v for k, v in result.items() if k != "key"})


def purge_old(db, payload: dict) -> None:
    """Privacy: raw e-mail content is deleted 30 days after the scan; old finished jobs are removed."""
    cutoff = utcnow() - RAW_EMAIL_RETENTION
    purged = db.execute(update(Scan).where(Scan.created_at < cutoff, Scan.raw_email.is_not(None)).values(raw_email=None))
    old_jobs = db.execute(delete(Job).where(Job.status.in_(("done", "failed")), Job.updated_at < cutoff))
    db.commit()
    log.info("purge: removed raw e-mail from %s scans and %s old jobs", purged.rowcount, old_jobs.rowcount)


HANDLERS = {
    "scan_email": (scan_email, scan_email_failed),
    "send_report": (send_report, None),
    "refresh_feeds": (refresh_feeds, None),
    "purge_old": (purge_old, None),
}
PERIODIC = {"refresh_feeds": timedelta(hours=1), "purge_old": timedelta(days=1)}
