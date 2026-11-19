"""Job handlers. Each takes (db_session, payload). Raise an exception to trigger a retry."""
import logging
from datetime import timedelta

from sqlalchemy import delete, update

from analysis import threat_feeds
from analysis.pipeline import analyze_email
from app.config import settings
from app.services.scans import record_iocs, store_results
from db.models import Job, Scan, utcnow

log = logging.getLogger("scamshield.worker")
RAW_EMAIL_RETENTION = timedelta(days=30)


def scan_email(db, payload: dict) -> None:
    scan = db.get(Scan, payload["scan_id"])
    if scan is None or scan.raw_email is None:
        raise LookupError("scan or its raw e-mail no longer exists")
    scan.status = "running"
    db.commit()
    checks = analyze_email(scan.raw_email, offline=settings.scan_offline or payload.get("offline", False),
                           session=db, headerless=payload.get("headerless", False))
    store_results(db, scan, checks)
    record_iocs(db, checks)


def scan_email_failed(db, payload: dict, error: str) -> None:
    scan = db.get(Scan, payload.get("scan_id"))
    if scan:
        scan.status, scan.error = "failed", "Analysis failed after several attempts."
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
    "refresh_feeds": (refresh_feeds, None),
    "purge_old": (purge_old, None),
}
PERIODIC = {"refresh_feeds": timedelta(hours=1), "purge_old": timedelta(days=1)}
