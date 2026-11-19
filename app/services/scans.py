"""Creating scans, storing/loading their results, recording indicators of compromise (IOCs)."""
import json
import secrets

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from db.models import IOC, Job, Scan, ScanResult, User, utcnow

STORED_KEYS = ("meta", "headers", "mime", "auth", "domains", "links", "sender_rdap", "safe_browsing", "ml", "risk")


class DuplicateScan(Exception):
    """The same source e-mail/file was already queued (possibly a moment ago by another worker)."""


def new_public_id() -> str:
    return secrets.token_urlsafe(12)


def create_scan(db: Session, raw: bytes, source: str, input_type: str, user: User | None = None,
                headerless: bool = False, extra_payload: dict | None = None, source_uid: str | None = None,
                submitter_hash: str | None = None, origin: str | None = None) -> Scan:
    scan = Scan(public_id=new_public_id(), user_id=user.id if user else None, source=source, input_type=input_type,
                raw_email=raw, status="queued", source_uid=source_uid, submitter_hash=submitter_hash, origin=origin)
    db.add(scan)
    try:
        db.flush()  # the unique index is checked here: the loser of a race gets IntegrityError and queues NOTHING
    except IntegrityError as exc:
        db.rollback()
        raise DuplicateScan(source_uid) from exc
    db.add(Job(kind="scan_email", payload={"scan_id": scan.id, "headerless": headerless, **(extra_payload or {})},
               status="queued", max_attempts=3))
    db.commit()
    return scan


def store_results(db: Session, scan: Scan, checks: dict) -> None:
    clean = json.loads(json.dumps(checks, default=str))  # guarantee JSON-safe values
    for old in db.scalars(select(ScanResult).where(ScanResult.scan_id == scan.id)):
        db.delete(old)
    for key in STORED_KEYS:
        if key in clean and clean[key] is not None:
            db.add(ScanResult(scan_id=scan.id, check_name=key, data=clean[key]))
    risk = clean["risk"]
    scan.verdict, scan.score = risk["verdict"], risk["score"]
    scan.subject = (clean["meta"]["subject"] or "")[:255] or None
    scan.sender = (clean["meta"]["from"] or "")[:255] or None
    scan.status, scan.error = "done", None
    db.commit()


def load_results(db: Session, scan: Scan) -> dict:
    return {row.check_name: row.data for row in db.scalars(select(ScanResult).where(ScanResult.scan_id == scan.id))}


def record_iocs(db: Session, checks: dict) -> int:
    """Remember indicators from suspicious/scam mails (domains, URLs, IPs, file hashes) for the admin dashboard."""
    verdict = checks["risk"]["verdict"]
    if verdict == "Safe":
        return 0
    found: list[tuple[str, str]] = []
    found += [("domain", d["domain"]) for d in checks.get("domains", []) if d.get("flags") and not d.get("official")]
    found += [("url", lk["url"][:512]) for lk in checks.get("links", [])
              if any(f["severity"] == "high" for f in lk.get("flags", [])) or (lk.get("feeds") or {}).get("listed")]
    if verdict == "Scam" and checks["headers"].get("origin_ip"):
        found.append(("ip", checks["headers"]["origin_ip"]))
    found += [("hash", a["sha256"]) for a in checks["mime"]["attachments"] if a.get("flags")]
    now = utcnow()
    for kind, value in dict.fromkeys(found):
        ioc = db.scalar(select(IOC).where(IOC.kind == kind, IOC.value == value))
        if ioc:
            ioc.seen_count += 1
            ioc.last_seen = now
        else:
            db.add(IOC(kind=kind, value=value, first_seen=now, last_seen=now))
    db.commit()
    return len(found)
