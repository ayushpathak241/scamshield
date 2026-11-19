"""Admin-only statistics for the dashboard."""
from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.security import audit, require_admin
from app.services import ftp_accounts
from db.models import IOC, FtpAccount, Job, Scan, User, utcnow
from db.session import get_db

router = APIRouter(prefix="/api/admin", tags=["admin"], dependencies=[Depends(require_admin)])


@router.get("/stats")
def stats(db: Session = Depends(get_db)):
    since = utcnow() - timedelta(days=14)
    by_verdict = dict(db.execute(select(Scan.verdict, func.count()).where(Scan.verdict.is_not(None)).group_by(Scan.verdict)).all())
    by_source = dict(db.execute(select(Scan.source, func.count()).group_by(Scan.source)).all())
    by_day = db.execute(select(func.date(Scan.created_at), func.count()).where(Scan.created_at >= since)
                        .group_by(func.date(Scan.created_at)).order_by(func.date(Scan.created_at))).all()
    top_domains = db.execute(select(IOC.value, IOC.seen_count).where(IOC.kind == "domain")
                             .order_by(IOC.seen_count.desc(), IOC.id).limit(10)).all()
    recent = db.scalars(select(Scan).where(Scan.verdict == "Scam").order_by(Scan.id.desc()).limit(10)).all()
    jobs = dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).all())
    return {
        "scans_total": db.scalar(select(func.count()).select_from(Scan)),
        "users_total": db.scalar(select(func.count()).select_from(User)),
        "by_verdict": by_verdict, "by_source": by_source,
        "per_day": [{"day": str(d), "count": n} for d, n in by_day],
        "top_lookalike_domains": [{"domain": d, "seen": n} for d, n in top_domains],
        "recent_scams": [{"id": s.public_id, "subject": s.subject, "sender": s.sender, "score": s.score,
                          "source": s.source, "created_at": s.created_at.isoformat()} for s in recent],
        "jobs": jobs,
    }


def _account_info(account: FtpAccount | None) -> dict | None:
    if account is None:
        return None
    iso = lambda d: d.isoformat() if d else None  # noqa: E731
    return {"username": account.username, "enabled": account.enabled, "created_at": iso(account.created_at),
            "last_login_at": iso(account.last_login_at), "last_upload_at": iso(account.last_upload_at)}


@router.get("/ftp")
def ftp_overview(all_admins: bool = Query(False, alias="all"), db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """The signed-in admin's FTP account and the results of the files dropped there (optionally every admin's)."""
    account = db.scalar(select(FtpAccount).where(FtpAccount.user_id == admin.id))
    query = select(Scan).where(Scan.source == "ftp")
    if not all_admins:
        query = query.where(Scan.user_id == admin.id)
    scans = db.scalars(query.order_by(Scan.id.desc()).limit(100)).all()
    counts: dict[str, int] = {}
    for s in scans:
        counts[s.status] = counts.get(s.status, 0) + 1
    verdicts: dict[str, int] = {}
    for s in scans:
        if s.verdict:
            verdicts[s.verdict] = verdicts.get(s.verdict, 0) + 1
    return {"enabled": settings.ftp_enabled, "server": {"host": settings.ftp_host, "port": settings.ftp_port},
            "account": _account_info(account), "by_status": counts, "by_verdict": verdicts,
            "items": [{"id": s.public_id, "file": s.origin, "status": s.status, "verdict": s.verdict, "score": s.score,
                       "subject": s.subject, "created_at": s.created_at.isoformat()} for s in scans]}


@router.post("/ftp/account")
def ftp_create_or_rotate(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Create the FTP login (or give it a new password). The password is returned ONCE and never stored in clear."""
    account, password = ftp_accounts.create_or_rotate(db, admin)
    audit(db, admin.id, "ftp_account_rotated")
    return {"username": account.username, "password": password, "host": settings.ftp_host, "port": settings.ftp_port,
            "note": "Copy the password now: it cannot be shown again."}


@router.delete("/ftp/account")
def ftp_disable(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    account = db.scalar(select(FtpAccount).where(FtpAccount.user_id == admin.id))
    if account:
        account.enabled = False
        db.commit()
        audit(db, admin.id, "ftp_account_disabled")
    return {"ok": True}
