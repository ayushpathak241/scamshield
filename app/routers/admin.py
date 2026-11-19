"""Admin-only statistics for the dashboard."""
from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.security import require_admin
from db.models import IOC, Job, Scan, User, utcnow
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
