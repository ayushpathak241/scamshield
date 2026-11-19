"""A job queue stored in the MySQL/SQLite `jobs` table (no external broker).

States: queued -> running -> done | failed. A failed attempt is re-queued with exponential back-off
until `max_attempts` is reached. Several workers can run at once: claiming a job is one atomic
`UPDATE ... WHERE status='queued'`; whoever changes exactly one row owns the job.
"""
from datetime import timedelta

from sqlalchemy import case, select, update
from sqlalchemy.orm import Session

from db.models import Job, utcnow

BACKOFF_SECONDS = 30
STALE_AFTER = timedelta(minutes=10)  # a 'running' job untouched this long belongs to a crashed worker


now = utcnow  # naive UTC, same convention as the database columns


def enqueue(db: Session, kind: str, payload: dict | None = None, max_attempts: int = 3,
            delay_seconds: float = 0) -> Job:
    job = Job(kind=kind, payload=payload or {}, status="queued", max_attempts=max_attempts,
              run_after=now() + timedelta(seconds=delay_seconds))
    db.add(job)
    db.commit()
    return job


INTERACTIVE_KINDS = ("scan_email", "send_report")  # a person is waiting for these: they go before housekeeping jobs


def claim_next(db: Session, worker_id: str) -> Job | None:
    interactive_first = case((Job.kind.in_(INTERACTIVE_KINDS), 0), else_=1)
    candidate = db.execute(select(Job.id).where(Job.status == "queued", Job.run_after <= now())
                           .order_by(interactive_first, Job.id).limit(1)).scalar()
    if candidate is None:
        return None
    claimed = db.execute(update(Job).where(Job.id == candidate, Job.status == "queued")
                         .values(status="running", locked_by=worker_id, attempts=Job.attempts + 1, updated_at=now()))
    db.commit()
    if claimed.rowcount != 1:  # another worker got there first
        return None
    job = db.get(Job, candidate)
    db.refresh(job)
    return job


def complete(db: Session, job: Job) -> None:
    job.status, job.error, job.locked_by = "done", None, None
    db.commit()


def fail(db: Session, job: Job, error: str) -> bool:
    """Record a failed attempt. Returns True if the job will be retried, False if it is now 'failed'."""
    job.error = error[:1000]
    job.locked_by = None
    if job.attempts < job.max_attempts:
        job.status = "queued"
        job.run_after = now() + timedelta(seconds=BACKOFF_SECONDS * 2 ** (job.attempts - 1))
        db.commit()
        return True
    job.status = "failed"
    db.commit()
    return False


def requeue_stale(db: Session) -> int:
    cutoff = now() - STALE_AFTER
    result = db.execute(update(Job).where(Job.status == "running", Job.updated_at < cutoff)
                        .values(status="queued", locked_by=None, error="worker died; re-queued"))
    db.commit()
    return result.rowcount


def ensure_periodic(db: Session, kind: str, every: timedelta) -> bool:
    """Enqueue `kind` unless one is already waiting/running or one finished less than `every` ago."""
    if db.scalar(select(Job.id).where(Job.kind == kind, Job.status.in_(("queued", "running"))).limit(1)):
        return False
    last = db.scalar(select(Job.updated_at).where(Job.kind == kind, Job.status == "done")
                     .order_by(Job.updated_at.desc()).limit(1))
    if last is not None and now() - last < every:
        return False
    enqueue(db, kind, max_attempts=2)
    return True
