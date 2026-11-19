from datetime import timedelta

from sqlalchemy import select

from app.services.scans import create_scan
from db.models import Job, Scan, utcnow
from worker import handlers, queue
from worker.main import run_job, tick


def past(minutes=1):
    return utcnow() - timedelta(minutes=minutes)


def test_claim_order_and_run_after(db):
    later = queue.enqueue(db, "x", delay_seconds=3600)
    first, second = queue.enqueue(db, "x"), queue.enqueue(db, "x")
    assert queue.claim_next(db, "w1").id == first.id
    assert queue.claim_next(db, "w1").id == second.id
    assert queue.claim_next(db, "w1") is None                  # the delayed job is not due yet
    later.run_after = past()
    db.commit()
    assert queue.claim_next(db, "w1").id == later.id


def test_a_job_can_only_be_claimed_once(db, session_factory):
    job = queue.enqueue(db, "x")
    with session_factory() as other:
        assert queue.claim_next(db, "worker-A").id == job.id
        assert queue.claim_next(other, "worker-B") is None     # second worker finds nothing
    assert db.get(Job, job.id).locked_by == "worker-A" and db.get(Job, job.id).attempts == 1


def test_failure_backoff_and_final_failure(db):
    job = queue.enqueue(db, "x", max_attempts=3)
    waits = []
    for _ in range(3):
        job.run_after = past()
        db.commit()
        claimed = queue.claim_next(db, "w")
        retry = queue.fail(db, claimed, "boom")
        waits.append(round((claimed.run_after - utcnow()).total_seconds()))
        assert retry == (claimed.attempts < 3)
    assert db.get(Job, job.id).status == "failed" and db.get(Job, job.id).error == "boom"
    assert waits[0] in range(28, 31) and waits[1] in range(58, 61)    # 30 s, then 60 s (exponential)


def test_stale_running_jobs_are_requeued(db):
    job = queue.enqueue(db, "x")
    queue.claim_next(db, "dead-worker")
    assert queue.requeue_stale(db) == 0                                # just started: not stale
    job.updated_at = past(minutes=30)
    db.commit()
    assert queue.requeue_stale(db) == 1 and db.get(Job, job.id).status == "queued"


def test_periodic_jobs_are_not_duplicated(db):
    assert queue.ensure_periodic(db, "refresh_feeds", timedelta(hours=1)) is True
    assert queue.ensure_periodic(db, "refresh_feeds", timedelta(hours=1)) is False   # one already queued
    job = queue.claim_next(db, "w")
    queue.complete(db, job)
    assert queue.ensure_periodic(db, "refresh_feeds", timedelta(hours=1)) is False   # finished moments ago
    job.updated_at = past(minutes=120)
    db.commit()
    assert queue.ensure_periodic(db, "refresh_feeds", timedelta(hours=1)) is True


def test_unknown_job_kind_fails_without_crashing(db):
    queue.enqueue(db, "no-such-kind")
    job = queue.claim_next(db, "w")
    assert run_job(db, job) == "failed" and db.get(Job, job.id).status == "failed"


def test_handler_exception_retries_then_marks_scan_failed(db, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("network exploded")
    monkeypatch.setattr(handlers, "analyze_email", boom)
    scan = create_scan(db, b"Subject: x\r\n\r\nhi", "paste", "text")
    outcomes = []
    for _ in range(3):
        for j in db.scalars(select(Job)):
            j.run_after = past()
        db.commit()
        job = queue.claim_next(db, "w")
        outcomes.append(run_job(db, job))
    assert outcomes == ["retry", "retry", "failed"]
    db.refresh(scan)
    assert scan.status == "failed" and "network exploded" not in scan.error     # no internals leaked to users


def test_purge_old_removes_raw_email_after_30_days(db):
    old = create_scan(db, b"old raw mail", "paste", "text")
    fresh = create_scan(db, b"fresh raw mail", "paste", "text")
    old.created_at = utcnow() - timedelta(days=31)
    db.commit()
    handlers.purge_old(db, {})
    db.refresh(old)
    db.refresh(fresh)
    assert old.raw_email is None and fresh.raw_email == b"fresh raw mail"


def test_tick_runs_housekeeping_and_one_job(db, monkeypatch):
    monkeypatch.setattr(handlers.threat_feeds, "refresh_if_stale", lambda session: [])
    assert tick(db, "w") == "done"             # first claimable job is the periodic refresh_feeds
    kinds = {j.kind for j in db.scalars(select(Job))}
    assert {"refresh_feeds", "purge_old"} <= kinds
    assert db.scalar(select(Scan.id)) is None


def test_scan_jobs_are_claimed_before_housekeeping_jobs(db):
    queue.enqueue(db, "refresh_feeds")
    queue.enqueue(db, "purge_old")
    scan_job = queue.enqueue(db, "scan_email", {"scan_id": 1})           # enqueued LAST, but a person is waiting
    assert queue.claim_next(db, "w").id == scan_job.id
    assert queue.claim_next(db, "w").kind == "refresh_feeds"


def test_worker_threads_do_not_block_each_other(session_factory, monkeypatch):
    """A slow housekeeping job running in one thread must not stop another thread from finishing a scan job."""
    import threading

    from worker.main import worker_loop
    release = threading.Event()
    done = threading.Event()
    monkeypatch.setitem(handlers.HANDLERS, "slow", (lambda db, p: release.wait(5), None))
    monkeypatch.setitem(handlers.HANDLERS, "quick", (lambda db, p: done.set(), None))
    monkeypatch.setattr("worker.main.SessionLocal", session_factory)
    monkeypatch.setattr("worker.main.PERIODIC", {})
    with session_factory() as s:
        queue.enqueue(s, "slow")
    stop = threading.Event()
    threads = [threading.Thread(target=worker_loop, args=(f"t{i}", stop), daemon=True) for i in range(2)]
    for t in threads:
        t.start()
    import time
    time.sleep(0.5)                                  # one thread is now stuck inside the slow job
    with session_factory() as s:
        queue.enqueue(s, "quick")
    assert done.wait(5), "the quick job was blocked behind the slow one"
    release.set()
    stop.set()
    for t in threads:
        t.join(timeout=5)
