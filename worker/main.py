"""Worker process: polls the jobs table and runs handlers.   Run: python -m worker.main

Network-heavy analysis happens here, never in the web process. Several jobs run at once (WORKER_THREADS,
default 3) so one slow housekeeping job (e.g. a big feed download) never blocks a person's scan; scan jobs
are also claimed before housekeeping jobs. Stop with Ctrl+C / SIGTERM; running jobs are finished first.
"""
import logging
import os
import signal
import socket
import threading

from db.session import SessionLocal
from worker import queue
from worker.handlers import HANDLERS, PERIODIC

log = logging.getLogger("scamshield.worker")
POLL_SECONDS = 2.0


def run_job(db, job) -> str:
    """Run one claimed job. Returns 'done', 'retry' or 'failed'."""
    handler, on_final_failure = HANDLERS.get(job.kind, (None, None))
    if handler is None:
        queue.fail(db, job, f"unknown job kind {job.kind!r}")
        job.status = "failed"
        db.commit()
        return "failed"
    try:
        handler(db, job.payload or {})
    except Exception as exc:  # noqa: BLE001 - any handler error means "retry", never "crash the worker"
        db.rollback()
        log.warning("job %s (%s) attempt %s failed: %s", job.id, job.kind, job.attempts, type(exc).__name__)
        will_retry = queue.fail(db, job, f"{type(exc).__name__}: {exc}")
        if not will_retry and on_final_failure:
            on_final_failure(db, job.payload or {}, str(exc))
        return "retry" if will_retry else "failed"
    queue.complete(db, job)
    return "done"


def tick(db, worker_id: str) -> str | None:
    """One scheduling step: housekeeping, then at most one job. Returns the outcome or None if idle."""
    queue.requeue_stale(db)
    for kind, every in PERIODIC.items():
        queue.ensure_periodic(db, kind, every)
    job = queue.claim_next(db, worker_id)
    return run_job(db, job) if job else None


def worker_loop(worker_id: str, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            with SessionLocal() as db:
                outcome = tick(db, worker_id)
        except Exception:
            log.exception("worker loop error (will retry)")
            outcome = None
        if outcome is None:
            stop.wait(POLL_SECONDS)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    # httpx logs every request URL at INFO, and some URLs (e.g. the URLhaus export) contain an API key
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    threads_wanted = int(os.environ.get("WORKER_THREADS", "3"))
    host = f"{socket.gethostname()}:{os.getpid()}"
    stop = threading.Event()

    def request_stop(*_):
        log.info("stop requested; finishing running jobs")
        stop.set()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    threads = [threading.Thread(target=worker_loop, args=(f"{host}/t{i}", stop), name=f"worker-{i}", daemon=True)
               for i in range(threads_wanted)]
    for t in threads:
        t.start()
    log.info("worker %s started with %s threads", host, threads_wanted)
    while not stop.is_set() and any(t.is_alive() for t in threads):
        stop.wait(1)
    for t in threads:
        t.join(timeout=120)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
