"""Worker process: polls the jobs table and runs handlers.   Run: python -m worker.main

Network-heavy analysis happens here, never in the web process. Several jobs run at once (WORKER_THREADS,
default 3) so one slow housekeeping job (e.g. a big feed download) never blocks a person's scan; scan jobs
are also claimed before housekeeping jobs. Stop with Ctrl+C / SIGTERM; running jobs are finished first.
"""
import logging
import os
import poplib
import signal
import socket
import ssl
import threading

from app.config import settings
from db.session import SessionLocal
from worker import ftp_watcher, mail_loop, queue
from worker.handlers import HANDLERS, PERIODIC

log = logging.getLogger("scamshield.worker")
POLL_SECONDS = 2.0
PII_KEYS = ("reply_to", "in_reply_to", "orig_subject")  # the forwarder's address/subject: wiped once a job is finished


def scrub_personal_data(db, job) -> None:
    job.payload = {k: v for k, v in (job.payload or {}).items() if k not in PII_KEYS}
    db.commit()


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
        if not will_retry:
            if on_final_failure:
                on_final_failure(db, job.payload or {}, str(exc))
            scrub_personal_data(db, job)
        return "retry" if will_retry else "failed"
    queue.complete(db, job)
    scrub_personal_data(db, job)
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


def mail_poller(stop: threading.Event) -> None:
    """Dedicated thread: every MAIL_POLL_SECONDS look for newly forwarded mail. Backs off after errors."""
    failures = 0
    while not stop.is_set():
        try:
            with SessionLocal() as db:
                stats = mail_loop.poll_once(db)
            if stats.get("fetched") or "baseline" in stats:
                log.info("mail poll: %s", stats)
            failures = 0
        except (poplib.error_proto, OSError, ssl.SSLError, EOFError) as exc:  # network or Gmail trouble: try again later
            failures += 1
            log.warning("mail poll failed (%s), attempt %s", type(exc).__name__, failures)
        stop.wait(min(300, settings.mail_poll_seconds * 2 ** min(failures, 3)) if failures else settings.mail_poll_seconds)


def ftp_sweeper(stop: threading.Event) -> None:
    """Every 30 s: ingest files that are sitting in the admins' FTP drop folders."""
    while not stop.is_set():
        try:
            with SessionLocal() as db:
                counts = ftp_watcher.sweep_once(db)
            if counts:
                log.info("ftp sweep: %s", counts)
        except Exception:
            log.exception("ftp sweep failed (will retry)")
        stop.wait(30)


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
    if settings.mail_loop_enabled and settings.gmail_address and settings.gmail_app_password:
        threads.append(threading.Thread(target=mail_poller, args=(stop,), name="mail-poller", daemon=True))
        log.info("forward-to-check mail loop enabled (poll every %s s)", settings.mail_poll_seconds)
    if settings.ftp_enabled:
        threads.append(threading.Thread(target=ftp_sweeper, args=(stop,), name="ftp-sweeper", daemon=True))
    for t in threads:
        t.start()
    log.info("worker %s started with %s job threads", host, threads_wanted)
    while not stop.is_set() and any(t.is_alive() for t in threads):
        stop.wait(1)
    for t in threads:
        t.join(timeout=120)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
