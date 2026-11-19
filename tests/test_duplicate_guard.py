"""The database guarantees one processing per (source, source_uid), even when workers race."""
import threading

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.services.scans import DuplicateScan, create_scan
from db.models import Base, Job, Scan
from tests.test_mail_loop import AUTH_OK, make_mail
from worker import mail_loop


@pytest.fixture(autouse=True)
def configured(monkeypatch):
    for k, v in {"gmail_address": "check@scamshield.example", "gmail_app_password": "x", "forward_allowed_domains": "",
                 "forward_allow_self_reply": False, "reply_per_sender_per_hour": 100, "reply_per_day": 1000}.items():
        monkeypatch.setattr(settings, k, v)


def count(db, model):
    return db.scalar(select(func.count()).select_from(model))


def test_second_create_with_the_same_source_uid_queues_nothing(db):
    create_scan(db, b"Subject: a\r\n\r\nx", "forward", "eml", source_uid="UID1")
    with pytest.raises(DuplicateScan):
        create_scan(db, b"Subject: a\r\n\r\nx", "forward", "eml", source_uid="UID1")
    assert count(db, Scan) == 1 and count(db, Job) == 1                       # no second job, so no second reply


def test_uid_may_repeat_across_sources_and_is_optional(db):
    create_scan(db, b"Subject: a\r\n\r\nx", "forward", "eml", source_uid="SAME")
    create_scan(db, b"Subject: a\r\n\r\nx", "inbox", "eml", source_uid="SAME")        # different source: fine
    for _ in range(3):
        create_scan(db, b"Subject: a\r\n\r\nx", "paste", "text")                       # no uid (paste/upload): never a conflict
    assert count(db, Scan) == 5


def test_two_pollers_racing_on_one_message_produce_one_scan_and_one_reply_job(db):
    raw = make_mail(auth=AUTH_OK)
    assert mail_loop.handle_incoming(db, "UIDX", raw) == "queued"
    assert mail_loop.handle_incoming(db, "UIDX", raw) == "ignored: already handled by another poller"   # the loser of the race
    assert count(db, Scan) == 1 and count(db, Job) == 1
    mail_loop.record_ignored(db, "UIDY", "test", None)
    mail_loop.record_ignored(db, "UIDY", "test", None)                                # racing 'ignored' bookkeeping must not crash
    assert db.scalar(select(func.count()).select_from(Scan).where(Scan.source_uid == "UIDY")) == 1


def test_real_concurrent_inserts_from_two_threads(tmp_path):
    """Two separate connections insert the same UID at the same moment: exactly one wins."""
    engine = create_engine(f"sqlite:///{tmp_path / 'race.db'}", connect_args={"timeout": 15})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier, results = threading.Barrier(2), []

    def attempt():
        with factory() as session:
            barrier.wait()
            try:
                create_scan(session, b"Subject: a\r\n\r\nx", "forward", "eml", source_uid="RACE")
                results.append("won")
            except DuplicateScan:
                results.append("lost")

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert sorted(results) == ["lost", "won"]
    with factory() as session:
        assert count(session, Scan) == 1 and count(session, Job) == 1
    engine.dispose()
