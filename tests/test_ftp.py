"""FTP drop folder: account service, ingest rules, a real ftplib client against a real pyftpdlib server, sweeper, admin API."""
import contextlib
import ftplib
import os
import threading
import time
from io import BytesIO
from pathlib import Path

import pytest
from sqlalchemy import select

from app.config import settings
from app.services import ftp_accounts
from db.models import FtpAccount, Scan
from ftp import server as ftp_server
from ftp.ingest import ingest_file
from worker import ftp_watcher, handlers
from worker.main import tick

PHISH = (Path(__file__).parent / "fixtures" / "sample_phish_bank.eml").read_bytes().split(b"--OUTER\nContent-Type: application/pdf")[0] + b"--OUTER--\n"


@pytest.fixture(autouse=True)
def drop_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ftp_drop_dir", str(tmp_path / "drop"))
    monkeypatch.setattr(settings, "ftp_offline", True)
    monkeypatch.setattr(settings, "scan_offline", True)
    monkeypatch.setattr(settings, "ftp_max_file_mb", 10)
    monkeypatch.setattr(settings, "ftp_per_hour", 200)
    monkeypatch.setattr(handlers.threat_feeds, "refresh_if_stale", lambda s: [])
    return tmp_path / "drop"


@pytest.fixture
def admin(db, make_user):
    user = make_user("boss@example.com", role="admin")
    account, password = ftp_accounts.create_or_rotate(db, user)
    return user, account, password


@pytest.fixture
def ftp(session_factory, admin, monkeypatch):
    monkeypatch.setattr(ftp_server, "SessionLocal", session_factory)
    ftp_server.DropHandler.authorizer = ftp_server.DbAuthorizer()          # fresh user table for every test
    monkeypatch.setattr(ftp_server.DropHandler, "auth_failed_timeout", 0)  # production delays failed logins; tests need not wait
    monkeypatch.setattr(settings, "ftp_passive_start", 30100)
    monkeypatch.setattr(settings, "ftp_passive_end", 30140)
    server = ftp_server.make_server("127.0.0.1", 0)
    def serve():
        with contextlib.suppress(OSError):                                    # the test closed the server under the event loop
            server.serve_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield server.address[1]
    server.close_all()
    thread.join(timeout=10)  # the IOLoop is shared: let this one stop before the next test starts its server


def connect(port, user="admin1", password=None):
    client = ftplib.FTP()
    client.connect("127.0.0.1", port, timeout=10)
    client.login(user, password)
    return client


def upload(client, name, data):
    client.storbinary(f"STOR {name}", BytesIO(data))


def wait_for(db, predicate, seconds=6):
    deadline = time.time() + seconds
    while time.time() < deadline:
        db.expire_all()
        if (value := predicate()):
            return value
        time.sleep(0.1)
    return None


# ---------------- account service ---------------------------------------------------------------------------------------
def test_account_password_is_shown_once_hashed_and_rotation_invalidates_the_old_one(db, make_user):
    boss = make_user("boss@example.com", role="admin")
    account, first = ftp_accounts.create_or_rotate(db, boss)
    assert account.username == f"admin{boss.id}" and len(first) >= 16 and first not in account.password_hash
    assert ftp_accounts.authenticate(db, account.username, first) is not None
    assert ftp_accounts.authenticate(db, account.username, "wrong") is None and ftp_accounts.authenticate(db, "nobody", first) is None
    _, second = ftp_accounts.create_or_rotate(db, boss)
    assert second != first and ftp_accounts.authenticate(db, account.username, first) is None
    account.enabled = False
    db.commit()
    assert ftp_accounts.authenticate(db, account.username, second) is None          # disabled


def test_only_active_admins_get_ftp_accounts(db, make_user):
    with pytest.raises(PermissionError):
        ftp_accounts.create_or_rotate(db, make_user("plain@example.com"))
    boss = make_user("boss@example.com", role="admin")
    account, password = ftp_accounts.create_or_rotate(db, boss)
    boss.role = "user"                                                              # demoted after the account was made
    db.commit()
    assert ftp_accounts.authenticate(db, account.username, password) is None


# ---------------- ingest rules ---------------------------------------------------------------------------------------------
def make_file(db, admin, name, data):
    home = ftp_accounts.home_for(admin[1])
    path = home / name
    path.write_bytes(data)
    return path, home


def test_ingest_accepts_an_eml_and_archives_it(db, admin):
    path, home = make_file(db, admin, "Scam One.eml", PHISH)
    assert ingest_file(db, path, admin[0], admin[1]) == "queued"
    scan = db.scalar(select(Scan))
    assert scan.source == "ftp" and scan.user_id == admin[0].id and scan.origin == "Scam One.eml" and scan.status == "queued"
    assert scan.source_uid.startswith("ftp:") and not path.exists()
    assert list((home / "processed").rglob("*Scam_One.eml")) and admin[1].last_upload_at is not None


@pytest.mark.parametrize("name,data,reason", [
    ("virus.exe", b"MZ" + bytes(100), "only .eml"), ("empty.eml", b"", "size"), ("notmail.eml", b"just some text\n" * 20, "does not look like an e-mail")])
def test_ingest_rejects_and_deletes_bad_files(db, admin, name, data, reason):
    path, _ = make_file(db, admin, name, data)
    assert reason in ingest_file(db, path, admin[0])
    assert not path.exists() and db.scalar(select(Scan)) is None


def test_ingest_size_limit_symlinks_duplicates_and_hourly_limit(db, admin, monkeypatch):
    monkeypatch.setattr(settings, "ftp_max_file_mb", 1)
    big, _ = make_file(db, admin, "big.eml", b"Subject: x\r\n\r\n" + b"a" * (2 * 1024 * 1024))
    assert "size must be" in ingest_file(db, big, admin[0]) and not big.exists()
    home = ftp_accounts.home_for(admin[1])
    target = home.parent / "secret.eml"
    target.write_bytes(PHISH)
    link = home / "link.eml"
    link.symlink_to(target)
    assert ingest_file(db, link, admin[0]).startswith("rejected: not a regular file") and target.exists()   # never followed
    one, _ = make_file(db, admin, "a.eml", PHISH)
    assert ingest_file(db, one, admin[0]) == "queued"
    again, _ = make_file(db, admin, "same-content.eml", PHISH)
    assert ingest_file(db, again, admin[0]) == "duplicate" and db.query(Scan).count() == 1
    monkeypatch.setattr(settings, "ftp_per_hour", 1)
    other, _ = make_file(db, admin, "b.eml", PHISH.replace(b"URGENT", b"SECOND"))
    assert ingest_file(db, other, admin[0]).startswith("deferred") and other.exists()                        # kept for the sweeper
    assert ingest_file(db, home / "vanished.eml", admin[0]) == "gone"


# ---------------- real FTP: ftplib client <-> pyftpdlib server -------------------------------------------------------------
def test_upload_via_ftp_is_scanned_and_shows_in_the_admin_dashboard(ftp, db, admin, client, login):
    user, account, password = admin
    c = connect(ftp, account.username, password)
    upload(c, "bank-scam.eml", PHISH)
    c.quit()
    scan = wait_for(db, lambda: db.scalar(select(Scan).where(Scan.source == "ftp")))
    assert scan and scan.user_id == user.id and scan.origin == "bank-scam.eml"
    for _ in range(10):
        if tick(db, "t") is None:
            break
    db.refresh(scan)
    assert scan.status == "done" and scan.verdict == "Scam"
    headers = login("boss@example.com")
    out = client.get("/api/admin/ftp", headers=headers).json()
    assert out["account"]["username"] == account.username and out["account"]["last_upload_at"] and out["account"]["last_login_at"]
    assert out["items"][0]["file"] == "bank-scam.eml" and out["items"][0]["verdict"] == "Scam" and out["by_verdict"] == {"Scam": 1}
    assert out["items"][0]["id"] == scan.public_id
    assert client.get(f"/api/scans/{scan.public_id}", headers=headers).status_code == 200           # the admin can open the report


def test_wrong_credentials_are_refused(ftp, admin):
    _, account, password = admin
    for user, pw in ((account.username, "wrong-password"), ("nobody", password), (account.username, "")):
        client = ftplib.FTP()
        client.connect("127.0.0.1", ftp, timeout=10)
        with pytest.raises(ftplib.error_perm, match="530"):
            client.login(user, pw)
        client.close()


def test_password_never_appears_in_server_logs(ftp, admin, caplog):
    caplog.set_level("DEBUG")
    _, account, password = admin
    connect(ftp, account.username, password).quit()
    assert password not in caplog.text


def test_account_is_upload_only_and_jailed(ftp, admin, drop_dir):
    _, account, password = admin
    secret = drop_dir / "other-admin.eml"
    secret.parent.mkdir(parents=True, exist_ok=True)
    secret.write_bytes(PHISH)
    c = connect(ftp, account.username, password)
    upload(c, "mine.eml", b"Subject: hi\r\n\r\nx")                                              # wait: stays until ingested
    for command in ("RETR processed/x", "DELE mine.eml", "MKD sub", "RNFR mine.eml", "SITE CHMOD 777 mine.eml", "RMD processed"):
        with pytest.raises(ftplib.error_perm):
            c.sendcmd(command)
    c.cwd("/")
    c.cwd("..")                                                                                  # cannot climb out of the jail
    assert c.pwd() == "/"
    assert "other-admin.eml" not in " ".join(c.nlst())
    with pytest.raises(ftplib.error_perm):
        c.retrbinary("RETR ../other-admin.eml", lambda b: None)
    c.quit()


def test_non_eml_upload_is_deleted_and_not_scanned(ftp, db, admin):
    _, account, password = admin
    c = connect(ftp, account.username, password)
    upload(c, "payload.exe", b"MZ" + bytes(200))
    c.quit()
    time.sleep(0.6)
    assert db.scalar(select(Scan)) is None
    assert not (ftp_accounts.home_for(account) / "payload.exe").exists()


def test_oversized_upload_is_aborted_while_uploading(ftp, db, admin, monkeypatch):
    monkeypatch.setattr(settings, "ftp_max_file_mb", 1)
    _, account, password = admin
    c = connect(ftp, account.username, password)
    with pytest.raises((ftplib.error_temp, ftplib.error_perm, ConnectionError, OSError, EOFError)):
        upload(c, "huge.eml", b"Subject: x\r\n\r\n" + b"a" * (6 * 1024 * 1024))
    c.close()
    time.sleep(0.6)
    assert db.scalar(select(Scan)) is None
    assert not (ftp_accounts.home_for(account) / "huge.eml").exists()                            # the partial file was removed


def test_disabled_or_rotated_account_stops_working_at_once(ftp, db, admin):
    user, account, password = admin
    connect(ftp, account.username, password).quit()
    ftp_accounts.create_or_rotate(db, user)                                                      # rotate: old password is dead
    client = ftplib.FTP()
    client.connect("127.0.0.1", ftp, timeout=10)
    with pytest.raises(ftplib.error_perm, match="530"):
        client.login(account.username, password)
    client.close()


def test_server_configuration_is_safe_by_default(monkeypatch):
    server = ftp_server.make_server("127.0.0.1", 0)
    handler = server.handler
    assert handler.max_login_attempts == 3 and handler.dtp_handler is ftp_server.LimitedDTPHandler
    assert handler.passive_ports == range(settings.ftp_passive_start, settings.ftp_passive_end + 1)
    assert server.max_cons_per_ip == 5 and settings.ftp_host == "127.0.0.1"
    server.close_all()


# ---------------- worker sweeper -------------------------------------------------------------------------------------------
def test_sweeper_ingests_old_files_but_skips_ones_still_being_written(db, admin):
    _, account, _ = admin
    home = ftp_accounts.home_for(account)
    (home / "fresh.eml").write_bytes(PHISH)
    old = home / "old.eml"
    old.write_bytes(PHISH.replace(b"URGENT", b"OLDER"))
    past = time.time() - 60
    os.utime(old, (past, past))
    assert ftp_watcher.sweep_once(db) == {"queued": 1}
    assert (home / "fresh.eml").exists() and not old.exists()                                    # fresh one may still be uploading
    assert db.query(Scan).count() == 1
    account.enabled = False
    db.commit()
    os.utime(home / "fresh.eml", (past, past))
    assert ftp_watcher.sweep_once(db) == {}                                                      # disabled accounts are not swept


# ---------------- admin API ------------------------------------------------------------------------------------------------
def test_ftp_admin_api_access_control_and_secrecy(client, db, make_user, login):
    make_user("user@example.com")
    boss = make_user("boss@example.com", role="admin")
    assert client.get("/api/admin/ftp").status_code == 401
    assert client.get("/api/admin/ftp", headers=login("user@example.com")).status_code == 403
    assert client.post("/api/admin/ftp/account", headers=login("user@example.com")).status_code == 403
    headers = login("boss@example.com")
    assert client.get("/api/admin/ftp", headers=headers).json()["account"] is None
    created = client.post("/api/admin/ftp/account", headers=headers).json()
    assert created["username"] == f"admin{boss.id}" and len(created["password"]) >= 16 and created["port"] == settings.ftp_port
    shown = client.get("/api/admin/ftp", headers=headers)
    assert created["password"] not in shown.text and "password_hash" not in shown.text
    rotated = client.post("/api/admin/ftp/account", headers=headers).json()
    assert rotated["password"] != created["password"]
    assert client.delete("/api/admin/ftp/account", headers=headers).json() == {"ok": True}
    assert db.scalar(select(FtpAccount)).enabled is False


def test_admin_ftp_view_is_per_admin_unless_all_is_requested(client, db, make_user, login):
    one, two = make_user("one@example.com", role="admin"), make_user("two@example.com", role="admin")
    from app.services.scans import create_scan
    create_scan(db, PHISH, "ftp", "eml", one, source_uid="ftp:a", origin="one.eml")
    create_scan(db, PHISH, "ftp", "eml", two, source_uid="ftp:b", origin="two.eml")
    mine = client.get("/api/admin/ftp", headers=login("one@example.com")).json()["items"]
    everyone = client.get("/api/admin/ftp?all=true", headers=login("one@example.com")).json()["items"]
    assert [i["file"] for i in mine] == ["one.eml"] and {i["file"] for i in everyone} == {"one.eml", "two.eml"}
