"""FTP drop-folder server (pyftpdlib). Run:  python -m ftp.server

Protocol facts worth knowing for the viva: FTP uses TWO TCP connections. The control connection (here port 2121) carries
commands (USER, PASS, PASV, STOR, QUIT) in clear text; every file transfer opens a separate data connection, in passive
mode to a port the server announces in its reply to PASV (here 30000-30009).

SECURITY DESIGN (plain FTP has no encryption, and TLS support in pyftpdlib needs pyOpenSSL, which is outside this project's
library list, so risk is reduced instead):
  * binds to 127.0.0.1 by default; to use it from another machine put it behind a VPN or an SSH tunnel;
  * one account per ADMIN with its own random password (not the web password), stored only as a bcrypt hash;
  * upload-only permissions (cd, list, store): no download, delete, rename or mkdir; each account is jailed in its own folder;
  * only .eml files, <= FTP_MAX_FILE_MB (the limit is enforced WHILE the upload runs), 200 files/hour, 5 connections per IP;
  * passwords are never logged.
"""
import logging
from pathlib import Path

from pyftpdlib.authorizers import AuthenticationFailed, DummyAuthorizer
from pyftpdlib.handlers import DTPHandler, FTPHandler
from pyftpdlib.servers import ThreadedFTPServer
from sqlalchemy import select

from app.config import settings
from app.services.ftp_accounts import authenticate, drop_root, home_for
from db.models import FtpAccount, User
from db.session import SessionLocal
from ftp.ingest import ingest_file

log = logging.getLogger("scamshield.ftp")


class DbAuthorizer(DummyAuthorizer):
    """Logins are checked against the ftp_accounts table on EVERY login, so a rotated or disabled password works at once."""

    def validate_authentication(self, username, password, handler):
        with SessionLocal() as db:
            found = authenticate(db, username, password)
            if found is None:
                raise AuthenticationFailed("Authentication failed.")
            home = home_for(found[0])
        if not self.has_user(username):
            self.add_user(username, "unused", str(home), perm="elw")  # e = cd, l = list, w = store. Nothing else.


class LimitedDTPHandler(DTPHandler):
    """Data-connection handler that aborts an upload as soon as it exceeds the size limit (not after it finished).

    Note: pyftpdlib binds `handle_read_event = handle_read` for speed, and the event loop calls handle_read_event, so
    overriding handle_read alone would never run. We override the name the loop actually calls."""

    def handle_read_event(self):
        super().handle_read_event()
        if self.receive and not self._closed and self.tot_bytes_received > settings.ftp_max_file_mb * 1024 * 1024:
            # Close the data connection NOW (the client stops sending) and tell it why. Because transfer_finished is still
            # False, pyftpdlib calls on_incomplete_file_received, which deletes the partial file.
            self._resp = (f"552 Upload aborted: larger than the {settings.ftp_max_file_mb} MB limit.", log.warning)
            self.close()


class DropHandler(FTPHandler):
    banner = "ScamShield FTP drop folder. Upload .eml files; results appear in the admin dashboard."
    authorizer = DbAuthorizer()
    dtp_handler = LimitedDTPHandler
    max_login_attempts = 3
    timeout = 120

    def on_file_received(self, file):
        with SessionLocal() as db:
            account = db.scalar(select(FtpAccount).where(FtpAccount.username == self.username))
            user = db.get(User, account.user_id) if account else None
            result = ingest_file(db, Path(file), user, account) if user else "rejected: unknown account"
        log.info("upload from %s: %s", self.username, result)

    def on_incomplete_file_received(self, file):
        Path(file).unlink(missing_ok=True)  # never keep half-uploaded files


def make_server(host: str | None = None, port: int | None = None) -> ThreadedFTPServer:
    class Handler(DropHandler):
        passive_ports = range(settings.ftp_passive_start, settings.ftp_passive_end + 1)
        masquerade_address = settings.ftp_masquerade_address or None
    server = ThreadedFTPServer((host or settings.ftp_host, settings.ftp_port if port is None else port), Handler)
    server.max_cons, server.max_cons_per_ip = 50, 5
    return server


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    drop_root().mkdir(parents=True, exist_ok=True)
    server = make_server()
    log.info("FTP drop server on %s:%s (passive ports %s-%s); folders under %s",
             settings.ftp_host, settings.ftp_port, settings.ftp_passive_start, settings.ftp_passive_end, drop_root())
    if settings.ftp_host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("FTP is listening beyond localhost: passwords travel in clear text. Use a VPN or SSH tunnel.")
    server.serve_forever()


if __name__ == "__main__":
    main()
