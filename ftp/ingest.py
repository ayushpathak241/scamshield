"""Turn a file in an admin's FTP drop folder into a queued scan (shared by the FTP server and the worker's sweeper).

The file name and content come from whoever holds the FTP password, so everything is checked: extension, size, rate,
duplicates, 'does this look like an e-mail'. Rejected files are DELETED, accepted ones are moved to processed/.
Nothing is ever opened or executed; the bytes are only parsed by the analysis pipeline in the worker.
"""
import contextlib
import hashlib
import re
import shutil
from datetime import timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.services.scans import DuplicateScan, create_scan
from db.models import FtpAccount, Scan, User, utcnow

_HEADER_LINE = re.compile(rb"^[!-9;-~]+:", re.MULTILINE)  # "Name: value" with a valid header-name character set
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def _discard(path: Path) -> None:
    path.unlink(missing_ok=True)


def _archive(path: Path, home: Path, tag: str) -> None:
    folder = home / "processed" / utcnow().strftime("%Y%m%d")
    folder.mkdir(parents=True, exist_ok=True)
    shutil.move(str(path), folder / f"{tag}_{SAFE_NAME.sub('_', path.name)[:80]}")


def ingest_file(db: Session, path: Path, user: User, account: FtpAccount | None = None) -> str:
    """Returns 'queued', 'duplicate', 'deferred: ...', 'gone' or 'rejected: <reason>'."""
    home = path.parent
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return "gone"                                     # the other path (server hook vs sweeper) got there first
    if path.is_symlink() or not path.is_file():
        return "rejected: not a regular file"
    if path.suffix.lower() != ".eml":
        _discard(path)
        return "rejected: only .eml files are accepted"
    if size == 0 or size > settings.ftp_max_file_mb * 1024 * 1024:
        _discard(path)
        return f"rejected: size must be 1 byte to {settings.ftp_max_file_mb} MB"
    last_hour = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.user_id == user.id, Scan.source == "ftp", Scan.created_at >= utcnow() - timedelta(hours=1)))
    if last_hour >= settings.ftp_per_hour:
        return "deferred: hourly limit reached"            # file stays; the sweeper tries again later
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return "gone"
    if not _HEADER_LINE.search(raw[:4096]):
        _discard(path)
        return "rejected: does not look like an e-mail"
    uid = f"ftp:{user.id}:{hashlib.sha256(raw).hexdigest()[:32]}"  # per admin: two admins may drop the same file
    if db.scalar(select(Scan.id).where(Scan.user_id == user.id, Scan.source_uid == uid)):
        _archive(path, home, "duplicate")
        return "duplicate"
    try:
        scan = create_scan(db, raw, "ftp", "eml", user, source_uid=uid, origin=path.name[:255],
                           extra_payload={"offline": settings.ftp_offline})
    except DuplicateScan:  # the server hook and the sweeper raced on the same file
        with contextlib.suppress(FileNotFoundError):
            _archive(path, home, "duplicate")
        return "duplicate"
    if account is not None:
        account.last_upload_at = utcnow()
        db.commit()
    with contextlib.suppress(FileNotFoundError):
        _archive(path, home, str(scan.id))
    return "queued"
