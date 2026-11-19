"""Safety-net sweeper for the FTP drop folders.

The FTP server ingests each upload the moment it finishes. This sweeper also looks at every admin's folder every 30 s,
so files that arrived while the server was restarting (or were copied into the folder by other means) are never lost.
Files modified in the last 5 seconds are skipped: they may still be uploading.
"""
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.services.ftp_accounts import home_for
from db.models import FtpAccount, User
from ftp.ingest import ingest_file

QUIET_SECONDS = 5


def sweep_once(db: Session) -> dict[str, int]:
    counts: dict[str, int] = {}
    for account in db.scalars(select(FtpAccount).where(FtpAccount.enabled.is_(True))):
        user = db.get(User, account.user_id)
        if user is None or not user.is_active or user.role != "admin":
            continue
        for path in sorted(home_for(account).iterdir()):
            if not path.is_file() or time.time() - path.stat().st_mtime < QUIET_SECONDS:
                continue
            result = ingest_file(db, path, user, account).split(":")[0]
            counts[result] = counts.get(result, 0) + 1
    return counts
