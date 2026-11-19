"""Per-admin FTP accounts. The FTP password is random, shown ONCE when created, and stored only as a bcrypt hash."""
import secrets
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.security import hash_password, verify_password
from db.models import FtpAccount, User, utcnow


def drop_root() -> Path:
    return Path(settings.ftp_drop_dir).resolve()


def home_for(account: FtpAccount) -> Path:
    home = drop_root() / f"admin{account.user_id}"
    (home / "processed").mkdir(parents=True, exist_ok=True)
    return home


def create_or_rotate(db: Session, user: User) -> tuple[FtpAccount, str]:
    """Create the account or replace its password (the old one stops working at once). Admins only."""
    if user.role != "admin":
        raise PermissionError("only administrators get an FTP account")
    password = secrets.token_urlsafe(14)
    account = db.scalar(select(FtpAccount).where(FtpAccount.user_id == user.id))
    if account is None:
        account = FtpAccount(user_id=user.id, username=f"admin{user.id}", password_hash=hash_password(password))
        db.add(account)
    else:
        account.password_hash, account.enabled = hash_password(password), True
    db.commit()
    home_for(account)
    return account, password


def authenticate(db: Session, username: str, password: str) -> tuple[FtpAccount, User] | None:
    """Check an FTP login. Unknown user and wrong password take the same time (bcrypt always runs)."""
    account = db.scalar(select(FtpAccount).where(FtpAccount.username == username))
    ok = verify_password(password, account.password_hash if account else None)
    if not (account and ok and account.enabled):
        return None
    user = db.get(User, account.user_id)
    if user is None or not user.is_active or user.role != "admin":
        return None
    account.last_login_at = utcnow()
    db.commit()
    return account, user
