"""Database tables (SQLAlchemy 2.x). SQLite for dev/tests, MySQL 8 in Docker.

Privacy rule: there is NO column for POP3 passwords anywhere. Raw email text is
kept only in scans.raw_email and must be purged after 30 days (worker job).
"""
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint
from sqlalchemy.dialects.mysql import LONGBLOB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Naive UTC: DB DATETIME columns carry no timezone, so every comparison uses naive UTC too."""
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(10), default="user")  # user | admin
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Scan(Base):
    __tablename__ = "scans"
    # The database itself guarantees that one e-mail/file is processed only once per source, even if two workers race
    # (NULL source_uid, i.e. pasted/uploaded scans, is exempt: NULLs are never equal in a unique index).
    __table_args__ = (UniqueConstraint("source", "source_uid", name="uq_scan_source_uid"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(24), unique=True, index=True)  # unguessable; the link capability
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    source: Mapped[str] = mapped_column(String(10))  # forward|inbox|paste|upload|ftp
    input_type: Mapped[str] = mapped_column(String(10), default="eml", server_default="eml")  # eml|text|link|headers
    status: Mapped[str] = mapped_column(String(10), default="queued", index=True)  # queued|running|done|failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sender: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_uid: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)  # POP3 UIDL: never process a mail twice
    submitter_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)  # hashed forwarder address, for rate limits
    replied_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    origin: Mapped[str | None] = mapped_column(String(255), nullable=True)  # e.g. the file name of an FTP drop
    verdict: Mapped[str | None] = mapped_column(String(12), nullable=True)  # Safe|Suspicious|Scam
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 0-100
    raw_email: Mapped[bytes | None] = mapped_column(
        LargeBinary().with_variant(LONGBLOB(), "mysql"), nullable=True)  # raw bytes; purged after 30 days
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    results: Mapped[list["ScanResult"]] = relationship(back_populates="scan")


class ScanResult(Base):
    """One row per analysis check; raw output kept as JSON."""
    __tablename__ = "scan_results"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    check_name: Mapped[str] = mapped_column(String(40))
    data: Mapped[dict] = mapped_column(JSON)
    scan: Mapped[Scan] = relationship(back_populates="results")


class Job(Base):
    """Work queue polled by the worker process (no external queue)."""
    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(30))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(10), default="queued", index=True)  # queued|running|done|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3, server_default="3")
    run_after: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)  # retry back-off
    locked_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class IOC(Base):
    """Indicators of compromise seen in scans (domain, url, ip, hash)."""
    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_ioc_kind_value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(10), index=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    seen_count: Mapped[int] = mapped_column(Integer, default=1)


class FeedCache(Base):
    __tablename__ = "feed_cache"
    id: Mapped[int] = mapped_column(primary_key=True)
    feed: Mapped[str] = mapped_column(String(30), index=True)  # urlhaus|openphish
    entry: Mapped[str] = mapped_column(String(512), index=True)  # normalised URL, no scheme
    host: Mapped[str] = mapped_column(String(255), index=True, default="", server_default="")
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    action: Mapped[str] = mapped_column(String(60))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)  # never secrets
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class FtpAccount(Base):
    """One FTP login per admin. Its password is separate from the web password (FTP sends it in clear text) and the
    account can only upload .eml files into its own drop folder."""
    __tablename__ = "ftp_accounts"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), unique=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_upload_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
