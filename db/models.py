"""Database tables (SQLAlchemy 2.x). SQLite for dev/tests, MySQL 8 in Docker.

Privacy rule: there is NO column for POP3 passwords anywhere. Raw email text is
kept only in scans.raw_email and must be purged after 30 days (worker job).
"""
from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(10), default="user")  # user | admin
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    source: Mapped[str] = mapped_column(String(10))  # forward|inbox|paste|upload|ftp
    verdict: Mapped[str | None] = mapped_column(String(12), nullable=True)  # Safe|Suspicious|Scam
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 0-100
    raw_email: Mapped[str | None] = mapped_column(Text, nullable=True)  # purge after 30 days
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
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class IOC(Base):
    """Indicators of compromise seen in scans (domain, url, ip, hash)."""
    __tablename__ = "iocs"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(10), index=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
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
