"""Authentication, authorisation and rate limiting.

* Passwords: bcrypt (salted, slow on purpose). Only the hash is stored.
* Sessions: a signed JWT (HS256) with the user id, role and expiry. It is accepted from an
  `Authorization: Bearer` header (API clients, Postman) or from an httpOnly cookie (the web pages).
* Cookie sessions are protected against CSRF: SameSite=Lax plus a required custom header
  (`X-Requested-With: ScamShield`) on every non-GET request, which a forged cross-site form cannot set.
* Rate limiting: in-memory sliding window per client IP (single-process; fine for this project).
"""
import logging
import re
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import settings
from db.models import AuditLog, User
from db.session import get_db

log = logging.getLogger("scamshield.security")
COOKIE_NAME = "access_token"
CSRF_HEADER, CSRF_VALUE = "x-requested-with", "ScamShield"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
_DUMMY_HASH = bcrypt.hashpw(b"timing-equaliser", bcrypt.gensalt(rounds=12))

if settings.jwt_secret == "dev-only-change-me":
    log.warning("JWT_SECRET is the development default; set a real one in .env")


# --- passwords -------------------------------------------------------------------------------------------
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, hashed: str | None) -> bool:
    """Always spends one bcrypt check, even for unknown users, so response time does not reveal
    which e-mail addresses are registered."""
    try:
        ok = bcrypt.checkpw(password.encode(), (hashed.encode() if hashed else _DUMMY_HASH))
    except ValueError:
        return False
    return ok and hashed is not None


def password_problem(password: str) -> str | None:
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if len(password.encode()) > 72:
        return "Password is too long (bcrypt limit: 72 bytes)."
    return None


# --- tokens ----------------------------------------------------------------------------------------------
def create_token(user: User) -> str:
    now = datetime.now(UTC)
    claims = {"sub": str(user.id), "role": user.role, "iat": now, "exp": now + timedelta(hours=settings.token_hours)}
    return jwt.encode(claims, settings.jwt_secret, algorithm="HS256")


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError:
        return None


def audit(db: Session, user_id: int | None, action: str, detail: str | None = None) -> None:
    """Never put secrets (passwords, tokens) in `detail`."""
    db.add(AuditLog(user_id=user_id, action=action, detail=(detail or "")[:500]))
    db.commit()


# --- current user ----------------------------------------------------------------------------------------
def current_user_optional(request: Request, db: Session = Depends(get_db)) -> User | None:
    header = request.headers.get("authorization", "")
    cookie = request.cookies.get(COOKIE_NAME)
    token, via_cookie = (header[7:], False) if header.lower().startswith("bearer ") else (cookie, True)
    if not token:
        return None
    claims = decode_token(token)
    if not claims:
        return None
    if via_cookie and request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        raise HTTPException(403, "Missing X-Requested-With header (CSRF protection).")
    user = db.get(User, int(claims["sub"]))
    return user if user and user.is_active else None


def require_user(user: User | None = Depends(current_user_optional)) -> User:
    if user is None:
        raise HTTPException(401, "Login required.", headers={"WWW-Authenticate": "Bearer"})
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Administrator access required.")
    return user


# --- rate limiting ---------------------------------------------------------------------------------------
class RateLimiter:
    def __init__(self):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window: float) -> float:
        """Record a hit. Returns 0 if allowed, else the seconds to wait."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window:
                hits.popleft()
            if len(hits) >= limit:
                return max(1.0, window - (now - hits[0]))
            hits.append(now)
            return 0.0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def rate_limit(name: str, limit: int, window: float):
    """FastAPI dependency factory: `Depends(rate_limit('login', 10, 60))` = 10 requests/minute per IP."""
    def dependency(request: Request) -> None:
        wait = limiter.check(f"{name}:{client_ip(request)}", limit, window)
        if wait:
            raise HTTPException(429, "Too many requests. Please slow down.", headers={"Retry-After": str(int(wait) + 1)})
    return dependency
