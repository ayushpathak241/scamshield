"""Webmail-style inbox: connect to a POP3 mailbox (TLS only), list recent mail, scan it, open it safely.

Safety:
  * The mailbox password lives ONLY in this process's memory (15 minutes, then forgotten); it is never logged or stored.
  * The server connects to a user-supplied host, so it is SSRF-guarded: the host must resolve to public addresses only,
    the port is fixed to 995 (POP3 over TLS, so the password is never sent in clear) and the connection is pinned to the
    validated IP.
  * "Open email" never renders raw HTML: it is sanitised with nh3 (scripts, styles, images, forms, iframes and link targets
    removed) and the browser shows it in a script-less `<iframe sandbox>`.
"""
import hashlib
import secrets
import threading
import time
from email import message_from_bytes, policy

import nh3
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from analysis import netsafe
from analysis.complaint import defang
from analysis.links import extract_links
from analysis.mime import attachments, bodies, parse_bytes
from app.security import rate_limit, require_user
from app.services.scans import DuplicateScan, create_scan
from db.models import Scan, User
from db.session import get_db
from protocols.pop3_raw import Pop3Client, Pop3Error

router = APIRouter(prefix="/api/inbox", tags=["inbox"], dependencies=[Depends(rate_limit("inbox", 90, 60))])
POP3S_PORT = 995
SESSION_SECONDS = 15 * 60
MAX_LIST, MAX_SCAN_BATCH, MAX_MESSAGE_BYTES = 30, 15, 5 * 1024 * 1024

SAFE_TAGS = {"p", "br", "div", "span", "b", "i", "u", "strong", "em", "ul", "ol", "li", "table", "thead", "tbody", "tr",
             "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "code", "hr", "a", "small", "sub", "sup"}
SAFE_ATTRS = {"td": {"colspan", "rowspan"}, "th": {"colspan", "rowspan"}}


def sanitize_html(html: str) -> str:
    """No scripts/styles/images/forms/frames; no attributes except table spans; links keep their text but lose their target."""
    return nh3.clean(html or "", tags=SAFE_TAGS, attributes=SAFE_ATTRS, url_schemes=set(), link_rel=None,
                     clean_content_tags={"script", "style"}, strip_comments=True)


class Mailbox:
    def __init__(self, user_id: int, host: str, ip: str, email: str, password: str, recent: bool):
        self.user_id, self.host, self.ip, self.email, self.password, self.recent = user_id, host, ip, email, password, recent
        self.expires = time.monotonic() + SESSION_SECONDS

    @property
    def login_name(self) -> str:
        return ("recent:" + self.email) if self.recent else self.email


class SessionStore:
    """In-memory only. Credentials are dropped on logout/expiry and are never written anywhere."""

    def __init__(self):
        self._data: dict[str, Mailbox] = {}
        self._lock = threading.Lock()

    def add(self, mailbox: Mailbox) -> str:
        token = secrets.token_urlsafe(24)
        with self._lock:
            self._purge()
            self._data[token] = mailbox
        return token

    def get(self, token: str, user_id: int) -> Mailbox:
        with self._lock:
            self._purge()
            box = self._data.get(token)
        if box is None or box.user_id != user_id:
            raise HTTPException(401, "Mailbox session expired. Connect again.")
        box.expires = time.monotonic() + SESSION_SECONDS
        return box

    def drop(self, token: str) -> None:
        with self._lock:
            self._data.pop(token, None)

    def _purge(self):
        now = time.monotonic()
        for token in [t for t, b in self._data.items() if b.expires < now]:
            del self._data[token]


SESSIONS = SessionStore()


def open_pop(box: Mailbox) -> Pop3Client:
    """Log in over POP3S using our own raw client. Replaced by a fake in tests."""
    client = Pop3Client(box.host, POP3S_PORT, timeout=20, connect_ip=box.ip)
    try:
        client.connect()
        client.user(box.login_name)
        client.pass_(box.password)
    except Pop3Error as exc:
        client.close()
        raise HTTPException(401, "The mailbox rejected the login (wrong address or app password, or POP is disabled).") from exc
    except OSError as exc:
        client.close()
        raise HTTPException(502, f"Could not reach the mail server ({type(exc).__name__}).") from exc
    return client


def uid_hash(box: Mailbox, uid: str) -> str:
    return hashlib.sha256(f"{box.user_id}|{box.host}|{box.email}|{uid}".encode()).hexdigest()[:40]  # per user: two users may scan the same mailbox


class ConnectIn(BaseModel):
    host: str = Field(min_length=3, max_length=255)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=200)
    recent: bool = True  # Gmail only: list the last 30 days even if a POP client already downloaded them


@router.post("/connect", dependencies=[Depends(rate_limit("inbox-connect", 6, 60))])
def connect(body: ConnectIn, user: User = Depends(require_user)):
    host = body.host.strip().lower()
    try:
        ip = netsafe.resolve_public(host)[0]
    except netsafe.SsrfBlocked as exc:
        raise HTTPException(422, "That server address is not allowed.") from exc
    except netsafe.NetError as exc:
        raise HTTPException(422, "That server name could not be found.") from exc
    box = Mailbox(user.id, host, ip, body.email.strip(), "".join(body.password.split()), body.recent and host.endswith("gmail.com"))
    client = open_pop(box)
    try:
        count, _ = client.stat()
        tls = client.tls_info()
        client.quit()
    finally:
        client.close()
    return {"token": SESSIONS.add(box), "message_count": count, "tls": tls, "expires_in": SESSION_SECONDS}


@router.delete("/session")
def disconnect(token: str = Query(...), user: User = Depends(require_user)):
    SESSIONS.get(token, user.id)
    SESSIONS.drop(token)
    return {"ok": True}


def _headers(raw: bytes):
    return message_from_bytes(raw, policy=policy.default)


@router.get("/messages")
def list_messages(token: str, limit: int = Query(20, ge=1, le=MAX_LIST), db: Session = Depends(get_db),
                  user: User = Depends(require_user)):
    box = SESSIONS.get(token, user.id)
    client = open_pop(box)
    try:
        uids = dict(client.uidl())
        newest = sorted(uids, reverse=True)[:limit]
        rows = []
        for number in newest:
            head = _headers(client.top(number, 0))
            rows.append({"uid": uids[number], "number": number, "from": str(head["From"] or "")[:200],
                         "subject": str(head["Subject"] or "(no subject)")[:200], "date": str(head["Date"] or "")[:60]})
        client.quit()
    finally:
        client.close()
    hashes = {uid_hash(box, r["uid"]): r for r in rows}
    scans = db.scalars(select(Scan).where(Scan.user_id == user.id, Scan.source == "inbox", Scan.source_uid.in_(list(hashes)))
                       .order_by(Scan.id)).all()
    for r in rows:
        r.update(scan_id=None, status="not_scanned", verdict=None, score=None)
    for scan in scans:  # newest scan wins
        r = hashes[scan.source_uid]
        r.update(scan_id=scan.public_id, status=scan.status, verdict=scan.verdict, score=scan.score)
    return {"messages": rows, "total": len(uids)}


class ScanIn(BaseModel):
    token: str
    uids: list[str] = Field(min_length=1, max_length=MAX_SCAN_BATCH)


@router.post("/scan", status_code=202, dependencies=[Depends(rate_limit("inbox-scan", 10, 60))])
def scan_messages(body: ScanIn, db: Session = Depends(get_db), user: User = Depends(require_user)):
    box = SESSIONS.get(body.token, user.id)
    client = open_pop(box)
    queued = []
    try:
        numbers = {uid: n for n, uid in client.uidl()}
        sizes = dict(client.list_messages())
        for uid in dict.fromkeys(body.uids):
            if uid not in numbers or sizes.get(numbers[uid], 0) > MAX_MESSAGE_BYTES:
                continue
            existing = db.scalar(select(Scan).where(Scan.user_id == user.id, Scan.source == "inbox",
                                                    Scan.source_uid == uid_hash(box, uid), Scan.status != "failed"))
            if existing:
                queued.append({"uid": uid, "id": existing.public_id})
                continue
            raw = client.retr(numbers[uid])
            try:
                scan = create_scan(db, raw, "inbox", "eml", user, source_uid=uid_hash(box, uid))
            except DuplicateScan:  # a double-click raced us: report the scan that won
                scan = db.scalar(select(Scan).where(Scan.source == "inbox", Scan.source_uid == uid_hash(box, uid)))
            queued.append({"uid": uid, "id": scan.public_id})
        client.quit()
    finally:
        client.close()
    return {"queued": queued}


@router.get("/message")
def open_message(token: str, uid: str, user: User = Depends(require_user)):
    """Everything the page needs to show one mail without ever running it."""
    box = SESSIONS.get(token, user.id)
    client = open_pop(box)
    try:
        numbers = {u: n for n, u in client.uidl()}
        if uid not in numbers:
            raise HTTPException(404, "Message not found in the mailbox.")
        if dict(client.list_messages()).get(numbers[uid], 0) > MAX_MESSAGE_BYTES:
            raise HTTPException(413, "This message is too large to preview.")
        raw = client.retr(numbers[uid])
        client.quit()
    finally:
        client.close()
    msg = parse_bytes(raw)
    parts = bodies(msg)
    return {"subject": str(msg["Subject"] or "(no subject)"), "from": str(msg["From"] or ""), "to": str(msg["To"] or ""),
            "date": str(msg["Date"] or ""), "text": parts["text"][:20000], "html": sanitize_html(parts["html"])[:200000],
            "attachments": [{k: a[k] for k in ("filename", "declared_type", "real_type", "size", "sha256", "flags")}
                            for a in attachments(msg)],
            "links": [defang(lk["url"]) for lk in extract_links(parts["text"], parts["html"])[:25]]}
