"""Threat intelligence: OpenPhish + URLhaus feeds (cached locally) and Google Safe Browsing.

Layer: application (HTTPS). Feeds are bulk lists of known-bad URLs; we download them on a
schedule into the `feed_cache` table and look URLs up locally, so a scan does not depend on
(or hammer) the feed servers. Safe Browsing is asked live, with its answers cached for the
duration Google specifies.

Free-use terms checked 19 Nov 2026 (also in docs/COSTS.md):
  * OpenPhish community feed: non-commercial use only; updated every 12 h.
  * URLhaus (abuse.ch): free Auth-Key required; fair use; do not fetch more than every 5 min.
  * Google Safe Browsing: free for non-commercial use; warnings only for current matches.
"""
import csv
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

import httpx
from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session

from analysis.lookalike import BRANDS
from analysis.util import base_domain
from app.config import settings
from db.models import FeedCache

OPENPHISH_URL = "https://openphish.com/feed.txt"  # redirects to the public GitHub feed
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
MAX_FEED_BYTES = 30 * 1024 * 1024
REFRESH_HOURS = {"openphish": 12, "urlhaus": 1}
# Shared hosting: one bad page must not condemn the whole host, so only exact-URL matches count.
SHARED_HOSTS = {
    "github.io", "blogspot.com", "weebly.com", "wixsite.com", "pages.dev", "netlify.app", "vercel.app",
    "web.app", "firebaseapp.com", "herokuapp.com", "000webhostapp.com", "glitch.me", "workers.dev",
    "google.com", "dropbox.com", "amazonaws.com", "azurewebsites.net", "onrender.com", "wordpress.com",
    "cloudfront.net", "ipfs.io", "forms.gle", "r2.dev", "trycloudflare.com", "bit.ly",
    # code / file / paste / chat hosts: in the real URLhaus feed ~98% of entries are on github.com
    # and raw.githubusercontent.com, so host-level matching there would flag half the internet.
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "sourceforge.net",
    "discord.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me", "mega.nz", "mediafire.com",
    "live.com", "1drv.ms", "sharepoint.com", "microsoft.com", "pastebin.com", "paste.ee", "archive.org",
    "ngrok.io", "ngrok-free.app", "dropboxusercontent.com", "box.com", "wetransfer.com",
    "notion.site", "canva.com", "typeform.com", "bitly.com", "tinyurl.com",
}
_SB_CACHE: dict[str, tuple[float, list[str]]] = {}


def normalize_url(url: str) -> tuple[str, str]:
    """Return (key, host). Key ignores scheme, fragment and trailing slash."""
    p = urlparse(url.strip())
    host = (p.hostname or "").lower()
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    path = p.path.rstrip("/") or "/"
    return f"{host}{port}{path}" + (f"?{p.query}" if p.query else ""), host


# --------------------------------------------------------------------------
# Downloading + cache
# --------------------------------------------------------------------------
def _download(url: str, client: httpx.Client | None, headers: dict | None = None, deadline: float = 180.0) -> str:
    own = client is None
    client = client or httpx.Client(timeout=30.0, follow_redirects=True)
    started, size, chunks = time.monotonic(), 0, []
    try:
        with client.stream("GET", url, headers=headers or {}) as r:
            r.raise_for_status()
            for chunk in r.iter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size > MAX_FEED_BYTES:
                    raise ValueError("feed larger than 30 MB, refusing")
                if time.monotonic() - started > deadline:
                    raise TimeoutError("feed download took longer than the time limit")
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        if own:
            client.close()


def _replace_feed(session: Session, feed: str, urls: list[str]) -> int:
    rows, seen, now = [], set(), datetime.now(UTC)
    for u in urls:
        key, host = normalize_url(u)
        if host and len(key) <= 512 and key not in seen:
            seen.add(key)
            rows.append({"feed": feed, "entry": key, "host": host[:255], "fetched_at": now})
    session.execute(delete(FeedCache).where(FeedCache.feed == feed))
    for i in range(0, len(rows), 5000):
        session.execute(insert(FeedCache), rows[i:i + 5000])
    session.commit()
    return len(rows)


def parse_openphish(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip().lower().startswith("http")]


def parse_urlhaus_csv(text: str) -> list[str]:
    """Accepts both layouts: header in a '# id,dateadded,url,...' comment line, or a normal header row."""
    header, lines = None, []
    for ln in text.splitlines():
        if ln.startswith("#"):
            cols = [c.strip().strip('"') for c in ln.lstrip("# ").split(",")]
            if "url" in [c.lower() for c in cols]:
                header = cols
        elif ln.strip():
            lines.append(ln)
    rows = list(csv.reader(lines))
    if header is None and rows and "url" in [c.lower() for c in rows[0]]:
        header, rows = rows[0], rows[1:]
    idx = [c.lower() for c in header].index("url") if header else 2  # legacy layout: 3rd column
    return [r[idx] for r in rows if len(r) > idx and r[idx].lower().startswith("http")]


def refresh_openphish(session: Session, client: httpx.Client | None = None) -> dict:
    count = _replace_feed(session, "openphish", parse_openphish(_download(OPENPHISH_URL, client)))
    return {"feed": "openphish", "entries": count}


def refresh_urlhaus(session: Session, client: httpx.Client | None = None, key: str | None = None) -> dict:
    key = key or settings.abusech_auth_key
    if not key:
        return {"feed": "urlhaus", "entries": 0, "skipped": "no ABUSECH_AUTH_KEY in .env"}
    try:
        text = _download(URLHAUS_URL.format(key=key), client)
    except httpx.HTTPStatusError as exc:  # message would contain the key in the URL: report status only
        return {"feed": "urlhaus", "entries": 0, "error": f"HTTP {exc.response.status_code}"}
    return {"feed": "urlhaus", "entries": _replace_feed(session, "urlhaus", parse_urlhaus_csv(text))}


def feed_status(session: Session) -> dict:
    rows = session.execute(select(FeedCache.feed, func.count(), func.max(FeedCache.fetched_at))
                           .group_by(FeedCache.feed)).all()
    return {feed: {"entries": n, "fetched_at": t.isoformat() if t else None} for feed, n, t in rows}


def refresh_if_stale(session: Session, client: httpx.Client | None = None) -> list[dict]:
    """Called by the worker on a schedule; only downloads feeds older than their refresh interval."""
    status, results = feed_status(session), []
    for feed, hours in REFRESH_HOURS.items():
        fetched = status.get(feed, {}).get("fetched_at")
        if fetched and datetime.fromisoformat(fetched).replace(tzinfo=UTC) > datetime.now(UTC) - timedelta(hours=hours):
            continue
        try:
            results.append((refresh_openphish if feed == "openphish" else refresh_urlhaus)(session, client))
        except (httpx.HTTPError, ValueError) as exc:
            results.append({"feed": feed, "entries": 0, "error": type(exc).__name__})
    return results


# --------------------------------------------------------------------------
# Lookups
# --------------------------------------------------------------------------
def lookup_url(session: Session, url: str) -> dict:
    key, host = normalize_url(url)
    matches = [{"feed": f, "match": "url", "entry": e} for f, e in session.execute(
        select(FeedCache.feed, FeedCache.entry).where(FeedCache.entry == key)).all()]
    official = any(host == b or host.endswith("." + b) for b in BRANDS)
    if host and not official and base_domain(host) not in SHARED_HOSTS and host not in SHARED_HOSTS:
        matches += [{"feed": f, "match": "host", "entry": e} for f, e in session.execute(
            select(FeedCache.feed, FeedCache.entry).where(FeedCache.host == host, FeedCache.entry != key).limit(3)).all()]
    flags, seen_codes = [], set()
    for m in matches:
        if m["match"] == "url":
            code, sev = f"listed_{m['feed']}", "high"
            detail = f"This exact URL is on the {m['feed']} blocklist of known malicious links."
        else:
            code, sev = f"host_listed_{m['feed']}", "medium"
            detail = f"Other URLs on {host} are on the {m['feed']} blocklist."
        if code not in seen_codes:  # one flag per feed and match type, however many rows matched
            seen_codes.add(code)
            flags.append({"code": code, "severity": sev, "detail": detail})
    return {"url": url, "listed": bool(matches), "matches": matches, "flags": flags}


def check_safe_browsing(urls: list[str], api_key: str | None = None, client: httpx.Client | None = None) -> dict:
    """Google Safe Browsing Lookup API v4. Never raises; returns available=False on any problem."""
    key = api_key or settings.safe_browsing_api_key
    if not key:
        return {"available": False, "reason": "no SAFE_BROWSING_API_KEY", "results": {}}
    now, results, todo = time.time(), {}, []
    for u in urls[:500]:
        cached = _SB_CACHE.get(u)
        if cached and cached[0] > now:
            results[u] = cached[1]
        else:
            todo.append(u)
    if todo:
        body = {"client": {"clientId": "scamshield-student", "clientVersion": "1.0"},
                "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                               "POTENTIALLY_HARMFUL_APPLICATION"],
                               "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                               "threatEntries": [{"url": u} for u in todo]}}
        own = client is None
        client = client or httpx.Client(timeout=8.0)
        try:
            # key goes in a header, not the URL, so it can never leak into logs or error messages
            r = client.post(SAFE_BROWSING_URL, json=body, headers={"x-goog-api-key": key})
            if r.status_code != 200:
                return {"available": False, "reason": f"HTTP {r.status_code}", "results": results}
            data = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            return {"available": False, "reason": type(exc).__name__, "results": results}
        finally:
            if own:
                client.close()
        found: dict[str, list[str]] = {u: [] for u in todo}
        ttl = 300
        for m in data.get("matches", []):
            found.setdefault(m["threat"]["url"], []).append(m["threatType"])
            ttl = min(ttl, int(str(m.get("cacheDuration", "300s")).rstrip("s").split(".")[0] or 300))
        for u, types in found.items():
            _SB_CACHE[u] = (now + (ttl if types else 300), types)  # respect Google's cacheDuration
            results[u] = types
    flags = [{"code": "safe_browsing_" + t.lower(), "severity": "high",
              "detail": f"Google Safe Browsing flags {u} as {t.replace('_', ' ').lower()}."}
             for u, types in results.items() for t in types]
    return {"available": True, "results": results, "flags": flags}
