"""Domain age via RDAP (Registration Data Access Protocol, RFC 7480-7483).

Layer: application. RDAP is the JSON-over-HTTPS successor of WHOIS (which uses plain TCP
port 43). IANA publishes a "bootstrap" file mapping each TLD to the registry's RDAP server;
we cache it for 24 h, then ask that registry about the domain. Free, no key.

Scammers register throw-away domains days before an attack, so a domain younger than
30 days is a strong risk signal.
"""
import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import idna

from analysis.util import base_domain

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
CACHE_FILE = Path(__file__).resolve().parent.parent / "data" / "rdap_dns.json"
CACHE_SECONDS = 24 * 3600
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def _flag(code, severity, detail, **extra):
    return {"code": code, "severity": severity, "detail": detail, **extra}


def _load_bootstrap(client: httpx.Client) -> dict[str, str]:
    try:
        if CACHE_FILE.exists() and time.time() - CACHE_FILE.stat().st_mtime < CACHE_SECONDS:
            data = json.loads(CACHE_FILE.read_text())
        else:
            data = client.get(BOOTSTRAP_URL).raise_for_status().json()
            CACHE_FILE.parent.mkdir(exist_ok=True)
            CACHE_FILE.write_text(json.dumps(data))
    except (httpx.HTTPError, OSError, ValueError):
        if CACHE_FILE.exists():  # stale cache is better than nothing
            data = json.loads(CACHE_FILE.read_text())
        else:
            return {}
    return {tld: urls[0] for tlds, urls in data.get("services", []) for tld in tlds}


def _parse_date(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _registrar(data: dict) -> str | None:
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for item in (entity.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    return item[3]
    return None


def lookup_domain(domain: str, client: httpx.Client | None = None) -> dict:
    """Never raises: failures return {'available': False, 'reason': ...} (lower confidence)."""
    try:
        name = idna.encode(base_domain(domain.lower().strip("."))).decode("ascii")
    except idna.IDNAError:
        return {"domain": domain, "available": False, "reason": "invalid domain", "flags": []}
    if not _DOMAIN_RE.match(name):  # also prevents path tricks in the RDAP URL
        return {"domain": domain, "available": False, "reason": "invalid domain", "flags": []}

    own = client is None
    client = client or httpx.Client(timeout=6.0, follow_redirects=True, headers={"Accept": "application/rdap+json"})
    try:
        service = _load_bootstrap(client).get(name.rsplit(".", 1)[-1])
        if not service:
            return {"domain": name, "available": False, "reason": "no RDAP server for this TLD", "flags": []}
        resp = client.get(f"{service.rstrip('/')}/domain/{name}")
        if resp.status_code == 404:
            return {"domain": name, "available": True, "registered": False,
                    "flags": [_flag("domain_not_registered", "low", f"{name} is not registered (link may be dead).")]}
        if resp.status_code != 200:
            return {"domain": name, "available": False, "reason": f"RDAP HTTP {resp.status_code}", "flags": []}
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        return {"domain": name, "available": False, "reason": type(exc).__name__, "flags": []}
    finally:
        if own:
            client.close()

    events = {e.get("eventAction"): _parse_date(e.get("eventDate")) for e in data.get("events", [])}
    created, expires = events.get("registration"), events.get("expiration")
    age = (datetime.now(UTC) - created).days if created else None
    out = {"domain": name, "available": True, "registered": True, "registrar": _registrar(data),
           "created": created.isoformat() if created else None,
           "expires": expires.isoformat() if expires else None,
           "last_changed": (events.get("last changed").isoformat() if events.get("last changed") else None),
           "age_days": age, "status": data.get("status", []), "flags": []}
    if age is None:
        out["flags"].append(_flag("age_unknown", "low", "Registry did not publish a registration date."))
    elif age < 7:
        out["flags"].append(_flag("domain_very_new", "high", f"{name} was registered only {age} day(s) ago.", days=age))
    elif age < 30:
        out["flags"].append(_flag("domain_new", "medium", f"{name} was registered {age} days ago (under 30).", days=age))
    elif age < 90:
        out["flags"].append(_flag("domain_recent", "low", f"{name} was registered {age} days ago (under 90).", days=age))
    return out
