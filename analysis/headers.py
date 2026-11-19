"""Email header trace: Received chain, IP classification, geolocation, domain mismatches.

Layers: SMTP (application) delivers mail by store-and-forward: each server adds a
`Received:` header, so the chain is visible message switching. IP classification
and geolocation work at the network layer (IPv4/IPv6, private vs public).
"""
import ipaddress
import re
from datetime import datetime
from email.utils import parseaddr, parsedate_to_datetime
from functools import lru_cache
from pathlib import Path

import geoip2.database
import geoip2.errors

from analysis.util import base_domain
from app.config import settings

_BRACKET_IP = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_PAREN_IP = re.compile(r"\((?:[^()]*\s)?((?:\d{1,3}\.){3}\d{1,3})\)")
_FROM = re.compile(r"\bfrom\s+(\S+)", re.IGNORECASE)
_BY = re.compile(r"\bby\s+(\S+)", re.IGNORECASE)

# Address blocks reserved for private use (RFC 1918, RFC 4193, RFC 6598).
PRIVATE_RANGES = [
    (ipaddress.ip_network("10.0.0.0/8"), "RFC1918 private"),
    (ipaddress.ip_network("172.16.0.0/12"), "RFC1918 private"),
    (ipaddress.ip_network("192.168.0.0/16"), "RFC1918 private"),
    (ipaddress.ip_network("fc00::/7"), "IPv6 unique-local"),
    (ipaddress.ip_network("100.64.0.0/10"), "carrier-grade NAT"),
]


def classify_ip(ip: str) -> dict:
    addr = ipaddress.ip_address(ip)
    scope, note = "reserved", "reserved/documentation range"
    if addr.is_loopback:
        scope, note = "loopback", "loopback"
    elif addr.is_link_local:
        scope, note = "link-local", "link-local"
    elif addr.is_global:
        scope, note = "public", "publicly routable"
    else:
        for net, name in PRIVATE_RANGES:
            if addr in net:
                scope, note = "private", f"{name} ({net})"
                break
    prefix = 24 if addr.version == 4 else 64
    return {
        "ip": str(addr),
        "version": addr.version,
        "scope": scope,
        "note": note,
        "block": str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False)),  # typical subnet
    }


@lru_cache(maxsize=1)
def _geo_reader():
    path = Path(settings.geolite2_db_path)
    return geoip2.database.Reader(str(path)) if path.exists() else None


def geolocate(ip: str) -> dict | None:
    reader = _geo_reader()
    if reader is None:
        return None
    try:
        c = reader.city(ip)
    except (geoip2.errors.AddressNotFoundError, ValueError):
        return None
    return {"country": c.country.name, "city": c.city.name,
            "lat": c.location.latitude, "lon": c.location.longitude}


def _valid_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _extract_ip(from_clause: str) -> str | None:
    """Prefer the IP the *receiving* server recorded (inside parentheses) over the
    sender's self-declared HELO name in brackets, which can be forged."""
    parens = " ".join(re.findall(r"\(([^)]*)\)", from_clause))
    for pool in (parens, from_clause):
        for m in _BRACKET_IP.finditer(pool):
            if ip := _valid_ip(m.group(1)):
                return ip
    m = _PAREN_IP.search(from_clause)
    return _valid_ip(m.group(1)) if m else None


def parse_received(msg, geo: bool = True) -> list[dict]:
    """Return hops oldest-first, with the delay between consecutive hops."""
    hops, stamps = [], []
    for raw in msg.get_all("Received") or []:
        text = " ".join(str(raw).split())  # unfold header whitespace
        head, _, date_part = text.rpartition(";")
        if not head:
            head, date_part = text, ""
        try:
            ts: datetime | None = parsedate_to_datetime(date_part.strip())
        except (TypeError, ValueError):
            ts = None
        by_pos = _BY.search(head)
        from_clause = head[: by_pos.start()] if by_pos else head
        from_m = _FROM.search(from_clause)
        ip = _extract_ip(from_clause)
        hops.append({
            "from_host": from_m.group(1) if from_m else None,
            "by_host": by_pos.group(1) if by_pos else None,
            "ip": ip,
            "ip_info": classify_ip(ip) if ip else None,
            "geo": geolocate(ip) if (ip and geo and classify_ip(ip)["scope"] == "public") else None,
            "timestamp": ts.isoformat() if ts else None,
        })
        stamps.append(ts)
    hops.reverse()  # headers are newest-first; we show the journey in time order
    stamps.reverse()
    prev = None
    for i, (hop, ts) in enumerate(zip(hops, stamps, strict=True)):
        hop["index"] = i + 1
        hop["delay_seconds"] = int((ts - prev).total_seconds()) if ts and prev else None
        if ts:
            prev = ts
    return hops


def _domain_of(value) -> str | None:
    _, addr = parseaddr(str(value or ""))
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else None


def check_mismatches(msg) -> list[dict]:
    """Compare From / Return-Path / Reply-To / Message-ID domains."""
    from_d = _domain_of(msg["From"])
    findings = []
    if not from_d:
        return [{"code": "no_from_domain", "severity": "medium",
                 "detail": "The From header has no valid domain."}]
    checks = [
        ("return_path_mismatch", "low", "Return-Path", _domain_of(msg["Return-Path"])),
        ("reply_to_mismatch", "medium", "Reply-To", _domain_of(msg["Reply-To"])),
        ("message_id_mismatch", "low", "Message-ID", _domain_of(msg["Message-ID"])),
    ]
    for code, sev, label, dom in checks:
        if dom and base_domain(dom) != base_domain(from_d):
            findings.append({"code": code, "severity": sev,
                             "detail": f"{label} domain ({dom}) differs from From domain ({from_d}).",
                             "domain": dom, "from_domain": from_d})
    return findings


def analyze_headers(msg, geo: bool = True) -> dict:
    hops = parse_received(msg, geo=geo)
    public = [h for h in hops if h["ip_info"] and h["ip_info"]["scope"] == "public"]
    stamps = [h["timestamp"] for h in hops if h["timestamp"]]
    total = None
    if len(stamps) >= 2:
        total = int((datetime.fromisoformat(stamps[-1]) - datetime.fromisoformat(stamps[0])).total_seconds())
    return {
        "hops": hops,
        "origin_ip": public[0]["ip"] if public else None,
        "total_delay_seconds": total,
        "mismatches": check_mismatches(msg),
        "headers_limited": len(hops) == 0,  # e.g. a normal forward lost the original headers
    }
