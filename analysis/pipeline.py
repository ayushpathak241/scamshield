"""End-to-end analysis of one email: runs every check, then the risk engine.

Order: parse -> headers/MIME/links (local, instant) -> network checks in parallel (SPF/DKIM/DMARC/MX/PTR,
sender domain age, redirect trace + TLS + ping/ports + domain age for the most suspicious links) ->
threat feeds + Safe Browsing -> ML -> risk score.

`offline=True` skips every live network check (used for tests, demos without internet, and bulk FTP
scans of saved files). A failing check never aborts the scan: it is recorded and lowers confidence.
"""
import email
import logging
from concurrent.futures import ThreadPoolExecutor
from email.utils import parseaddr

from analysis import threat_feeds
from analysis.auth_checks import run_auth_checks
from analysis.headers import analyze_headers
from analysis.links import analyze_link, extract_links, trace_redirects
from analysis.lookalike import analyze_domain
from analysis.mime import (
    attachments,
    bodies,
    find_embedded_rfc822,
    mime_tree,
    parse_bytes,
)
from analysis.network import analyze_network
from analysis.rdap import lookup_domain
from analysis.risk import assess
from analysis.tls_cert import inspect_tls
from analysis.util import base_domain
from ml.predict import predict_text, predict_url
from ml.text_prep import email_to_text

log = logging.getLogger("scamshield.pipeline")
MAX_STATIC_LINKS = 25
TASK_TIMEOUT = 90  # seconds to wait for any one network task


def extract_forwarded(raw: bytes) -> tuple[bytes, bool]:
    """Forward-to-check: if `raw` carries a message/rfc822 attachment ('forward as attachment'), return the
    inner message bytes and True. Parsed with the faithful compat32 policy so headers stay close to the
    original (DKIM is sensitive to re-serialisation). Otherwise return the input unchanged and False."""
    outer = email.message_from_bytes(raw)
    for part in outer.walk():
        if part.get_content_type() == "message/rfc822" and part.is_multipart():
            return part.get_payload(0).as_bytes(), True
    inner = find_embedded_rfc822(parse_bytes(raw))
    if inner is not None:
        return inner.as_bytes(), True
    return raw, False


def _domain(value) -> str | None:
    addr = parseaddr(str(value or ""))[1]
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else None


def _deep_link(link: dict) -> dict:
    """Live inspection of one link: redirect trace, TLS certificate, ping/ports, domain age."""
    out = {"trace": trace_redirects(link["url"])}
    last = out["trace"]["hops"][-1] if out["trace"]["hops"] else {}
    host, ip = last.get("host") or link["host"], last.get("ip")
    if host and ip and not last.get("blocked"):
        if last["url"].startswith("https://"):
            out["tls"] = inspect_tls(host, connect_ip=ip)
        out["network"] = analyze_network(host, ip=ip, do_trace=False)  # traceroute adds ~20 s; shown in the Network tab on demand
    if host:
        out["rdap"] = lookup_domain(host)
    return out


def _safe(fn, *args, default=None):
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - one failing check must never abort the whole scan
        log.warning("check %s failed: %s", getattr(fn, "__name__", fn), type(exc).__name__)
        return default if default is not None else {"error": type(exc).__name__}


def analyze_email(raw: bytes, offline: bool = False, deep_links: int = 3, session=None, headerless: bool = False) -> dict:
    """`headerless=True`: the input was a pasted link/text, so a missing sender is expected, not suspicious."""
    msg = parse_bytes(raw)
    headers = analyze_headers(msg)
    if headerless:
        headers["mismatches"] = [m for m in headers["mismatches"] if m["code"] != "no_from_domain"]
        headers["headers_limited"] = True
    parts = bodies(msg)
    meta = {"subject": str(msg["Subject"] or ""), "from": str(msg["From"] or ""), "date": str(msg["Date"] or ""),
            "message_id": str(msg["Message-ID"] or ""), "reply_to": str(msg["Reply-To"] or ""),
            "return_path": str(msg["Return-Path"] or ""), "size": len(raw)}

    links = [analyze_link(lk) for lk in extract_links(parts["text"], parts["html"])[:MAX_STATIC_LINKS]]
    sources = [("from", _domain(msg["From"])), ("reply_to", _domain(msg["Reply-To"])),
               ("return_path", _domain(msg["Return-Path"]))] + [("link", lk["host"]) for lk in links]
    domains, seen = [], set()
    for source, domain in sources:
        if domain and domain not in seen:
            seen.add(domain)
            domains.append({**analyze_domain(domain), "source": source})
    official_hosts = {d["domain"] for d in domains if d["official"]}

    for lk in links:
        lk["ml"] = _safe(predict_url, lk["url"], default={"available": False})
    checks: dict = {"offline": offline, "meta": meta, "headers": headers,
                    "mime": {"tree": mime_tree(msg), "attachments": attachments(msg)},
                    "domains": domains, "links": links, "feeds_empty": False}
    text = email_to_text(msg)
    checks["ml"] = {"text": _safe(predict_text, text, default={"available": False})}
    from_domain = _domain(msg["From"])

    if not offline:
        # pick the links worth a live look: flagged ones first; skip official hosts with no flags
        candidates = sorted((lk for lk in links if lk["flags"] or lk["host"] not in official_hosts),
                            key=lambda lk: -len(lk["flags"]))[:deep_links]
        with ThreadPoolExecutor(max_workers=6) as pool:
            f_auth = None if headerless else pool.submit(_safe, run_auth_checks, msg, raw, headers["hops"])
            f_rdap = (pool.submit(_safe, lookup_domain, from_domain)
                      if from_domain and from_domain not in official_hosts else None)
            f_links = [(lk, pool.submit(_safe, _deep_link, lk)) for lk in candidates]
            checks["auth"] = f_auth.result(timeout=TASK_TIMEOUT) if f_auth else {}  # no sender/signature to check
            checks["sender_rdap"] = f_rdap.result(timeout=TASK_TIMEOUT) if f_rdap else None
            for lk, fut in f_links:
                lk.update(fut.result(timeout=TASK_TIMEOUT))
        if session is not None:
            checks["feeds_empty"] = not threat_feeds.feed_status(session)
            for lk in links:
                lk["feeds"] = threat_feeds.lookup_url(session, lk["url"])
                final = (lk.get("trace") or {}).get("final_url")
                if final and final != lk["url"]:
                    extra = threat_feeds.lookup_url(session, final)
                    lk["feeds"]["flags"] += [f for f in extra["flags"] if f not in lk["feeds"]["flags"]]
        urls = [lk["url"] for lk in links] + [f for lk in links if (f := (lk.get("trace") or {}).get("final_url"))]
        if urls:
            checks["safe_browsing"] = _safe(threat_feeds.check_safe_browsing, list(dict.fromkeys(urls)),
                                            default={"available": False, "results": {}})
    else:
        checks["auth"], checks["sender_rdap"] = {}, None
        if from_domain:
            checks["auth"] = {"from_domain": from_domain}

    checks["risk"] = assess(checks)
    checks["base_domain"] = base_domain(from_domain) if from_domain else None
    return checks
