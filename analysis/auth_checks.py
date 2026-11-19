"""Sender authentication: SPF, DKIM, DMARC, MX, reverse DNS (PTR), Authentication-Results.

Layer: application (SMTP/DNS). All of these are DNS lookups: the sender's domain
publishes who may send for it (SPF, TXT), its public signing key (DKIM, TXT at
<selector>._domainkey.<domain>), and what to do on failure (DMARC, TXT at _dmarc.<domain>).

DKIM key lookups and DMARC/MX/PTR use our own resolver (analysis/dns_raw.py).
SPF evaluation uses the `pyspf` library (it performs its own DNS queries).
A failing check never raises: it returns result "error"/"temperror" with a detail.
"""
import ipaddress
import re
from email.utils import parseaddr

import dkim
import spf

from analysis import dns_raw
from analysis.dns_raw import DnsError
from analysis.util import base_domain


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def pick_sending_hop(hops: list[dict]) -> dict | None:
    """The hop where the message entered the recipient's mail system from outside:
    the LAST public IP in the (oldest-first) chain. Later hops are internal relays."""
    public = [h for h in hops if h.get("ip_info") and h["ip_info"]["scope"] == "public"]
    return public[-1] if public else None


def _addr_domain(value) -> str | None:
    _, addr = parseaddr(str(value or ""))
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else None


def aligned(domain_a: str, domain_b: str, mode: str) -> bool:
    """DMARC alignment: 's' strict = exact match; 'r' relaxed = same organisational domain."""
    a, b = domain_a.lower(), domain_b.lower()
    return a == b if mode == "s" else base_domain(a) == base_domain(b)


# --------------------------------------------------------------------------
# SPF
# --------------------------------------------------------------------------
def check_spf(ip: str, mail_from: str, helo: str) -> dict:
    try:
        result, explanation = spf.check2(ip, mail_from, helo)  # check2 returns a 2-tuple
    except Exception as exc:  # noqa: BLE001 - third-party lib can raise many error types
        return {"result": "temperror", "detail": f"SPF evaluation failed: {exc}"}
    return {"result": result, "detail": explanation, "ip": ip, "domain": mail_from.rsplit("@", 1)[-1]}


# --------------------------------------------------------------------------
# DKIM
# --------------------------------------------------------------------------
def _dkim_dns(name: bytes, timeout: int = 5):
    """DNS hook for dkimpy: fetch the key record with OUR resolver."""
    try:
        records = dns_raw.txt_records(name.decode("ascii").rstrip("."))
    except (DnsError, UnicodeDecodeError):
        return None
    return records[0].encode() if records else None


def check_dkim(msg, raw: bytes) -> dict:
    headers = msg.get_all("DKIM-Signature") or []
    if not headers:
        return {"result": "none", "signatures": [], "detail": "No DKIM-Signature header."}
    signatures = []
    verifier = dkim.DKIM(raw)
    for index, header in enumerate(headers):
        domain = (re.search(r"\bd=([^;\s]+)", str(header)) or [None, None])[1]
        selector = (re.search(r"\bs=([^;\s]+)", str(header)) or [None, None])[1]
        try:
            ok = verifier.verify(idx=index, dnsfunc=_dkim_dns)
            outcome, detail = ("pass" if ok else "fail"), ""
        except dkim.DKIMException as exc:
            outcome, detail = "fail", str(exc)
        except Exception as exc:  # noqa: BLE001 - malformed signatures can raise anything
            outcome, detail = "error", str(exc)
        signatures.append({"domain": domain, "selector": selector, "result": outcome, "detail": detail})
    overall = "pass" if any(s["result"] == "pass" for s in signatures) else "fail"
    return {"result": overall, "signatures": signatures}


# --------------------------------------------------------------------------
# DMARC (own parser)
# --------------------------------------------------------------------------
def parse_dmarc(text: str) -> dict:
    tags = {}
    for part in text.split(";"):
        key, _, value = part.strip().partition("=")
        if key:
            tags[key.strip().lower()] = value.strip()
    return tags


def _find_dmarc_record(domain: str) -> tuple[str | None, str | None]:
    """Look at _dmarc.<domain>; if absent, fall back to the organisational domain (RFC 7489)."""
    candidates = [domain]
    if base_domain(domain) != domain:
        candidates.append(base_domain(domain))
    for candidate in candidates:
        for txt in dns_raw.txt_records(f"_dmarc.{candidate}"):
            if txt.lower().startswith("v=dmarc1"):
                return txt, candidate
    return None, None


def check_dmarc(from_domain: str, spf_result: dict, dkim_result: dict) -> dict:
    try:
        record, found_at = _find_dmarc_record(from_domain)
    except DnsError as exc:
        return {"result": "temperror", "detail": f"DMARC lookup failed: {exc}"}
    if record is None:
        return {"result": "none", "policy": None, "detail": f"No DMARC record for {from_domain}."}
    tags = parse_dmarc(record)
    policy = tags.get("p", "none").lower()
    if found_at != from_domain and "sp" in tags:
        policy = tags["sp"].lower()  # subdomain policy applies
    aspf, adkim = tags.get("aspf", "r").lower(), tags.get("adkim", "r").lower()
    spf_aligned = spf_result.get("result") == "pass" and aligned(spf_result.get("domain", ""), from_domain, aspf)
    dkim_aligned = any(
        s["result"] == "pass" and s["domain"] and aligned(s["domain"], from_domain, adkim)
        for s in dkim_result.get("signatures", [])
    )
    return {
        "result": "pass" if (spf_aligned or dkim_aligned) else "fail",
        "policy": policy, "record": record, "found_at": f"_dmarc.{found_at}",
        "spf_aligned": spf_aligned, "dkim_aligned": dkim_aligned,
        "aspf": aspf, "adkim": adkim, "rua": tags.get("rua"), "pct": tags.get("pct", "100"),
    }


# --------------------------------------------------------------------------
# MX and reverse DNS
# --------------------------------------------------------------------------
def check_mx(domain: str) -> dict:
    try:
        mx = dns_raw.mx_records(domain)
        if mx:
            return {"has_mx": True, "mx": [{"preference": p, "host": h} for p, h in mx]}
        # RFC 5321: with no MX, a mail server may use the domain's A/AAAA record instead
        has_addr = bool(dns_raw.a_records(domain) or dns_raw.aaaa_records(domain))
        return {"has_mx": False, "implicit_mx_via_address": has_addr, "mx": []}
    except DnsError as exc:
        return {"has_mx": None, "error": str(exc)}


def check_ptr(ip: str) -> dict:
    """Reverse DNS plus forward-confirmed reverse DNS (FCrDNS): the PTR name must
    resolve back to the same IP, otherwise the PTR could be faked by the IP's owner."""
    target = str(ipaddress.ip_address(ip))
    try:
        names = dns_raw.ptr_records(target)
        confirmed = []
        for name in names:
            addrs = dns_raw.a_records(name) + dns_raw.aaaa_records(name)
            if target in {str(ipaddress.ip_address(a)) for a in addrs}:
                confirmed.append(name)
    except DnsError as exc:
        return {"ip": target, "ptr": [], "forward_confirmed": None, "error": str(exc)}
    return {"ip": target, "ptr": names, "forward_confirmed": bool(confirmed), "confirmed_names": confirmed}


# --------------------------------------------------------------------------
# Authentication-Results (what the receiving server concluded)
# --------------------------------------------------------------------------
def parse_authentication_results(msg) -> dict:
    header = msg.get("Authentication-Results")
    if not header:
        return {}
    text = " ".join(str(header).split())
    found: dict[str, list[str]] = {}
    for mech, value in re.findall(r"\b(spf|dkim|dmarc)=(\w+)", text, re.IGNORECASE):
        found.setdefault(mech.lower(), []).append(value.lower())
    return {m: ("pass" if "pass" in v else v[0]) for m, v in found.items()}


def compare_with_server(ours: dict, theirs: dict) -> list[dict]:
    rows = []
    for mech in ("spf", "dkim", "dmarc"):
        if mech in theirs:
            rows.append({"check": mech, "ours": ours.get(mech), "server": theirs[mech],
                         "agree": ours.get(mech) == theirs[mech]})
    return rows


# --------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------
def run_auth_checks(msg, raw: bytes, hops: list[dict]) -> dict:
    from_domain = _addr_domain(msg["From"])
    hop = pick_sending_hop(hops)
    ip = hop["ip"] if hop else None
    helo = (hop or {}).get("from_host") or "unknown"
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    # RFC 5321: with no Return-Path the envelope sender is postmaster@<helo>; if the HELO is unknown, use the From domain
    fallback_domain = helo if helo != "unknown" else (from_domain or "invalid")
    mail_from = return_path if "@" in return_path else f"postmaster@{fallback_domain}"

    out: dict = {"from_domain": from_domain, "sending_ip": ip, "helo": helo, "mail_from": mail_from}
    out["spf"] = (check_spf(ip, mail_from, helo) if ip
                  else {"result": "none", "detail": "No public sending IP found (headers limited)."})
    out["dkim"] = check_dkim(msg, raw)
    out["dmarc"] = (check_dmarc(from_domain, out["spf"], out["dkim"]) if from_domain
                    else {"result": "none", "detail": "No From domain."})
    out["mx"] = check_mx(from_domain) if from_domain else {"has_mx": None}
    out["ptr"] = check_ptr(ip) if ip else {"ptr": [], "forward_confirmed": None}
    server = parse_authentication_results(msg)
    ours = {"spf": out["spf"]["result"], "dkim": out["dkim"]["result"], "dmarc": out["dmarc"]["result"]}
    out["server_results"] = server
    out["comparison"] = compare_with_server(ours, server)
    return out
