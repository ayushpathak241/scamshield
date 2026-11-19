"""Complaint helper: a copy-ready summary for cybercrime.gov.in and the 1930 helpline.

ScamShield NEVER submits anything. It prepares text the victim reviews and files themselves.
URLs, e-mail addresses and IPs are "defanged" (hxxp://evil[.]com) so pasting them into a form or chat
cannot create a clickable live link.
"""
import re
from datetime import UTC, datetime

from analysis import i18n

PORTAL = "https://cybercrime.gov.in"
HELPLINE = "1930"


def defang(value: str) -> str:
    value = re.sub(r"^http", "hxxp", value or "", flags=re.IGNORECASE)
    return value.replace(".", "[.]").replace("@", "[at]")


def _hop_times(headers: dict) -> tuple[str | None, str | None]:
    stamps = [h["timestamp"] for h in headers.get("hops", []) if h.get("timestamp")]
    return (stamps[0], stamps[-1]) if stamps else (None, None)


def build_complaint(checks: dict, lang: str = "en") -> dict:
    risk, meta, headers = checks["risk"], checks["meta"], checks["headers"]
    first_hop, last_hop = _hop_times(headers)
    sending_ip = (checks.get("auth") or {}).get("sending_ip")
    geo = next((h["geo"] for h in headers.get("hops", []) if h.get("ip") == headers.get("origin_ip") and h.get("geo")), None)
    links = [{"link": defang(lk["url"]), "final": defang((lk.get("trace") or {}).get("final_url") or ""),
              "server_ip": ((lk.get("trace") or {}).get("hops") or [{}])[-1].get("ip")}
             for lk in checks.get("links", []) if lk.get("flags") or (lk.get("trace") or {}).get("flags")
             or lk["host"] not in {d["domain"] for d in checks["domains"] if d["official"]}]
    suspicious_domains = [d["domain"] for d in checks["domains"] if d["flags"]]
    atts = [{"file": a["filename"], "sha256": a["sha256"]} for a in checks["mime"]["attachments"]]
    reasons = [r["text"]["en"] for r in risk["top_reasons"]]

    fields = {
        "incident_type": "Phishing / scam e-mail",
        "email_subject": meta["subject"], "from": defang(meta["from"]), "reply_to": defang(meta["reply_to"]),
        "return_path": defang(meta["return_path"]), "date_header": meta["date"], "message_id": defang(meta["message_id"]),
        "sending_ip": sending_ip, "origin_ip": headers.get("origin_ip"),
        "origin_location": f"{geo['city'] or ''} {geo['country'] or ''}".strip() if geo else None,
        "first_hop_time": first_hop, "last_hop_time": last_hop,
        "suspicious_domains": [defang(d) for d in suspicious_domains], "links": links, "attachments": atts,
        "verdict": risk["verdict"], "score": risk["score"], "reasons": reasons,
        "prepared_utc": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
    }
    lines = [
        "CYBER CRIME COMPLAINT SUMMARY (prepared by ScamShield; please check every detail before you submit)",
        f"Prepared (UTC): {fields['prepared_utc']}",
        "",
        f"Type of incident: {fields['incident_type']}",
        f"Automated assessment: {risk['verdict']} (risk score {risk['score']}/100)",
        "",
        "EMAIL DETAILS",
        f"  Subject: {fields['email_subject']}",
        f"  From: {fields['from']}",
        f"  Reply-To: {fields['reply_to'] or '-'}",
        f"  Return-Path: {fields['return_path'] or '-'}",
        f"  Date header: {fields['date_header']}",
        f"  Message-ID: {fields['message_id'] or '-'}",
        "",
        "NETWORK DETAILS",
        f"  Sending server IP: {fields['sending_ip'] or 'not available'}",
        f"  First public IP in the delivery path: {fields['origin_ip'] or 'not available'}"
        + (f" ({fields['origin_location']})" if fields["origin_location"] else ""),
        f"  First / last relay time: {first_hop or '-'} / {last_hop or '-'}",
        "",
        "SUSPICIOUS DOMAINS: " + (", ".join(fields["suspicious_domains"]) or "none identified"),
        "SUSPICIOUS LINKS (defanged, do not click):",
    ]
    lines += [f"  - {x['link']}" + (f" -> {x['final']}" if x["final"] and x["final"] != x["link"] else "")
              + (f" [server {x['server_ip']}]" if x["server_ip"] else "") for x in links] or ["  none"]
    lines += ["ATTACHMENTS (SHA-256):"] + ([f"  - {a['file']}  {a['sha256']}" for a in atts] or ["  none"])
    lines += ["", "WHY THIS WAS FLAGGED:"] + ([f"  {i}. {r}" for i, r in enumerate(reasons, 1)] or ["  no strong warning signs"])
    lines += ["", "DETAILS ONLY THE VICTIM CAN FILL IN",
              "  My name / contact: ________________", "  Date and time I received or opened it: ________________",
              "  Did I click a link, open a file or share details?  ________________",
              "  Amount lost (if any) and transaction IDs / UTR numbers: ________________",
              "  Bank / wallet used and account number (last 4 digits): ________________"]
    text = "\n".join(lines)
    return {"text": text, "fields": fields, "portal": PORTAL, "helpline": HELPLINE,
            "steps": i18n.UI[lang]["complaint_steps"], "auto_submitted": False}
