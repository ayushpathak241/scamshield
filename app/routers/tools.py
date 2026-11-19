"""Learning tools and small public helpers: DNS packet inspector, TCP port check, POP3 lab, on-demand traceroute."""
import re
import ssl
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid

import dns.exception
import dns.resolver
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from analysis import dns_raw, netsafe
from analysis.network import analyze_network, check_port
from app.config import settings
from app.security import EMAIL_RE, rate_limit, require_user
from db.models import User
from protocols.pop3_raw import Pop3Client, Pop3Error
from protocols.smtp_raw import Smtp, SmtpError

router = APIRouter(prefix="/api", tags=["tools"])
DNS_SERVERS = {"8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"}  # well-known public resolvers only
DNS_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,253}$")
LAB_PORTS = {21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS (TCP)", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
             465: "SMTPS", 587: "SMTP submission", 993: "IMAPS", 995: "POP3S"}


@router.get("/public-config")
def public_config():
    return {"forward_address": settings.gmail_address or None}


class DnsIn(BaseModel):
    name: str = Field(max_length=253)
    qtype: str = "A"
    server: str = "8.8.8.8"
    tcp: bool = False
    crosscheck: bool = True  # also ask the well-known dnspython library and compare the answers


def _norm(text: str) -> str:
    return text.strip().rstrip(".").lower()


def _theirs(rdata) -> str:
    """One dnspython record in the same normalised form we use for our own records."""
    if hasattr(rdata, "exchange"):
        return _norm(f"{rdata.preference} {rdata.exchange}")
    if hasattr(rdata, "strings"):
        return b"".join(rdata.strings).decode("utf-8", "replace")
    if hasattr(rdata, "target"):
        return _norm(str(rdata.target))
    return _norm(rdata.to_text())


def _ours(record: dict) -> str:
    if isinstance(record["data"], dict) and "text" in record["data"]:
        return record["data"]["text"]
    return _norm(record["text"])


def crosscheck(name: str, qtype: str, server: str, answers: list[dict]) -> dict:
    """Independent check: does the well-known dnspython library get the same records from the same server?"""
    mine = {_ours(r) for r in answers if r["type"] == qtype}
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers, resolver.lifetime = [server], 4
    try:
        theirs = {_theirs(r) for r in resolver.resolve(name, qtype)}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        theirs = set()
    except dns.exception.DNSException as exc:
        return {"available": False, "reason": type(exc).__name__}
    return {"available": True, "match": mine == theirs, "ours": len(mine), "dnspython": len(theirs),
            "only_ours": sorted(mine - theirs)[:5], "only_dnspython": sorted(theirs - mine)[:5]}


@router.post("/dns/query", dependencies=[Depends(rate_limit("dns", 30, 60))])
def dns_query(body: DnsIn):
    name = body.name.strip().rstrip(".")
    if not DNS_NAME.match(name):
        raise HTTPException(422, "Enter a domain name such as example.com.")
    if body.qtype not in dns_raw.QTYPES:
        raise HTTPException(422, f"Type must be one of: {', '.join(dns_raw.QTYPES)}.")
    if body.server not in DNS_SERVERS:
        raise HTTPException(422, "Choose one of the listed public DNS servers.")
    try:
        result = dns_raw.resolve(name, body.qtype, servers=[body.server], force_tcp=body.tcp, timeout=4)
    except dns_raw.DnsError as exc:
        raise HTTPException(502, f"DNS query failed: {exc}") from exc
    if body.crosscheck and body.qtype != "SOA" and isinstance(result.get("response"), dict) and "answers" in result["response"]:
        result["crosscheck"] = crosscheck(name, body.qtype, body.server, result["response"]["answers"])
    return result


class PortIn(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    port: int


@router.post("/lab/port", dependencies=[Depends(rate_limit("lab-port", 20, 60))])
def lab_port(body: PortIn):
    if body.port not in LAB_PORTS:
        raise HTTPException(422, f"Port must be one of: {', '.join(f'{p} ({n})' for p, n in LAB_PORTS.items())}.")
    try:
        ip = netsafe.resolve_public(body.host.strip().lower())[0]
    except netsafe.SsrfBlocked as exc:
        raise HTTPException(422, "That address is not allowed (only public internet hosts can be checked).") from exc
    except netsafe.NetError as exc:
        raise HTTPException(422, "That host name could not be found.") from exc
    return {"host": body.host, "ip": ip, "service": LAB_PORTS[body.port], **check_port(ip, body.port, timeout=4)}


class Pop3LabIn(BaseModel):
    host: str = Field(min_length=3, max_length=255)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=200)
    recent: bool = False


@router.post("/lab/pop3", dependencies=[Depends(rate_limit("lab-pop3", 6, 60))])
def lab_pop3(body: Pop3LabIn, user: User = Depends(require_user)):
    """Run USER/PASS/STAT/LIST/UIDL/QUIT with our raw client and return the conversation (password masked)."""
    host = body.host.strip().lower()
    try:
        ip = netsafe.resolve_public(host)[0]
    except netsafe.SsrfBlocked as exc:
        raise HTTPException(422, "That server address is not allowed.") from exc
    except netsafe.NetError as exc:
        raise HTTPException(422, "That server name could not be found.") from exc
    client = Pop3Client(host, 995, timeout=15, connect_ip=ip)
    result: dict = {"host": host, "ip": ip, "port": 995}
    try:
        client.connect()
        result["tls"] = client.tls_info()
        client.user(("recent:" + body.email) if body.recent and host.endswith("gmail.com") else body.email)
        client.pass_(body.password)
        result["stat"] = client.stat()
        client.list_messages()
        client.uidl()
        client.quit()
        result["ok"] = True
    except Pop3Error as exc:
        result.update(ok=False, error=str(exc)[:200])
    except OSError as exc:
        result.update(ok=False, error=f"{type(exc).__name__}: could not complete the connection")
    finally:
        client.close()
    # keep the transcript short: LIST/UIDL can be long
    log = [{"dir": d, "text": t} for d, t in client.log]
    result["log"] = log[:60] + ([{"dir": "S", "text": f"... {len(log) - 60} more lines"}] if len(log) > 60 else [])
    return result


class TraceIn(BaseModel):
    host: str = Field(min_length=1, max_length=255)


@router.post("/network/trace", dependencies=[Depends(rate_limit("trace", 4, 60))])
def network_trace(body: TraceIn, user: User = Depends(require_user)):
    """On-demand ping + port checks + traceroute (the automatic scan skips traceroute because it can take ~20 s)."""
    return analyze_network(body.host.strip().lower())


class SmtpLabIn(BaseModel):
    host: str = Field(min_length=3, max_length=255)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=200)
    send: bool = False  # False = dry run (stops before DATA); True = send ONE fixed test message to the same address


def _lab_message(address: str) -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = address, address, "ScamShield Protocol Lab test message"
    msg["Date"], msg["Message-ID"], msg["X-ScamShield-Lab"] = format_datetime(datetime.now(UTC)), make_msgid(domain="scamshield.local"), "test"
    msg.set_content("This message was sent by the ScamShield Protocol Lab using a hand-written SMTP client.\n"
                    "You can ignore it: it only exists to show the SMTP conversation.\n")
    return msg.as_bytes()


@router.post("/lab/smtp", dependencies=[Depends(rate_limit("lab-smtp", 4, 60))])
def lab_smtp(body: SmtpLabIn, user: User = Depends(require_user)):
    """Live SMTP submission with our raw client. Abuse-proof by design: only submission port 587 with STARTTLS,
    the recipient is ALWAYS the sender's own address, and the message text is fixed, so this cannot send spam."""
    address = body.email.strip()
    if not EMAIL_RE.match(address):
        raise HTTPException(422, "Enter a valid e-mail address.")
    host = body.host.strip().lower()
    try:
        ip = netsafe.resolve_public(host)[0]
    except netsafe.SsrfBlocked as exc:
        raise HTTPException(422, "That server address is not allowed.") from exc
    except netsafe.NetError as exc:
        raise HTTPException(422, "That server name could not be found.") from exc
    smtp = Smtp(host, 587, timeout=15, connect_ip=ip)
    result: dict = {"host": host, "ip": ip, "port": 587, "sent": False}
    try:
        smtp.connect()
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        result["tls"], result["capabilities"] = smtp.tls_info(), smtp.capabilities
        smtp.auth_login(address, body.password)
        smtp.mail_from(address)
        smtp.rcpt_to(address)
        if body.send:
            smtp.data(_lab_message(address))
            result["sent"] = True
        else:
            smtp.rset()
        smtp.quit()
        result["ok"] = True
    except SmtpError as exc:
        result.update(ok=False, error=str(exc)[:200])
    except (OSError, ssl.SSLError) as exc:
        result.update(ok=False, error=f"{type(exc).__name__}: could not complete the connection")
    finally:
        smtp.close()
    log = [{"dir": d, "text": t} for d, t in smtp.log]
    result["log"] = log[:80] + ([{"dir": "S", "text": f"... {len(log) - 80} more lines"}] if len(log) > 80 else [])
    return result
