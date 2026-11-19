"""Learning tools and small public helpers: DNS packet inspector, TCP port check, POP3 lab, on-demand traceroute."""
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from analysis import dns_raw, netsafe
from analysis.network import analyze_network, check_port
from app.config import settings
from app.security import rate_limit, require_user
from db.models import User
from protocols.pop3_raw import Pop3Client, Pop3Error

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
        return dns_raw.resolve(name, body.qtype, servers=[body.server], force_tcp=body.tcp, timeout=4)
    except dns_raw.DnsError as exc:
        raise HTTPException(502, f"DNS query failed: {exc}") from exc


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
