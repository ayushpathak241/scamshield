"""Reachability checks on the host behind a link: ICMP ping, traceroute, TCP port probes.

Layers: ICMP (network layer) for ping and traceroute; TCP (transport layer) for the
port checks. Traceroute works by sending packets with increasing TTL: each router that
decrements TTL to 0 replies with ICMP "Time Exceeded", revealing one hop at a time.

Ping uses icmplib in UNPRIVILEGED mode (ICMP datagram sockets; no sudo on macOS).
Receiving TTL-exceeded replies needs root with icmplib on macOS, so traceroute falls back
to the system `traceroute` tool (setuid root). Every target is SSRF-checked first and
only ports 80/443 are probed.
"""
import ipaddress
import re
import shutil
import socket
import subprocess
import time

import icmplib

from analysis import netsafe
from analysis.netsafe import NetError, SsrfBlocked


def check_port(ip: str, port: int, timeout: float = 3.0) -> dict:
    """Raw TCP connect: open = SYN/ACK received, closed = RST, filtered = no answer."""
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return {"port": port, "state": "open", "connect_ms": round((time.perf_counter() - start) * 1000, 1)}
    except ConnectionRefusedError:
        return {"port": port, "state": "closed"}
    except TimeoutError:
        return {"port": port, "state": "filtered"}
    except OSError as exc:
        return {"port": port, "state": "error", "detail": str(exc)}


def do_ping(ip: str, count: int = 4) -> dict:
    try:
        r = icmplib.ping(ip, count=count, interval=0.4, timeout=2, privileged=False)
    except icmplib.ICMPLibError as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {"is_alive": r.is_alive, "packets_sent": r.packets_sent, "packets_received": r.packets_received,
            "packet_loss_pct": round(r.packet_loss * 100), "rtt_min": r.min_rtt, "rtt_avg": r.avg_rtt,
            "rtt_max": r.max_rtt}


_TRACE_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")


def parse_traceroute_output(text: str) -> list[dict]:
    """Parse `traceroute -n` output: ' 3  10.0.0.1  4.2 ms' or ' 4  *' (no reply)."""
    hops = []
    for line in text.splitlines():
        m = _TRACE_LINE.match(line)
        if not m:
            continue
        rest = m.group(2).strip()
        if rest.startswith("*"):
            hops.append({"distance": int(m.group(1)), "address": None, "avg_rtt": None, "packets_received": 0})
            continue
        tokens = rest.split()
        rtt = None
        if "ms" in tokens and tokens.index("ms") > 0:
            try:
                rtt = float(tokens[tokens.index("ms") - 1])
            except ValueError:
                rtt = None
        hops.append({"distance": int(m.group(1)), "address": tokens[0], "avg_rtt": rtt, "packets_received": 1})
    return hops


def _system_traceroute(ip: str, max_hops: int) -> dict:
    """macOS ships /usr/sbin/traceroute as a setuid-root tool, so it works without sudo."""
    ipaddress.ip_address(ip)  # validated address only; passed as an argument list, never a shell string
    binary = shutil.which("traceroute6" if ":" in ip else "traceroute")
    if not binary:
        return {"method": "system traceroute", "error": "traceroute command not found", "hops": []}
    try:
        proc = subprocess.run([binary, "-n", "-q", "1", "-w", "1", "-m", str(max_hops), ip],
                              capture_output=True, text=True, timeout=max_hops * 2 + 5, check=False)
    except subprocess.TimeoutExpired:
        return {"method": "system traceroute", "error": "timed out", "hops": []}
    return {"method": "system traceroute", "hops": parse_traceroute_output(proc.stdout)}


NO_REPLY_NOTE = ("No router answered the traceroute probes. Your network or ISP probably filters ICMP "
                 "'time exceeded' replies (common on campus Wi-Fi and mobile hotspots); this does not mean the "
                 "site is down.")


def do_traceroute(ip: str, max_hops: int = 20) -> dict:
    result = _traceroute(ip, max_hops)
    hops = result.get("hops", [])
    result["responding_hops"] = sum(1 for h in hops if h["address"])
    if hops and not result["responding_hops"]:
        result["note"] = NO_REPLY_NOTE
    return result


def _traceroute(ip: str, max_hops: int) -> dict:
    try:
        hops = icmplib.traceroute(ip, count=1, interval=0.05, timeout=1.5, max_hops=max_hops,
                                  fast=True, privileged=False)
    except icmplib.SocketPermissionError:
        return _system_traceroute(ip, max_hops)  # icmplib needs root for TTL-exceeded on macOS
    except icmplib.ICMPLibError as exc:
        return {"method": "icmplib", "error": f"{type(exc).__name__}: {exc}", "hops": []}
    return {"method": "icmplib", "hops": [{"distance": h.distance, "address": h.address, "avg_rtt": h.avg_rtt,
                                           "packets_received": h.packets_received} for h in hops]}


def analyze_network(host: str, allow_private: bool = False, ports: tuple[int, ...] = (80, 443),
                    do_trace: bool = True, ip: str | None = None) -> dict:
    """`ip`: reuse the address the redirect tracer already validated, so every check
    talks to the same server (big sites rotate addresses between DNS lookups)."""
    try:
        ip = ip or netsafe.resolve_public(host, allow_private=allow_private)[0]
        if ip and not allow_private:
            netsafe.resolve_public(ip)  # a supplied IP must pass the SSRF guard too
    except SsrfBlocked as exc:
        return {"host": host, "error": str(exc),
                "flags": [{"code": "ssrf_blocked", "severity": "high", "detail": str(exc)}]}
    except NetError as exc:
        return {"host": host, "error": str(exc), "flags": []}
    out = {"host": host, "ip": ip, "ping": do_ping(ip), "ports": [check_port(ip, p) for p in ports],
           "flags": []}
    if do_trace:
        out["traceroute"] = do_traceroute(ip)
    ping_ok = out["ping"].get("is_alive")
    any_open = any(p["state"] == "open" for p in out["ports"])
    if not ping_ok and not any_open:
        out["flags"].append({"code": "host_unreachable", "severity": "low",
                             "detail": f"{host} ({ip}) did not answer ping or web ports; the site may be taken down."})
    return out
