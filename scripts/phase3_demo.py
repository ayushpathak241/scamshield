"""Phase 3 demo: link flags, safe redirect trace, TLS certificate, ping/traceroute/ports.

Usage: python scripts/phase3_demo.py [url ...]
Default URLs are public test sites made for exactly this (badssl.com, Google's
Safe Browsing test page) plus a normal http->https redirect.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analysis.links import analyze_link, trace_redirects
from analysis.network import analyze_network
from analysis.tls_cert import inspect_tls

DEFAULTS = ["http://github.com/", "https://self-signed.badssl.com/", "https://expired.badssl.com/",
            "http://testsafebrowsing.appspot.com/s/phishing.html", "http://127.0.0.1:8000/admin"]


def show(url: str) -> None:
    print(f"\n{'=' * 78}\n{url}")
    static = analyze_link({"url": url, "display": ""})
    print("static flags:", [f["code"] for f in static["flags"]] or "none")
    trace = trace_redirects(url)
    for h in trace["hops"]:
        print(f"  hop {h['n']}: {h['status']} {h['http_version']} {h['url']} -> {h['ip']}"
              f"{' BLOCKED' if h['blocked'] else ''}{' ERR ' + h['error'] if h['error'] else ''}"
              f"{' tls_verified=' + str(h['tls_verified']) if h['tls_verified'] is not None else ''}")
    print("  title:", trace["title"], "| password field:", trace["has_password_field"])
    print("  chain flags:", [f["code"] for f in trace["flags"]] or "none")
    if not trace["hops"] or trace["hops"][-1]["blocked"]:
        return
    host = trace["hops"][-1]["host"]
    if trace["hops"][-1]["url"].startswith("https://"):
        t = inspect_tls(host, connect_ip=trace['hops'][-1]['ip'])
        print(f"  TLS {t.get('tls_version')} {t.get('cipher')} alpn={t.get('alpn')} issuer={t.get('issuer_cn')} "
              f"age={t.get('age_days')}d left={t.get('days_left')}d trusted={t.get('trusted')} "
              f"self_signed={t.get('self_signed')} host_match={t.get('hostname_match')}")
        print("  TLS flags:", [f["code"] for f in t["flags"]] or "none")
    n = analyze_network(host, ip=trace['hops'][-1]['ip'])
    ping = n["ping"]
    print(f"  ping {n['ip']}: alive={ping.get('is_alive')} avg={ping.get('rtt_avg')}ms loss={ping.get('packet_loss_pct')}% "
          f"{ping.get('error', '')}")
    print("  ports:", [(p["port"], p["state"]) for p in n["ports"]])
    tr = n.get("traceroute", {})
    print(f"  traceroute ({tr.get('method')}):", [(h["distance"], h["address"]) for h in tr.get("hops", []) if h["address"]] or tr.get("error"))
    if tr.get("note"):
        print("  note:", tr["note"])


if __name__ == "__main__":
    for u in (sys.argv[1:] or DEFAULTS):
        show(u)
