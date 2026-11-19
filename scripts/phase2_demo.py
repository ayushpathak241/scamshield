"""Phase 2 demo: (1) our DNS resolver vs `dig`, (2) auth checks on the real Gmail inbox.

Usage: python scripts/phase2_demo.py [max_messages]
"""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analysis import dns_raw
from analysis.auth_checks import run_auth_checks
from analysis.headers import analyze_headers
from analysis.mime import parse_bytes
from app.config import settings
from protocols.pop3_raw import Pop3Client

CASES = [("gmail.com", "MX"), ("dns.google", "A"), ("dns.google", "AAAA"),
         ("_dmarc.paypal.com", "TXT"), ("google.com", "TXT"), ("8.8.8.8.in-addr.arpa", "PTR")]


def dig(name: str, qtype: str) -> set[str]:
    out = subprocess.run(["dig", "+short", "+tcp", "@8.8.8.8", name, qtype],
                         capture_output=True, text=True, timeout=20, check=False).stdout
    return {line.strip().rstrip(".").replace('" "', "").strip('"') for line in out.splitlines() if line.strip()}


def ours(name: str, qtype: str) -> tuple[set[str], str]:
    r = dns_raw.resolve(name, qtype)
    texts = {rr["data"]["text"] if qtype == "TXT" else rr["text"].rstrip(".")
             for rr in r["response"]["answers"] if rr["type"] == qtype}
    return texts, r["transport"] + (" (TC->TCP retry)" if r["tc_retry"] else "")


def main(limit: int) -> None:
    print("=== Our resolver vs dig ===")
    for name, qtype in CASES:
        mine, transport = ours(name, qtype)
        theirs = dig(name, qtype)
        print(f"{'MATCH' if mine == theirs else 'DIFF '}  {qtype:5} {name:22} {len(mine)} records via {transport}")
        if mine != theirs:
            print("   only ours:", list(mine - theirs)[:2], "| only dig:", list(theirs - mine)[:2])

    print("\n=== Auth checks on real inbox mail ===")
    c = Pop3Client(settings.pop3_host, settings.pop3_port)
    c.connect()
    c.user(settings.gmail_address)
    c.pass_(settings.gmail_app_password)
    count, _ = c.stat()
    mails = [c.retr(n) for n in range(max(1, count - limit + 1), count + 1)]
    c.quit()
    for raw in mails:
        msg = parse_bytes(raw)
        hops = analyze_headers(msg, geo=False)["hops"]
        a = run_auth_checks(msg, raw, hops)
        print(f"\nFrom {a['from_domain']}  Subject: {msg['Subject']}")
        print(f"  sending_ip={a['sending_ip']}  helo={a['helo']}  mail_from={a['mail_from']}")
        print(f"  SPF   {a['spf']['result']}")
        print(f"  DKIM  {a['dkim']['result']}  {[(s['domain'], s['result']) for s in a['dkim']['signatures']]}")
        print(f"  DMARC {a['dmarc']['result']}  policy={a['dmarc'].get('policy')}")
        print(f"  MX    {a['mx'].get('has_mx')}   PTR {a['ptr'].get('ptr')} confirmed={a['ptr'].get('forward_confirmed')}")
        print(f"  vs Gmail's own verdict: {[(r['check'], r['ours'], r['server'], 'AGREE' if r['agree'] else 'DIFFER') for r in a['comparison']]}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 3)
