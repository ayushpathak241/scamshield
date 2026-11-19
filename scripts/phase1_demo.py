"""Phase 1 demo: fetch real emails from the Gmail inbox with our raw POP3 client,
then print the POP3 conversation (password masked), header trace and MIME tree.

Usage: python scripts/phase1_demo.py [max_messages]
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analysis.headers import analyze_headers  # noqa: E402
from analysis.mime import attachments, mime_tree, parse_bytes  # noqa: E402
from app.config import settings  # noqa: E402
from protocols.pop3_raw import Pop3Client  # noqa: E402


def main(limit: int) -> None:
    c = Pop3Client(settings.pop3_host, settings.pop3_port)
    c.connect()
    c.user(settings.gmail_address)
    c.pass_(settings.gmail_app_password)
    count, size = c.stat()
    uids = dict(c.uidl())
    fetched = [(n, c.retr(n)) for n in range(max(1, count - limit + 1), count + 1)]
    c.quit()

    print("=== POP3 conversation (password masked) ===")
    for direction, text in c.log:
        print(f"{direction}: {text[:110]}")

    for n, raw in fetched:
        msg = parse_bytes(raw)
        print(f"\n=== Message {n} (UID {uids.get(n)}, {len(raw)} bytes) ===")
        print("From:   ", msg["From"])
        print("Subject:", msg["Subject"])
        h = analyze_headers(msg)
        print(f"Hops: {len(h['hops'])}  origin_ip: {h['origin_ip']}  total_delay: {h['total_delay_seconds']}s")
        for hop in h["hops"]:
            geo = hop["geo"]["country"] if hop["geo"] else "-"
            scope = hop["ip_info"]["scope"] if hop["ip_info"] else "-"
            print(f"  #{hop['index']} {hop['from_host']} -> {hop['by_host']}  ip={hop['ip']} ({scope}, {geo})  delay={hop['delay_seconds']}")
        print("Mismatches:", [m["code"] for m in h["mismatches"]] or "none")
        print("MIME tree:", json.dumps(mime_tree(msg), indent=1)[:700])
        print("Attachments:", [(a["filename"], a["sha256"][:12]) for a in attachments(msg)] or "none")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 3)
