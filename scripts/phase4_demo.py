"""Phase 4 demo: lookalike domains, RDAP domain age, live threat feeds.

Usage: python scripts/phase4_demo.py
Downloads the real OpenPhish feed into the local DB (and URLhaus if ABUSECH_AUTH_KEY is set).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sqlalchemy import select

from analysis import threat_feeds as tf
from analysis.lookalike import analyze_domain
from analysis.rdap import lookup_domain
from db.models import FeedCache
from db.session import SessionLocal

DOMAINS = ["mail.sbi.co.in", "sbi-kyc-update.example", "hdfcbnak.com", "paypa1.com", "xn--80ak6aa92e.com",
           "sbi.co.in.secure-login.example", "github.com"]


def main() -> None:
    print("=== 1. Lookalike domains (BK-tree + Levenshtein + homoglyphs) ===")
    for d in DOMAINS:
        r = analyze_domain(d)
        print(f"{d:34} {'OFFICIAL ' + r['brand'] if r['official'] else [(f['code'], f['severity']) for f in r['flags']] or 'clean'}")

    print("\n=== 2. Domain age via RDAP ===")
    for d in ["google.com", "sbi.co.in", "github.com"]:
        r = lookup_domain(d)
        print(f"{d:14} registered={r.get('registered')} age={r.get('age_days')} days  registrar={r.get('registrar')}  {r.get('reason', '')}")

    print("\n=== 3. Threat feeds (real downloads) ===")
    with SessionLocal() as s:
        print("OpenPhish:", tf.refresh_openphish(s))
        print("URLhaus  :", tf.refresh_urlhaus(s))
        print("status   :", tf.feed_status(s))
        entry = s.execute(select(FeedCache.entry).where(FeedCache.feed == "openphish").limit(1)).scalar()
        if entry:
            hit = tf.lookup_url(s, "http://" + entry)
            print(f"lookup of a real listed URL ({entry[:60]}): listed={hit['listed']} flags={[f['code'] for f in hit['flags']]}")
        print("lookup of https://github.com/ :", tf.lookup_url(s, "https://github.com/")["listed"])

    print("\n=== 4. Google Safe Browsing ===")
    sb = tf.check_safe_browsing(["http://testsafebrowsing.appspot.com/s/phishing.html", "https://github.com/"])
    print(sb["available"], sb["results"])


if __name__ == "__main__":
    main()
