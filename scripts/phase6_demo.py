"""Phase 6 demo: full live analysis (DNS, links, TLS, RDAP, feeds, ML) -> risk verdict in 3 languages.

Usage: python scripts/phase6_demo.py [n_inbox_emails]
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analysis.complaint import build_complaint
from analysis.pipeline import analyze_email
from app.config import settings
from db.session import SessionLocal
from protocols.pop3_raw import Pop3Client


def show(label: str, raw: bytes, session) -> dict:
    t0 = time.time()
    c = analyze_email(raw, session=session)
    r = c["risk"]
    print(f"\n{'=' * 78}\n{label}\n  {c['meta']['subject'][:70]}\n  -> {r['verdict'].upper()} {r['score']}/100  "
          f"(confidence {r['confidence']}%, {time.time() - t0:.0f}s)  breakdown={r['breakdown']}")
    for x in r["reasons"][:6]:
        print(f"   +{x['points']:>3} [{x['category']}] {x['text']['en'][:100]}")
    for g in r["good_signs"]:
        print(f"   {g['points']:>4} [good] {g['text']['en'][:100]}")
    for lim in r["limitations"]:
        print(f"   (limitation) {lim['text']['en'][:100]}")
    return c


def main(n: int) -> None:
    pop = Pop3Client(settings.pop3_host, settings.pop3_port)
    pop.connect()
    pop.user("recent:" + settings.gmail_address)  # Gmail: re-list the last 30 days even if already downloaded
    pop.pass_(settings.gmail_app_password)
    count, _ = pop.stat()
    mails = [pop.retr(i) for i in range(max(1, count - n + 1), count + 1)]
    pop.quit()
    with SessionLocal() as session:
        for i, raw in enumerate(mails, 1):
            show(f"REAL INBOX EMAIL {i} (legitimate)", raw, session)
        c = show("SYNTHETIC PHISHING FIXTURE (live checks)", Path("tests/fixtures/sample_phish_bank.eml").read_bytes(), session)
    s = c["risk"]["summary"]
    print("\n--- same verdict in three languages ---")
    for lang in ("en", "hi", "mr"):
        print(f"[{lang}] {s[lang]['headline']}\n     1st reason: {c['risk']['top_reasons'][0]['text'][lang]}\n     advice: {s[lang]['advice'][0]}")
    print("\n--- complaint helper (first 14 lines) ---")
    print("\n".join(build_complaint(c)["text"].splitlines()[:14]))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 3)
