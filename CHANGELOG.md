# Changelog

## Phase 0 — Setup
- Repo skeleton, FastAPI health + home page, SQLAlchemy models, Alembic, Docker Compose (app + mysql), Makefile, CI.
- `scripts/check_mac.sh` environment checker.

## Phase 1 — Raw POP3, MIME, header trace
- `protocols/pop3_raw.py`: POP3 client on socket+ssl (USER/PASS/STAT/LIST/UIDL/RETR/QUIT), masked conversation log.
- `analysis/mime.py`: MIME tree, attachment hashing + magic-byte checks, forward-as-attachment extraction.
- `analysis/headers.py`: Received-chain parser, IP classification, GeoLite2 lookup, From/Return-Path/Reply-To/Message-ID mismatches.
- Labelled synthetic `.eml` fixtures in `tests/fixtures/`; `scripts/phase1_demo.py` runs the pipeline on the real inbox.
- Note: Message-ID mismatch is common on legitimate bulk mail (e.g. MaxMind via SendGrid), so it stays low severity.
