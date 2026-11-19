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

## Phase 2 — Custom DNS resolver + sender authentication
- `analysis/dns_raw.py`: DNS client on socket+struct (A/AAAA/MX/TXT/PTR/NS/CNAME/SOA), name compression, UDP with TCP fallback on TC flag, hexdump for the Packet Inspector.
- `analysis/auth_checks.py`: SPF (pyspf), DKIM (dkimpy using our resolver for key lookups), DMARC (own parser + alignment), MX with implicit-MX fallback, PTR + forward-confirmed reverse DNS, comparison with the server's Authentication-Results.
- Verified vs `dig` (6/6 match incl. a truncated->TCP case) and vs Gmail's own verdicts on 3 real emails (all agree).
- Bug caught in verification: `spf.check2` returns 2 values; broad except had hidden it as `temperror`.

## Phase 3 — Links, redirects, TLS, reachability
- `analysis/netsafe.py`: SSRF guard (private/loopback/link-local/CGNAT/mapped/obfuscated IPs), IP pinning, web-port allowlist.
- `analysis/links.py`: link extraction (HTML + text), static flags (display mismatch, @ trick, IP URL, shortener, punycode), safe redirect tracer (HTTP version via ALPN, body-cap, password-field detection).
- `analysis/tls_cert.py`: certificate inspection (issuer, SAN match, age, self-signed, trust, TLS version, cipher, ALPN) via two handshakes.
- `analysis/network.py`: ICMP ping (icmplib), traceroute (icmplib, falls back to system traceroute on macOS), TCP port checks.
- `docs/SECURITY.md`; local HTTP/TLS test servers prove the safety rules offline.
- Found by live testing: hosts may reset rapid repeat TLS connections (added one retry); icmplib traceroute needs root on macOS.
- Traceroute verified on the dev Mac's network: all probes unanswered in both UDP and ICMP mode (network filters TTL-exceeded), so reports now say so explicitly (`note`, `responding_hops`). Redirect trace, TLS check and ping now share one validated IP.

## Phase 4 — Lookalike domains, RDAP domain age, threat feeds
- `analysis/lookalike.py`: own Levenshtein + BK-tree over a curated list of 94 official Indian/global brand domains (`analysis/brands.json`); detects typosquats (incl. adjacent swaps), homoglyphs (Cyrillic/Greek/ASCII look-alikes, `rn`->`m`), punycode, mixed scripts, brand-as-subdomain, brand-in-domain, same-name-other-TLD, scam keywords, risky TLDs.
- `analysis/rdap.py`: domain age through IANA-bootstrapped RDAP (<7 d high, <30 d medium, <90 d low); never raises.
- `analysis/threat_feeds.py`: OpenPhish + URLhaus cached in `feed_cache` (new `host` column + migration), shared-hosting-safe matching, refresh-if-stale for the worker; Google Safe Browsing with header-borne key and cacheDuration caching.
- Terms verified live: URLhaus now needs a free Auth-Key (old download links return 410); OpenPhish feed moved to a public GitHub file. Both feeds and Safe Browsing are non-commercial only.
- Real URLhaus feed verified (115,960 URLs). It exposed a false positive: ~98% of entries are on github.com / raw.githubusercontent.com, so host-level matching flagged github.com itself. Fix: expanded shared-host list and never host-match official brand domains (exact-URL matches still apply everywhere); one flag per feed/match type; regression tests added.

## Phase 5 — ML models
- `ml/train_email.py`: TF-IDF + logistic regression / naive Bayes / linear SVM / random forest, stratified 5-fold CV, hold-out test, external checks (SpamAssassin, synthetic Indian set). Chosen: linear SVM (CV F1 0.981), calibrated for probabilities. 1.4 MB.
- `ml/train_url.py`: 53 lexical features + Random Forest, evaluation grouped by domain (unseen-domain F1 0.811), external checks (live OpenPhish recall 76.9%, brand homepages FP 0%). 13 MB.
- Found and fixed a dataset shortcut: bare-domain URLs were 80% phishing, so the first model flagged 88% of official brand homepages; equalised bare-domain share, FP -> 0%.
- Real spot check: legit Google notification emails still score 0.90-0.95 on the text model, so ML stays a weighted signal only.
- `ml/predict.py` (graceful when models are missing), versioned models in `ml/models/`, `ml/DATASETS.md`, auto-generated `ml/REPORT.md`, `make train`.

## Phase 6 — Risk engine, multilingual explanations, complaint helper
- `analysis/risk.py`: explainable score 0-100 (Safe <30, Suspicious 30-59, Scam >=60). Per-finding points, per-category caps, repeat dampening (100/50/25%), trust signals that subtract (verified official sender -30), ML weighted lightly (max 15+10, cut to 30% for verified senders), forced minimum 90 for threat-intel hits and 75 for disguised executables. Failed checks lower `confidence` and appear in `limitations`.
- `analysis/i18n.py`: pre-written English/Hindi/Marathi sentences for every scored reason, limitation, verdict, headline, advice and complaint steps; tests enforce completeness and identical placeholders; another test fails if any module emits a flag the engine does not know.
- `analysis/pipeline.py`: end-to-end `analyze_email()` (parallel network checks, offline mode, forward-as-attachment extraction).
- `analysis/complaint.py`: copy-ready cybercrime.gov.in / 1930 summary with defanged URLs/addresses, attachment hashes, fill-in-yourself section; never auto-submits.
- Verified on real mail: two genuine Google/abuse.ch emails -> Safe (0 and 11) although the text model rated them 90-95% scam-like. First run exposed link-wrapper noise (c.gle): added Google link domains and a weaker weight for text-vs-link mismatches that land on official domains (score 22 -> 0, scan 42 s -> 7 s).
- Gmail POP behaviour learned: each message is served to a POP client only once; `recent:<address>` re-lists the last 30 days; reconnecting immediately can return a transient error. Phase 8 must save each message on RETR and retry with backoff.

## Phase 7 — API, authentication, jobs table, worker
- `app/security.py`: bcrypt passwords (uniform error + timing for unknown users), HS256 JWT (Bearer header or httpOnly cookie), roles read from the DB not the token, CSRF header required for cookie-authenticated writes, in-memory sliding-window rate limiter, audit log (never secrets).
- `app/routers/`: `/api/auth/{register,login,logout,me}`, `/api/scans` (paste/link/headers/text), `/api/scans/upload` (.eml, 10 MB cap), `/api/scans/{id}` (+`/complaint?lang=en|hi|mr`), `/api/scans` listing (scoped to the user, admin sees all), `/api/admin/stats`. Anonymous scans allowed with stricter limits; owned scans are 404 to everyone else. Security headers middleware.
- `worker/`: DB-backed queue (atomic claim, exponential back-off, stale-job recovery, periodic feed refresh and 30-day raw-mail purge), `python -m worker.main` with threads; scan jobs are claimed before housekeeping jobs.
- `python -m app.cli create-admin EMAIL`, `make worker`, `make admin EMAIL=...`, compose `worker` service, explicit `ruff.toml` (local == CI).
- Schema: scan public id/status/subject/sender, raw mail as BLOB, job retry columns, IOC uniqueness; Alembic batch mode.
- Bugs found by tests / live run: bulk updates crashed on naive-vs-aware datetimes (now naive UTC everywhere); a long feed download blocked all scans (threads + priority); **httpx INFO logs printed the abuse.ch key in the URL** (HTTP client logging silenced); feed download used quadratic bytes concatenation (now chunk list + time limit).
- Verified live: real server + separate worker, link scan -> Safe Browsing match -> Scam 90, `.eml` upload -> Scam 100, complaint in Marathi.

## Phase 8 — Forward-to-check email loop
- `worker/mail_loop.py`: POP3S poll (`recent:` + UIDL dedupe), Gmail-verdict authentication of the forwarder, loop/bot/list/no-reply/age rules, per-sender and daily reply caps, first-start baseline, SMTP+STARTTLS replies with `Auto-Submitted`. `worker/main.py`: dedicated poller thread with back-off; PII scrubbed from finished jobs.
- `reports/email_report.py` + template: HTML report in English/Hindi/Marathi (escaped, defanged, no links) with a forward-as-attachment guide when headers were lost; `reports/pdf_report.py`: English PDF.
- Handlers: forwarded-attachment extraction, normal forwards treated as headerless, apology reply when analysis fails, SMTP retries.
- Verified against the REAL Gmail account (`scripts/phase8_selftest.py`): forward arrived in 18 s, analysis 1 s, reply sent in 6 s, report (text+HTML+PDF) received back, own reply ignored by loop prevention.
- Found along the way: (1) `recent:` mode would have made the bot reply to real companies (Google, MaxMind, abuse.ch) -> first-start baseline + 48 h age rule; (2) Gmail adds no auth headers to self-sent mail; (3) Gmail SMTP blocks nested `.exe`.

## Phase 9 — Frontend (seven pages, plain HTML/CSS/JS)
- Pages: Home/quick check (paste, drag-and-drop .eml upload, client-side validation), Report (verdict banner, SVG score gauge, 10 ARIA tabs: Overview, Headers & Leaflet/OpenStreetMap hop map, Authentication, Links & redirects, Certificate, MIME tree, Network incl. on-demand traceroute, ML scores, Layers (OSI/TCP-IP mapping), Complaint helper), Webmail-style Inbox (POP3S, sandboxed preview), DNS Packet Inspector (colour-annotated raw bytes, TC->TCP demo), Protocol Lab (TCP port check, live POP3 conversation), Admin dashboard, Login/Register.
- Backend added for them: `/api/inbox/*` (TLS-only POP3, SSRF-guarded, IP-pinned, in-memory 15-minute password sessions, nh3-sanitised previews), `/api/dns/query`, `/api/lab/port`, `/api/lab/pop3`, `/api/network/trace`, `/api/public-config`, quiet `/api/auth/session`; raw POP3 client gained IP pinning, `TOP` and TLS details.
- UI is trilingual (English/Hindi/Marathi) and switches live; light/dark theme; keyboard-accessible tabs; skip link; aria-live status regions; reduced-motion support; responsive down to phone width.
- Security: strict CSP (no inline scripts), SRI-pinned Leaflet 1.9.4, `Referrer-Policy: strict-origin-when-cross-origin` on pages (OSM tiles need an origin; `no-referrer` on the API), JS builds DOM only via textContent (a test fails if `innerHTML` and friends appear), open-redirect-proof `?next=`, CSRF header on every fetch.
- Verified in a real browser (desktop + phone widths): scan -> report -> all 10 tabs with no JS errors, map with real OSM tiles, Hindi switch, DNS truncation/TCP fallback, port check, admin login.
- Not browser-tested by me: the Inbox/POP3-lab forms with a real mailbox (would need the real app password); covered by fake-POP3 tests instead.

## Phase 10 — Raw SMTP client, Protocol Lab, DNS Inspector extras, Wireshark guide
- `protocols/smtp_raw.py`: SMTP on socket+ssl: EHLO, STARTTLS (in-place TLS upgrade, certificate verified), AUTH LOGIN, MAIL FROM, RCPT TO, DATA with dot-stuffing, RSET, QUIT; masked conversation log; refuses credentials before TLS; refuses control characters in any argument (SMTP command injection); 1 MB cap; IP pinning for the SSRF guard.
- `protocols/lab_servers.py` + `scripts/protocol_demo.py`: plain-text POP3/SMTP servers on loopback so both raw clients (and Wireshark) work offline with readable commands (`--pause` to start a capture first).
- Protocol Lab page: live SMTP session card (dry run by default; sending is limited to ONE fixed test message to the user's own address on port 587, so it cannot be abused as a mail relay) plus POP3/SMTP cheat-sheets.
- DNS Inspector: live cross-check of every answer against dnspython (match badge) and a `dig`-style rendering.
- `docs/WIRESHARK.md`: filters and "what to point at" for TCP handshake/teardown, DNS over UDP and the TC->TCP fallback, clear-text POP3/SMTP (base64 AUTH, dot-stuffing), TLS (SNI, STARTTLS downgrade point), decrypting your own TLS with `SSLKEYLOGFILE` (verified), ICMP/traceroute (and why this carrier network shows no Time Exceeded), ALPN, NAT64 addresses.
- Verified for real: raw SMTP sent a message to the ScamShield Gmail over TLS 1.3 (note: AUTH is advertised only after STARTTLS), raw POP3 fetched it back, dot-stuffing survived; DNS cross-check matched dnspython on 4/4 live queries including the 17-record TCP-fallback TXT.

## Phase 11 — FTP drop folder + admin dashboard
- `ftp/server.py` (pyftpdlib): per-admin account (`ftp_accounts` table, random password shown once, bcrypt-hashed, rotating/disabling is immediate), upload-only (`elw`), jailed folders, 5 connections/IP, localhost-bound by default; `ftp/ingest.py`: .eml only, size/rate limits, e-mail sanity check, symlink refusal, dedupe by SHA-256, archive to `processed/`.
- `worker/ftp_watcher.py`: 30-second sweeper (skips files modified in the last 5 s) as a safety net; `source=ftp` scans link to the admin, `scans.origin` stores the file name.
- Admin API `/api/admin/ftp` (+ account create/rotate/disable) and a dashboard panel with Cyberduck instructions, a show-once password box and live result rows; `python -m app.cli ftp-account`, `make ftp`, `make ftp-account`, compose `ftp` service (ports published on 127.0.0.1 only).
- Bug found by the tests: the upload size limit never ran because pyftpdlib aliases `handle_read_event = handle_read` (the event loop calls the alias), so overriding `handle_read` was bypassed; now overrides `handle_read_event` and sets an explicit 552 reply.
- Plain FTP is unencrypted: documented (`docs/FTP.md`); FTPS needs pyOpenSSL (outside the library list). `docs/WIRESHARK.md` gained an FTP section (control vs data connection, PASV port arithmetic).

## Phase 12 — Hardening, docs, CI, Docker, HTTPS
- Tests: 328 (318 offline, 10 `live`); coverage of `analysis` + `protocols` is 93% (CI gate: 70%). Postman collection (`postman/`) is replayed by a test so it cannot rot.
- Bugs found by real verification: duplicate scans from two pollers (now a unique `(source, source_uid)` constraint + `DuplicateScan`, migration de-duplicates old rows); SPF `mail_from` used `postmaster@unknown` when the HELO was missing (now falls back to the From domain).
- Migrations made safe for a populated MySQL 8 database (server defaults, `public_id` backfill); CI runs `alembic upgrade head && alembic check` on SQLite and on a MySQL 8 service.
- Docker: one shared image from `requirements.lock`, pip retries + BuildKit cache, MySQL healthcheck via 127.0.0.1 and `wait_for_db.py`, ports bound to 127.0.0.1. Verified end to end in containers: fresh MySQL schema (LONGBLOB, JSON, unique index), API scan processed by the containerized worker, FTP upload -> worker -> verdict.
- HTTPS via mkcert (`make certs`, `make dev` uses it when `certs/` exists).
- Docs: README, RUN_ON_MAC, ARCHITECTURE (Mermaid), SECURITY, SYLLABUS_MAP, THEORY, DEMO, DEMO_DAY_CHECKLIST, VIVA (40 Q&A), WIRESHARK.
- Known: two `refresh_feeds` jobs queued at first start can collide on MySQL; the queue's retry handles it (job succeeded on attempt 2).
