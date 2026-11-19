# ScamShield: scam e-mail and link analyzer

Fake bank-KYC mails, job-offer scams, courier-fee frauds and lottery or refund scams reach people in India every day, and ordinary
users cannot read e-mail headers or judge a link. **ScamShield gives anyone a plain-language verdict: Safe, Suspicious or Scam,
with a 0-100 risk score, the reasons (in English, Hindi and Marathi) and a ready-to-file complaint summary** for
cybercrime.gov.in and the 1930 helpline. Nothing is simulated: it talks to real mail servers, real DNS, real web servers and real certificates.

*Computer Network Technology end-semester project, Vishwakarma Institute of Technology, Pune (CSE-AIML).*

## Four ways to give it an e-mail
| Channel | How |
|---|---|
| **Forward to check** | Forward the suspicious mail **as an attachment** to the ScamShield Gmail; a worker polls it over POP3S and replies over SMTP with an HTML report and a PDF in about a minute |
| **Connect inbox** | Webmail-style page: connect a mailbox over POP3 (TLS), see risk badges, open mail safely in a sandboxed frame |
| **Paste / upload** | Paste a link, message text or raw headers, or upload an `.eml` file on the home page |
| **FTP drop folder** | Admins drop `.eml` files into a personal FTP folder; results appear on the admin dashboard |

## What it checks
Header trace (Received chain, IP scope, geolocation, sender-domain mismatches) · SPF, DKIM, DMARC, MX and reverse DNS using **our own DNS resolver
written on sockets** · look-alike domains (own BK-tree + Levenshtein, homoglyphs, punycode) · MIME tree and attachment hashing (never opened) ·
links and redirects (HTTP/1.1 vs HTTP/2 via ALPN) with TLS certificate inspection · ping, traceroute and TCP port checks · domain age (RDAP) ·
threat feeds (Safe Browsing, OpenPhish, URLhaus) · two scikit-learn models · an explainable risk engine where **every point has a reason**.
Raw **POP3, SMTP and DNS clients** are written from scratch and shown live in the Protocol Lab and DNS Packet Inspector.

## Quick start (macOS, Apple Silicon)
Full step-by-step with expected output and fixes: **[docs/RUN_ON_MAC.md](docs/RUN_ON_MAC.md)**. In short:

```bash
cd ~/Documents/Coding/scamshield
./scripts/check_mac.sh                      # is everything installed? (read-only)
cp .env.example .env                        # then fill in the values (see RUN_ON_MAC.md)
make venv && source .venv/bin/activate      # Python 3.12 from Homebrew, never conda
python scripts/download_geolite2.py         # IP geolocation database
make migrate
make dev        # tab 1: web app on http://localhost:8443  (run `make certs` once for https)
make worker     # tab 2: analysis jobs, Gmail loop, FTP sweeper
make ftp        # tab 3: FTP drop-folder server (optional)
make admin EMAIL=you@example.com            # first admin
```
Or everything in containers (MySQL 8 + app + worker + ftp): `make up`, stop with `make down`, logs with `make logs`.

## Project map
```
app/        FastAPI app: routers (auth, scans, inbox, tools, admin), security, pages, templates, static (HTML/CSS/vanilla JS)
analysis/   one module per check: headers, auth_checks, dns_raw, lookalike (BK-tree), mime, links, tls_cert, network, rdap,
            threat_feeds, risk (+ i18n), pipeline, complaint
protocols/  raw POP3 and SMTP clients on socket+ssl, plain-text lab servers
worker/     job queue, handlers, Gmail forward-to-check loop, FTP sweeper
ftp/        pyftpdlib drop-folder server, ingest rules
ml/         training scripts, saved models, DATASETS.md, REPORT.md
reports/    HTML e-mail + PDF report generation
db/         SQLAlchemy models, Alembic migrations (MySQL 8 and SQLite)
tests/      328 tests (318 offline + 10 live), 93% coverage of analysis+protocols, labelled synthetic .eml fixtures      postman/  collection (replayed by a test)
docs/       RUN_ON_MAC, ARCHITECTURE, SYLLABUS_MAP, DEMO, DEMO_DAY_CHECKLIST, VIVA, THEORY, WIRESHARK, FTP, SECURITY, COSTS, ...
```

## Tests
```bash
make test            # everything (a few tests use the real internet)
make test-offline    # what CI runs: no internet, coverage of analysis/ must stay >= 70 %
make lint
```

## Safety rules (details in [docs/SECURITY.md](docs/SECURITY.md))
Untrusted JavaScript is never run (HTML is sanitised with nh3 and shown in a script-less sandboxed iframe; a strict CSP forbids inline scripts) ·
links are fetched only server-side, GET only, no forms or downloads, redirects followed manually with an SSRF guard on every hop · attachments are only hashed ·
POP3 passwords live in memory only · secrets live in `.env` (git-ignored) · public endpoints are rate-limited.

## Cost
**₹0.** Only free tools, APIs and datasets; limits and terms are recorded in [docs/COSTS.md](docs/COSTS.md). Safe Browsing and the OpenPhish feed are non-commercial only.

## Honest limitations
* The text model was trained on public data that contains no Indian bank/OTP mail, so it over-flags such mail; it is one weak, lightly weighted signal ([ml/REPORT.md](ml/REPORT.md)).
* Plain FTP is unencrypted (bound to localhost; see [docs/FTP.md](docs/FTP.md)).
* A scam site that shows our server a different page than it shows a person (cloaking) can hide its content.
* Hindi and Marathi texts were written for this project and should be reviewed by a native speaker.
