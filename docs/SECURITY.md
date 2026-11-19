# Security rules (implemented in code, each with tests)

| Rule | Where | Test |
|---|---|---|
| Untrusted JavaScript is never run. E-mail HTML is sanitised (nh3: no scripts, styles, images, forms, frames, link targets) and shown in `<iframe sandbox>` with an inner CSP | `app/routers/inbox.py`, `app/static/js/inbox.js` | `test_open_message_is_sanitised...` |
| Strict CSP: no inline scripts, only `self` + pinned cdnjs; SRI hashes on Leaflet; `frame-ancestors 'none'` | `app/main.py`, `app/templates/report.html` | `tests/test_pages.py` |
| No `innerHTML`/`eval` in the front end: server data enters the DOM only as text | `app/static/js/*.js` | `test_javascript_never_uses_dangerous_dom_apis` |
| Suspicious links fetched server-side only: GET only, no forms, no downloads, `follow_redirects=False` (we follow each hop), ≤10 hops, ≤5 s/hop, ≤30 s total, ≤1 MB body, generic User-Agent | `analysis/links.py` | `tests/test_links.py` |
| **SSRF:** refuse private, loopback, link-local, CGNAT, reserved, IPv4-mapped and obfuscated (decimal/hex/octal) addresses on EVERY hop; resolve once and connect to the validated IP; only ports 80/443/8080/8443 | `analysis/netsafe.py` | `tests/test_netsafe.py` |
| Attachments are only hashed; first bytes read for type detection; never opened or executed | `analysis/mime.py` | `test_attachment_flags` |
| Passwords: bcrypt; same error and same timing for unknown user and wrong password; JWT HS256 with expiry; **role read from the DB, not the token**; CSRF header on cookie-authenticated writes | `app/security.py` | `tests/test_auth.py` |
| POP3 passwords exist only in memory (15 min for the Inbox page), never logged or stored; masked in every protocol log | `protocols/*`, `app/routers/inbox.py` | `test_connect_never_echoes_or_logs_the_password` |
| Secrets live in `.env` (git-ignored) with a `.env.example`; API keys go in headers, not URLs; HTTP-client request logging is silenced (a key once leaked into a log line) | `app/config.py`, `worker/main.py` | `test_safe_browsing_..._no_key_in_url` |
| Rate limits on public endpoints (login, register, scans, DNS, lab, trace) | `app/security.py`, routers | `test_login_is_rate_limited` |
| **Forward-to-check abuse protection:** answer only Gmail-authenticated senders (no backscatter), never bots/lists/self/auto-mail, loop prevention (`Auto-Submitted`), baseline at first start, 48 h age limit, per-sender and daily caps, unique `(source, source_uid)` so no double reply | `worker/mail_loop.py`, `db/models.py` | `tests/test_mail_loop.py`, `tests/test_duplicate_guard.py` |
| SMTP/POP3 clients refuse control characters (command injection) and send credentials only after TLS | `protocols/smtp_raw.py` | `tests/test_smtp_raw.py` |
| Protocol Lab SMTP can only mail **yourself**, a fixed text, port 587: it cannot be abused as a spam relay | `app/routers/tools.py` | `test_smtp_lab_recipient_is_always_the_sender...` |
| FTP: per-admin account, separate random password (bcrypt), upload-only, jailed, `.eml` ≤10 MB (aborted mid-upload), no symlinks, 3 attempts, localhost-bound | `ftp/*` | `tests/test_ftp.py` |
| Raw e-mail is deleted after 30 days; the forwarder's address is wiped from finished jobs; scans keep only a salted hash | `worker/handlers.py`, `worker/main.py` | `test_purge_old_...`, `test_forward_as_attachment_full_cycle` |
| Report e-mails: HTML escaped, URLs defanged (`hxxp://`), no clickable links, header injection blocked | `reports/*`, `worker/mail_loop.py` | `test_report_escapes_hostile_content...` |
| Docker: ports published on `127.0.0.1` only; `.dockerignore` keeps `.env`, data and keys out of the image | `docker-compose.yml`, `.dockerignore` | build |

## Known limitations (honest list)
* Plain FTP is unencrypted (see `docs/FTP.md`); FTPS needs `pyOpenSSL`, outside the allowed library list.
* Cloaking: a scam site can show our server a harmless page. We report what we saw from our server.
* The rate limiter is in-memory per process (fine for one app process; use a shared store for several).
* Hindi and Marathi texts were authored for this project; have a native speaker review them.
* The text model over-flags Indian transactional mail (see `ml/REPORT.md`); it is a lightly weighted signal.
