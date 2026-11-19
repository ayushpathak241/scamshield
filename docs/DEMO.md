# 10-minute live demo script

**Before you start (2 min, off-stage):** everything running (see DEMO_DAY_CHECKLIST.md), logged in as admin, browser at the home page, Terminal visible with the worker log,
the ScamShield Gmail open in another tab. **Forward a real suspicious mail as an attachment at minute 1** so the reply arrives while you talk.

| Time | Do | Say (key points) |
|---|---|---|
| 0:00 | Home page | Social impact: fake KYC, courier-fee and lottery scams hit people daily; spam filters miss them; users cannot read headers. ScamShield gives **Safe / Suspicious / Scam, 0-100, reasons in English, Hindi, Marathi**, free (₹0) |
| 1:00 | In Gmail: forward a suspicious mail **as attachment** to the ScamShield address (⋮ → Forward as attachment) | "Channel 1: forward-to-check. A worker polls Gmail over **POP3S port 995**; the reply will come over **SMTP + STARTTLS port 587**." |
| 1:30 | Click **Try an example scam** → **Check now** | Real analysis, not a mock. Scan runs in a **separate worker process**, jobs stored in MySQL |
| 2:00 | Report: banner, gauge, switch language to Hindi/Marathi | "Every point of the score has a reason." Show reasons: look-alike domain, display-text mismatch, Reply-To mismatch |
| 3:00 | Tab **Headers & hop map** | **Received** chain = e-mail **store-and-forward (message switching)**; private vs public IPs; map from GeoLite2 |
| 3:45 | Tab **Authentication** | SPF, DKIM, DMARC are **DNS look-ups** made with **our own resolver**; compare with Gmail's own verdict |
| 4:30 | Tabs **Links & redirects**, **Certificate**, **Layers** | redirect chain traced server-side (**SSRF-guarded**, GET only); **HTTP/2 via ALPN**; TLS cert age/trust; Layers tab maps checks to OSI layers and protocols |
| 5:30 | **DNS Inspector**: `google.com` + `TXT` | raw bytes coloured by field; UDP answer **truncated (TC flag)** → **retried over TCP**; matches dnspython (green badge). Optional: Wireshark on the same query |
| 7:00 | Back to Gmail: the **report e-mail has arrived** (HTML in 3 languages + PDF) | Real end-to-end loop; safety: only Gmail-authenticated senders, loop prevention, caps |
| 8:00 | **Protocol Lab**: port check `smtp.gmail.com` 587 (open/handshake); POP3 session or the offline `protocol_demo.py` | our **raw POP3/SMTP clients on sockets**; passwords masked in logs; TLS hides the payload |
| 8:45 | **Inbox** page (connect mailbox) → open a mail → scan | webmail-style; message shown in **sandboxed iframe**, scripts removed |
| 9:15 | **Admin** → FTP drop folder: drag an `.eml` in Cyberduck → row appears | bulk channel; **FTP = two connections** (control 2121, data 30000-30009) |
| 9:45 | Wrap-up | Safety rules (no JS, SSRF guard, attachments only hashed, secrets in .env); honest limits (text model over-flags Indian mail; plain FTP is localhost-only); ~330 tests |

## Backup plan
| Problem | Fix |
|---|---|
| Campus Wi-Fi blocks ports 995/587 or DNS | switch the Mac to your **phone hotspot** (verified: ports 995, 587 and UDP 53 work on it). Check first: `nc -z -G 5 pop.gmail.com 995` |
| No internet at all | `SCAN_OFFLINE=1`/`FTP_OFFLINE=1` in `.env`, restart worker; upload `tests/fixtures/sample_phish_bank.eml` and `sample_clean.eml` (labelled synthetic); run `python scripts/protocol_demo.py` (POP3+SMTP on localhost) |
| Forward-to-check reply is slow | show the worker log (`mail poll: {'fetched': 1, 'queued': 1}`) and the previous reply already in Gmail |
| Worker/server crashed | have 3 Terminal tabs pre-labelled: `make dev`, `make worker`, `make ftp`; restart the tab |
| Map tiles do not load | the table above the map has the same data; tiles need internet |
| Traceroute shows only `*` | expected on carrier networks (they drop ICMP time-exceeded); the report says so; show ping and port checks instead |
| Everything fails | screenshots/video of a good run, kept in a folder named `demo-backup` |
