# Forward-to-check (email loop)

A user forwards a suspicious email **as an attachment** to the ScamShield Gmail address. Within about a minute the
worker replies with an HTML report (English, Hindi, Marathi) and a PDF.

```
user ──SMTP──▶ Gmail ──POP3S :995──▶ worker (mail poller) ──▶ jobs table ──▶ analysis ──▶ SMTP+STARTTLS :587 ──▶ user
```

## For the user
1. Open the suspicious email in Gmail on a **computer** → ⋮ (More) → **Forward as attachment** → send to the ScamShield address.
   (Outlook: Home → Forward → Forward as Attachment. Apple Mail: Message → Forward as Attachment.)
2. Wait ~1 minute for the reply. A normal forward still works, but the original headers are lost, so SPF/DKIM/DMARC and the
   Received-chain checks are skipped and the report says so.

## For the operator
* Start the worker: `make migrate && make worker`. It prints `forward-to-check mail loop enabled` and, on the very first start,
  `mail poll: {'baseline': N}`: **mail already in the mailbox is marked as seen and never answered**. Forward your test mail
  *after* that line.
* Settings in `.env`: `GMAIL_ADDRESS`, `GMAIL_APP_PASSWORD`, optional `FORWARD_ALLOWED_DOMAINS=vit.edu,gmail.com`,
  `MAIL_POLL_SECONDS` (default 45; Gmail may throttle faster POP polling).

## Safety rules (all tested in `tests/test_mail_loop.py`)
| Rule | Why |
|---|---|
| Reply only if Gmail's own `Authentication-Results` shows DMARC pass (or SPF+DKIM pass) | a forged From must not make us mail a third party (backscatter) |
| Never answer ourselves, no-reply/mailer-daemon, mailing lists, `Auto-Submitted`/`Precedence: bulk` mail | no reply loops; our replies carry `Auto-Submitted: auto-replied` |
| First start: baseline the existing mailbox without downloading it; ignore mail older than 48 h | `recent:` re-lists 30 days of genuine mail from Google, newsletters, etc. |
| 10 replies/hour per sender, 200/day overall, 15 MB message cap, 10 messages per poll | abuse and Gmail SMTP limits (~500/day) |
| Each message remembered by POP3 UIDL; saved before processing | no duplicate or lost mail after a crash |
| Forwarder's address is wiped from the job record after the reply; scans keep only a salted hash | privacy |
| Report HTML is escaped, URLs are defanged (`hxxp://`), no clickable links, headers are sanitised | the report must not become a phishing or injection vector |

## Things learned from the real Gmail account
* Gmail's SMTP refuses executable attachments, even nested inside a forward (`552 5.7.0`): such mails never reach the mailbox.
* Mail you send **to yourself** carries no `Authentication-Results`; the self-test mode (`FORWARD_ALLOW_SELF_REPLY=1`, testing
  only) accepts it. `python scripts/phase8_selftest.py` runs the complete chain against the real mailbox.
* Gmail's POP3 serves each message once per client; `recent:<address>` re-lists the last 30 days. Reconnecting immediately can
  give a transient `-ERR`, so the poller backs off after failures.
* The PDF is English only (reportlab cannot shape Devanagari); Hindi and Marathi are in the HTML part.
