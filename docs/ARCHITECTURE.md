# Architecture

## 1. Components and protocols (every arrow shows protocol and port)
```mermaid
flowchart LR
  user([User / browser])
  mailclient([User's mail client])
  ftpclient([Admin's FTP client<br/>Cyberduck])
  subgraph mac[ScamShield on your Mac / Docker Compose]
    app[app<br/>FastAPI + Jinja + static JS<br/>:8443]
    worker[worker<br/>job threads + mail poller + FTP sweeper]
    ftp[ftp<br/>pyftpdlib<br/>:2121 + 30000-30009]
    db[(MySQL 8 :3306<br/>SQLite in dev)]
    drop[[ftp_drop/ folders]]
    geo[(GeoLite2 .mmdb)]
  end
  gmail[(Gmail<br/>pop.gmail.com / smtp.gmail.com)]
  dns[[Public DNS resolvers<br/>8.8.8.8 / 1.1.1.1]]
  web[[Suspicious web servers]]
  rdap[[RDAP registries]]
  feeds[[Safe Browsing / OpenPhish / URLhaus]]
  userbox[[User's own mailbox<br/>Inbox + POP3 lab pages]]

  user -- "HTTPS :8443 (TLS 1.3)" --> app
  app -- "SQL over TCP :3306" --> db
  worker -- "SQL over TCP :3306 (jobs table)" --> db
  mailclient -- "SMTP: forward as attachment" --> gmail
  worker -- "POP3S :995 (TLS), poll every 45 s" --> gmail
  worker -- "SMTP + STARTTLS :587 (reply with PDF)" --> gmail
  ftpclient -- "FTP control :2121 + data :30000-30009 (plain)" --> ftp
  ftp -- "SQL :3306 (accounts, queue scans)" --> db
  ftp -- "writes .eml" --> drop
  worker -- "sweeps every 30 s" --> drop
  worker -- "DNS UDP/TCP :53 (own resolver)" --> dns
  worker -- "HTTP :80 / HTTPS :443 (GET only, SSRF-guarded, ALPN h2/http1.1)" --> web
  worker -- "TLS handshake :443 (certificate)" --> web
  worker -- "ICMP echo, TCP connect :80/:443" --> web
  worker -- "HTTPS (RDAP)" --> rdap
  worker -- "HTTPS (feeds, Safe Browsing API)" --> feeds
  worker -- "reads" --> geo
  app -- "POP3S :995 (Inbox page, password in memory only)" --> userbox
  app -- "SMTP + STARTTLS :587 (Lab page: test mail to yourself)" --> userbox
```

## 2. Layers inside the code
```
 app/pages.py + templates + static/js        browser UI (HTML5, CSS3, vanilla JS modules, fetch/AJAX, Leaflet map)
 app/routers/*  (auth, scans, inbox, tools, admin) + app/security.py         HTTP API, JWT, rate limits, CSRF header
 app/services/* (intake, scans, ftp_accounts)                                 use-cases shared by API, worker and FTP
 worker/*       queue.py (jobs table), handlers.py, mail_loop.py, ftp_watcher.py, main.py
 analysis/*     pipeline.py runs every check, risk.py combines them, i18n.py explains in EN/HI/MR
 protocols/*    pop3_raw.py, smtp_raw.py, lab_servers.py   (sockets + ssl; used by Protocol Lab and Inbox)
 db/*           SQLAlchemy models + Alembic migrations (MySQL 8 in Docker, SQLite natively)
```

## 3. Data flow: forward-to-check (the flagship path)
```mermaid
sequenceDiagram
  autonumber
  participant U as User (Gmail)
  participant G as Gmail
  participant P as worker: mail poller
  participant Q as jobs table
  participant W as worker: job thread
  participant A as analysis pipeline
  U->>G: forward suspicious mail AS ATTACHMENT (message/rfc822)
  P->>G: POP3S :995  USER recent:addr / PASS / UIDL / RETR
  P->>P: baseline? age? authenticated (Gmail's DMARC/SPF+DKIM verdict)? not a bot/list/self? rate limits?
  P->>Q: INSERT scan + job (UNIQUE source_uid: a race loser queues nothing)
  W->>Q: claim job (atomic UPDATE ... WHERE status='queued'), scan jobs before housekeeping
  W->>A: extract the inner message, then headers / DNS auth / links / TLS / ping / RDAP / feeds / ML
  A-->>W: risk score + reasons (EN/HI/MR) + per-check details
  W->>Q: store results, enqueue send_report job
  W->>G: SMTP + STARTTLS :587  HTML report + PDF (Auto-Submitted: auto-replied)
  G-->>U: report e-mail within about a minute
```

## 4. Why these design choices (short, for the viva)
* **Separate worker process, jobs in the database:** slow network checks never block web requests; MySQL gives atomic claims and retries without extra software. A job is claimed by one `UPDATE ... WHERE status='queued'` whose row count must be 1.
* **Own DNS/POP3/SMTP clients:** the course is about protocols; the clients show raw bytes and conversations. `dnspython`, `poplib`, `smtplib` are used as cross-checks or for robustness in production paths.
* **Risk engine = points with reasons, caps, trust signals:** explainable by construction; no black box decides a verdict (ML is a weak, lightly weighted signal).
* **SSRF guard on every outbound fetch:** resolve once, refuse non-public addresses, connect to the validated IP (pinning), allow only web ports.
* **Database-level uniqueness** guarantees one processing and one reply per mail even with two pollers.
