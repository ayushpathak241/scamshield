# Run ScamShield on your Mac (from zero to a working demo)

Every step says what to type, **what you should see**, and what to do if it fails. Use the normal **Terminal** app.
Project folder: `~/Documents/Coding/scamshield` (adjust if yours differs).

## 1. Check the machine
```bash
cd ~/Documents/Coding/scamshield && ./scripts/check_mac.sh
```
Expected: a table where every tool line says `OK` (Homebrew, Python 3.12, Docker, mkcert, nss, MySQL client, Wireshark, Postman, Cyberduck),
`python3 is conda? OK no`, ports 8443/2121/3306 `OK free`, and `OK reachable` for Gmail POP3 (995), SMTP (587) and DNS.
*If a line says `MISSING`:* install it (`brew install <name>` / `brew install --cask <name>`). *If conda is active:* `conda config --set auto_activate false`, quit Terminal with Cmd+Q, reopen.

## 2. Start Docker Desktop (only for the container route)
Open **Docker** from Applications and wait until it says *Engine running*. Check: `docker info | head -3` prints a "Client" and "Server" section.

## 3. Create `.env` and fill in each value
```bash
cp .env.example .env && open -e .env
```
| Value | Where it comes from |
|---|---|
| `GMAIL_ADDRESS`, `GMAIL_APP_PASSWORD` | the **dedicated** Gmail: turn on 2-Step Verification, then <https://myaccount.google.com/apppasswords> → create "ScamShield" (16 characters); in Gmail → Settings → *See all settings* → *Forwarding and POP/IMAP* → **Enable POP**. Never use your personal Gmail. |
| `SAFE_BROWSING_API_KEY` | Google Cloud Console → new project → enable *Safe Browsing API* → Credentials → API key (restrict it to that API). No billing needed. |
| `ABUSECH_AUTH_KEY` | free account at <https://auth.abuse.ch/> (needed for the URLhaus feed) |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | free GeoLite2 account at maxmind.com → *Manage License Keys* |
| `JWT_SECRET` | run `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` and paste the result |
| `MYSQL_ROOT_PASSWORD`, `MYSQL_PASSWORD` | run `openssl rand -hex 16` twice, one for each (container route) |
| `FORWARD_ALLOWED_DOMAINS` | optional, e.g. `vit.edu,gmail.com`: only answer these sender domains |

Save with Cmd+S. `.env` is git-ignored: **never commit or share it.**

## 4. Download the IP geolocation database
```bash
python3 scripts/download_geolite2.py
```
(needs the venv from step 6a first when run natively). Expected: `Saved data/GeoLite2-City.mmdb (49xxx KB)`. *If it says HTTP 401:* wrong account id or licence key.

## 5. HTTPS certificates (so the app runs on https)
```bash
mkcert -install          # once; asks for your Mac password (adds a local CA to the trust store)
make certs
```
Expected: `Created a new certificate valid for the following names ... localhost, 127.0.0.1, ::1` and `Done.` The files go to `certs/` (git-ignored).
Without certificates the app runs on plain `http://localhost:8443`: everything works, only the browser shows no padlock.

## 6. Start everything
**Route A: containers (MySQL 8, app, worker, FTP)**
```bash
make up
```
Expected: `Container ... Healthy`, then `docker compose ps` shows `mysql`, `app`, `worker`, `ftp` running (the first build takes a few minutes).

**Route B: native (SQLite, three Terminal tabs)**
```bash
# 6a. once
make venv && source .venv/bin/activate         # prompt shows (.venv); Homebrew Python 3.12, NOT conda
make migrate                                    # "Running upgrade ... -> ..." lines
make train                                      # optional: retrains the models (minutes, needs ml/data/raw). Saved models in ml/models work without it.
# 6b. tab 1: web app
make dev                                        # https://localhost:8443 (or http:// if no certs)
# 6c. tab 2: worker (analysis, Gmail loop, FTP sweeper)
make worker                                     # "forward-to-check mail loop enabled", "started with 3 job threads"
# 6d. tab 3: FTP drop-folder server (optional)
make ftp                                        # "FTP drop server on 127.0.0.1:2121"
```
Run **only one worker** at a time.

## 7. Create the first admin
```bash
make admin EMAIL=you@example.com      # asks for a password (typing is invisible), then: Admin you@example.com created.
```
Container route: `docker compose exec app python -m app.cli create-admin you@example.com`.

## 8. First scan
Open **https://localhost:8443** (or http://). Click **Try an example scam**, then **Check now**. After a few seconds you see **Scam 100/100**,
ten tabs, and a map on *Headers & hop map*. Log in (top right) and open **Admin** for the dashboard.
Offline sample: upload `tests/fixtures/sample_phish_bank.eml` on the *Upload .eml* tab.

## 9. Test the real e-mail loop
With the worker running, wait for `mail poll: {'baseline': N}` (first start only), then from **your own** address (Gmail on a computer): open a suspicious mail → ⋮ More → **Forward as attachment** → send to the ScamShield Gmail.
Within about a minute you get *"ScamShield result: ..."* with a PDF. A normal forward also works but says header checks were limited.

## 10. Test FTP
Admin page → *FTP drop folder* → **Create / reset FTP password** (shown once). In Cyberduck: *FTP (File Transfer Protocol)*, server `localhost`, port `2121`, user `admin1`, that password; drag in an `.eml`. A row appears on the dashboard. Details: [FTP.md](FTP.md).

## 11. Day-to-day
| Task | Command |
|---|---|
| Stop containers | `make down` |
| Logs | `make logs` (containers) · look at the worker/`make dev` tabs (native) |
| Reset the database (native) | stop everything, `rm data/scamshield.db`, `make migrate` |
| Reset the database (containers) | `make down && docker volume rm scamshield_mysql_data && make up` |
| After a Mac reboot | open Docker Desktop, then `make up` (or re-open the three tabs: `source .venv/bin/activate`, `make dev`, `make worker`, `make ftp`) |
| Update the threat feeds now | automatic hourly by the worker |

## 12. Troubleshooting
| Symptom | Cause and fix |
|---|---|
| `Address already in use` / port 8443, 2121 or 3306 busy | find it: `lsof -nP -iTCP:8443 -sTCP:LISTEN`, stop that process (`kill <PID>`); a leftover `make dev` or container is the usual cause |
| `Cannot connect to the Docker daemon` | Docker Desktop is not running: open it and wait for *Engine running* |
| `python3` points to `/opt/miniconda3/...` or prompt shows `(base)` | `conda config --set auto_activate false`, Cmd+Q Terminal, reopen; use `make venv` (Homebrew Python 3.12) and `source .venv/bin/activate` |
| Gmail login fails (`-ERR`, `AUTH` failed, `Application-specific password required`) | use the **16-character app password**, not your Google password; 2-Step Verification must be on; POP must be enabled in Gmail settings; too many quick reconnects give a transient error: wait a minute |
| Mail loop never replies | worker not running, or you forwarded before the `baseline` line (that mail is ignored: forward again); check the sender passes DMARC (Gmail adds the verdict) |
| Campus Wi-Fi blocks ports 995/587 | switch to the phone hotspot; check `nc -z -G 5 pop.gmail.com 995`; or demo offline with `.eml` samples and `scripts/protocol_demo.py` |
| Browser warns about the certificate | run `mkcert -install` again, restart the browser; or use `http://localhost:8443` |
| `icmplib` / ping / traceroute permission errors | ping works unprivileged on macOS; traceroute falls back to the system `traceroute` automatically; in Docker the container needs the default `NET_RAW` capability |
| Traceroute shows only `*` | your network drops ICMP "time exceeded" (mobile carriers do); not a bug |
| MySQL container not healthy | `docker compose logs mysql`; wrong/empty `MYSQL_*` in `.env`, or an old volume with other passwords: `make down && docker volume rm scamshield_mysql_data && make up` |
| Scans stay `queued` | the worker is not running (`make worker`) |
| `No such user` when making an admin | the account must exist first: register on the site, then `python -m app.cli promote EMAIL`, or use `make admin` |
