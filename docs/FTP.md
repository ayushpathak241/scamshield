# FTP drop folder (bulk scanning for admins)

Admins can drop saved `.eml` files into a personal FTP folder. Each file is scanned automatically and its result shows in the
**Admin dashboard → FTP drop folder** (with a link to the full report).

```
FTP client ──control :2121 + data :30000-30009──▶ ftp server ──▶ ingest ──▶ jobs table ──▶ worker (analysis) ──▶ dashboard
                                                   ▲                                   ▲
                                                   └── worker sweeper (every 30 s) ────┘  safety net for missed files
```

## Quick start (native, on your Mac)
```bash
cd ~/Documents/Coding/scamshield && source .venv/bin/activate
make migrate
make admin EMAIL=you@example.com          # once: creates an admin (asks for a password); or use an existing admin
make worker                               # tab 1
make dev                                  # tab 2
make ftp                                  # tab 3: the FTP server on 127.0.0.1:2121
```
Then in the browser: **Admin → FTP drop folder → Create / reset FTP password**. The password is shown **once**; copy it.
(Command-line alternative: `make ftp-account EMAIL=you@example.com`.)

## Connect with Cyberduck
1. Cyberduck → **Open Connection**. Top menu: **FTP (File Transfer Protocol)**.
2. Server `localhost`, Port `2121`, Username `admin1` (shown on the dashboard), Password = the one you copied.
3. Connect (accept the "unsecured FTP" notice: it never leaves your Mac). Drag `.eml` files in.
4. The file disappears from the folder within seconds (it is moved to `processed/`) and a row appears on the dashboard:
   queued → running → verdict. Click **report** for details.

Sample files to try: `tests/fixtures/sample_phish_bank.eml`, `tests/fixtures/sample_clean.eml`.
Set `FTP_OFFLINE=1` in `.env` for fast scans without live network checks (handy when the network blocks ports).

## What is enforced
| Rule | Where |
|---|---|
| One FTP account per **admin**; its password is random, separate from the web password, shown once, stored only as a bcrypt hash; rotating/disabling takes effect on the next login | `app/services/ftp_accounts.py` |
| **Upload-only** (permissions `elw`: cd, list, store). No download, delete, rename, mkdir or chmod | `ftp/server.py` |
| Jailed in `ftp_drop/admin<ID>/`; `..` and absolute paths cannot escape; symlinks are never followed | pyftpdlib + `ftp/ingest.py` |
| Only `.eml`, ≤ 10 MB (**aborted while uploading**, partial file deleted), must look like an e-mail, duplicates skipped, 200 files/hour | `ftp/ingest.py`, `LimitedDTPHandler` |
| 3 login attempts, 5 connections per IP, 50 total, 120 s idle timeout; passwords never logged | `DropHandler` |
| Listens on `127.0.0.1` only; Docker publishes the ports on `127.0.0.1` only | `FTP_HOST`, `docker-compose.yml` |
| Rejected files are deleted; accepted ones are only **parsed** by the analysis worker, never opened or executed | `ftp/ingest.py` |

## Honest limitations
* **Plain FTP is not encrypted**: the password and the files cross the network in clear text. That is why it is bound to localhost and why the
  account is upload-only with a separate password. To use it from another machine, tunnel it:
  `ssh -L 2121:127.0.0.1:2121 -L 30000-30009:127.0.0.1:30000-30009 user@server` (or a VPN).
  FTP over TLS (FTPS) would fix this, but `pyftpdlib` needs the extra `pyOpenSSL` package for it, which is outside this project's library list.
* Passive mode needs the 30000-30009 range reachable; behind Docker/NAT set `FTP_MASQUERADE_ADDRESS` to the address clients should connect to.
* A file that is rejected is deleted without a message in the client (FTP has no good way to report it); the server log says why.

## Syllabus link
FTP uses **two TCP connections**: the control connection (commands, port 2121 here) and a separate data connection per transfer,
opened to a port announced in the reply to `PASV`. See `docs/WIRESHARK.md` section 8 for the capture walk-through.
