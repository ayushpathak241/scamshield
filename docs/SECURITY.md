# Security rules (implemented in code, each with tests)

| Rule | Where | Test |
|---|---|---|
| Never run untrusted JavaScript; email HTML is only shown sanitised (nh3) in a script-less `<iframe sandbox>` | Phase 9 (frontend) | planned |
| Suspicious links fetched server-side only, GET only, never submit forms or download files | `analysis/links.py` | `test_body_capped_and_files_not_downloaded` |
| `follow_redirects=False`; we follow each hop ourselves; max 10 hops, 5 s per hop, 30 s total, 1 MB body | `analysis/links.py` | `test_loop_and_max_hops`, `test_body_capped...` |
| Generic User-Agent | `analysis/links.py` | `test_follows_redirect_chain...` |
| SSRF: refuse private, loopback, link-local, CGNAT, reserved, IPv4-mapped and obfuscated (decimal/hex/octal) addresses; checked on EVERY hop, including redirects | `analysis/netsafe.py` | `test_netsafe.py`, `test_redirect_into_private_network_blocked` |
| DNS-rebinding defence: we resolve once, validate, then connect to that IP (Host header + SNI carry the name) | `analysis/links.py`, `tls_cert.py` | by construction |
| Only web ports (80/443/8080/8443) probed on link hosts | `analysis/netsafe.py` | `test_disallowed_port_and_scheme_blocked` |
| Response body read only for uncompressed `text/*` (avoids decompression bombs); searched with regexes, never rendered | `analysis/links.py` | `test_body_capped...` |
| Attachments are never opened or executed, only hashed + first bytes read | `analysis/mime.py` | `test_attachment_flags` |
| POP3 password only in memory, masked in logs, no DB column for it | `protocols/pop3_raw.py` | `test_full_session_and_log_masks_password` |
| Secrets live in `.env` (git-ignored); `.env.example` has placeholders | repo root | `git ls-files` check |

Known limitation: a scam site that answers differently to our server than to a human
(cloaking) can hide its real page; ScamShield reports what it saw from our server.
