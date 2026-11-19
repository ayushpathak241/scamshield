# Syllabus map: Computer Network Technology

Legend: **Live** = the project runs/shows it, **Partly** = visible indirectly, **Theory** = cannot be shown live; see [THEORY.md](THEORY.md).

## Unit I: Networking fundamentals and physical layer
| Topic | Status | Where it appears |
|---|---|---|
| Computer networks, topologies (mesh, star, hierarchical) | **Theory** | THEORY.md §1. Related: DNS is a hierarchy (root → TLD → authoritative), seen in the DNS Inspector's NS answers |
| LAN / MAN / WAN / PAN | **Theory** | THEORY.md §2. Related: a traceroute leaves your LAN, crosses the carrier WAN (hops in the Network tab) |
| Internet vs intranet | **Partly** | `scripts/protocol_demo.py` runs entirely on `127.0.0.1` (an "intranet" of one machine); everything else crosses the internet |
| Client-server vs peer-to-peer | **Live** (client-server) / Theory (P2P) | browser ↔ FastAPI; POP3, SMTP, FTP, DNS clients ↔ servers; our own `protocols/lab_servers.py` and `ftp/server.py` are servers |
| Infrastructure vs ad-hoc mode | **Theory** | THEORY.md §3. (Development used a phone hotspot: an access point you create yourself) |
| OSI and TCP/IP models, layer design issues | **Live** | Report → **Layers** tab maps every check to its OSI/TCP-IP layer and protocol; every module docstring names its layer; ARCHITECTURE.md |
| Transmission media (air, vacuum, Cat5-Cat8, fibre) | **Theory** | THEORY.md §4 |
| Devices: NIC, repeater, bridge, switch, modem, router, gateway, AP | **Partly** | traceroute reveals routers; `route -n get default` shows the gateway (`192.0.0.1`); Wireshark shows NIC-level frames (WIRESHARK.md §0). Theory notes in THEORY.md §5 |

## Unit II: MAC and network layer
| Topic | Status | Where it appears |
|---|---|---|
| IEEE 802.3 Ethernet, Fast / Gigabit / 10-Gigabit | **Partly** / Theory | Wireshark shows the Ethernet II header (MAC addresses, EtherType) of every captured frame; speeds are THEORY.md §6 |
| IEEE 802.11 a/b/g/n/ac, 802.15, 802.15.4, 802.16, **CSMA/CA** | **Theory** | THEORY.md §7: the project runs *over* Wi-Fi but never touches the MAC layer of it |
| Circuit, message and packet switching | **Live** (message + packet) / Theory (circuit) | the Received chain is store-and-forward **message switching** (Headers tab); traceroute and link fetches are **packet switching** (Network tab, Layers tab text); circuit switching THEORY.md §8 |
| IPv4 and IPv6 addressing | **Live** | `analysis/headers.py` `classify_ip` (scope, RFC 1918 ranges, CGNAT, IPv6 ULA, `/24` or `/64` block), `analysis/netsafe.py` (obfuscated and mapped addresses), NAT64 `64:ff9b::` in captures (WIRESHARK.md §0) |
| IP, ICMP | **Live** | `analysis/network.py` (ping via icmplib, traceroute with TTL and "time exceeded"), WIRESHARK.md §5 |

## Unit III: Transport and application layer
| Topic | Status | Where it appears |
|---|---|---|
| TCP and UDP | **Live** | `analysis/dns_raw.py` (UDP, TCP fallback on the TC flag), `analysis/network.py` `check_port` (TCP connect), FTP/POP3/SMTP over TCP; **Protocol Lab** and **DNS Inspector** pages |
| Berkeley sockets | **Live** | `socket`/`ssl`/`struct` used directly in `dns_raw.py`, `protocols/pop3_raw.py`, `protocols/smtp_raw.py`, `protocols/lab_servers.py` |
| Connection establishment and release | **Live** | Protocol Lab → TCP connection check (open / closed=RST / filtered); WIRESHARK.md §1 (SYN, SYN-ACK, ACK, FIN) |
| DNS | **Live** | own resolver `analysis/dns_raw.py` (A, AAAA, MX, TXT, PTR, NS, CNAME, SOA, name compression); **DNS Packet Inspector** (raw bytes, flags, cross-check with dnspython); SPF/DKIM/DMARC lookups |
| FTP | **Live** | `ftp/server.py`, admin FTP drop folder, `docs/FTP.md`, WIRESHARK.md §8 (control vs data connection, PASV) |
| HTTP 1.1 / 1.2 / 2.0 | **Live** (1.1, 2) | `analysis/links.py` records the negotiated version per hop (HTTP/1.1 or HTTP/2 via ALPN). *There is no "HTTP/1.2"*: the real versions are 0.9, 1.0, 1.1, 2 and 3 (THEORY.md §9) |
| HTTPS with SSL/TLS | **Live** | `analysis/tls_cert.py` (certificate, SAN, validity, chain trust, TLS version, cipher, ALPN), Certificate tab; the app itself on HTTPS via mkcert; TLS under POP3S/SMTP STARTTLS (WIRESHARK.md §4) |
| SMTP | **Live** | `protocols/smtp_raw.py` (EHLO, STARTTLS, AUTH LOGIN, MAIL FROM, RCPT TO, DATA, dot-stuffing), Protocol Lab, forward-to-check replies |
| MIME | **Live** | `analysis/mime.py` (tree, charsets, transfer encodings, attachments, `message/rfc822`), Report → MIME tree |
| POP3 | **Live** | `protocols/pop3_raw.py` (USER, PASS, STAT, LIST, UIDL, TOP, RETR, QUIT), Protocol Lab, Gmail polling |
| Webmail | **Live** | **Inbox** page: webmail-style list with risk badges and a safe, sandboxed message view |

## Unit IV: Client-side technologies
| Topic | Status | Where it appears |
|---|---|---|
| HTML5: structure, headings, paragraphs, links, **frames**, lists, tables, **images**, forms | **Live** | semantic landmarks in `app/templates/base.html`; `<iframe sandbox>` e-mail preview in `inbox.js`; tables in every report tab; ordered/unordered lists; forms with labels in home/login/inbox/dns/lab; images: inline SVG score gauge and logo, OpenStreetMap tile images in the hop map |
| CSS3: styles, colours, fonts, alignment | **Live** | `app/static/css/app.css` (custom properties, Grid and Flexbox, media queries, `prefers-color-scheme` dark mode, `prefers-reduced-motion`) |
| JavaScript: DOM, var/let/const, objects and classes, functions, arrow functions, events and listeners, form validation, AJAX | **Live** | `app/static/js/*.js`: `const`/`let` throughout (`var` is explained in THEORY.md §10), `class Tabs` (`home.js`), `class ApiError` (`common.js`), arrow functions and `addEventListener` everywhere, validation in `auth.js`/`home.js`/`inbox.js`, `fetch` (AJAX) in `common.js` `api()` |

## Key teaching points, where to see each
* **Message switching vs packet switching vs circuit switching:** Report → Layers tab (text) and Headers tab (store-and-forward hops).
* **Private vs public IP ranges in headers:** Headers tab (`private`, `public`, `reserved` badges).
* **DNS over UDP with TCP fallback:** DNS Inspector with `google.com` + TXT.
* **TLS protecting POP3/SMTP:** WIRESHARK.md §4 (and §4c to decrypt your own capture).
