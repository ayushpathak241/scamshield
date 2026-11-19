# Wireshark guide: see ScamShield's protocols on the wire

Everything below uses things ScamShield already does, so you capture real traffic with a click or one command.
Wireshark and ChmodBPF are installed (capture works without `sudo`).

## 0. Setup and basics
* **Interfaces.** `Wi-Fi: en0` = traffic to the internet. `Loopback: lo0` = traffic that never leaves your Mac (the offline lab servers).
  Double-click an interface to start; the red square stops.
* **Display filter** (green bar, applied to what you already captured) is what you will use. Press Enter to apply.
* **Follow a conversation:** right-click a packet → *Follow* → *TCP Stream*. Blue = server, red = client.
* **Your network is IPv6-only underneath.** Your Mac's IPv4 gateway is `192.0.0.1` (carrier 464XLAT). IPv4 servers are reached through
  NAT64: in the capture an IPv4 address such as 8.8.8.8 shows up as `64:ff9b::808:808` (the last 32 bits are the IPv4 address in hex:
  `0808:0808` = 8.8.8.8). So use `ip.addr == … || ipv6.addr == …`, or just filter by port (`tcp.port == 995`), which works for both.
* Close other apps/browser tabs first; every background app adds noise. Save a capture with *File → Save As* (`.pcapng`).
  **Never share a capture or key-log file** that includes your mailbox login.

## 1. TCP three-way handshake and teardown
*Syllabus: TCP, Berkeley sockets, connection establishment and release.*
1. Start a capture on `Wi-Fi: en0`.
2. In ScamShield open **Protocol Lab → 1. TCP connection check**, host `smtp.gmail.com`, port `587`, click *Check port*.
3. Filter: `tcp.port == 587 && (tcp.flags.syn == 1 || tcp.flags.fin == 1 || tcp.flags.reset == 1)`

| Point at | What it shows |
|---|---|
| `[SYN]` from your Mac | client picks an initial sequence number (ISN) and proposes a window |
| `[SYN, ACK]` from the server | server's own ISN; `Ack = client ISN + 1` |
| `[ACK]` | handshake complete: the page reports **open** and the connect time (≈ 1 round trip) |
| `[FIN, ACK]` / `[ACK]` | connection release (each direction closes separately) |
| Try port `22` on `example.com` | no answer at all (`filtered`) or `[RST, ACK]` (`closed`): compare the two |

Statistics → *Flow Graph* draws the whole exchange as arrows. Use `Statistics → TCP Stream Graphs` for sequence numbers.

## 2. DNS over UDP, and the TCP fallback
*Syllabus: DNS, UDP, transport layer.*
1. Capture on `en0`. Open **DNS Inspector**, query `gmail.com` type `MX`, *Send query*.
2. Filter: `dns`
3. Click the **query** packet. In the bytes pane, compare with the hex dump on the ScamShield page: same bytes (27 for `gmail.com`, 28 for `google.com`). Point at:
   `Transaction ID` (the random number on the page), `Flags` (`0x0100` = only RD set), `Questions: 1`, the length-prefixed name, `Type MX`.
4. Click the **response**: `QR=1`, `RA=1`, `Answers: 5`. Expand an answer: the name is a **compression pointer** (`0xc00c`), exactly what
   the page explains.
5. **Truncation demo:** query `google.com` type `TXT`. Filter `dns || (tcp.port == 53)`:
   the UDP response has the **TC flag = 1** and few records; then a **TCP SYN to port 53**, and the same query again with a
   **2-byte length prefix** (`Length` field) and all 17 answers. This is the "TCP fallback" from the syllabus.
   (Our resolver sends no EDNS option, so replies over 512 bytes are truncated; browsers/resolvers using EDNS0 avoid it.)

## 3. POP3 and SMTP in clear text (offline lab)
*Syllabus: SMTP, POP3, MIME, application layer.* Real mail servers use TLS, so on the internet you would see only encrypted bytes.
The offline lab uses plain-text servers on your own Mac, so the protocol is readable:

1. Capture on **`Loopback: lo0`** with filter `tcp.port == 1110 || tcp.port == 1025`.
2. Run (it waits for Enter so you can start the capture first):
   ```bash
   cd ~/Documents/Coding/scamshield && source .venv/bin/activate && python scripts/protocol_demo.py --pause
   ```
3. Right-click a POP3 packet → *Follow → TCP Stream*. You can read every line:

| Where | Point at |
|---|---|
| POP3 (port 1110) | `USER student`, `PASS lab-pass` **in clear text** (our log masks it; the wire does not), `STAT`, `LIST`, `RETR`, the closing line `.` |
| SMTP (port 1025) | `EHLO`, `AUTH LOGIN`, `334 VXNlcm5hbWU6` (= base64 of "Username:"), the user name as base64, `MAIL FROM`, `RCPT TO`, `DATA` |
| Base64 is not encryption | decode `c3R1ZGVudA==` : `echo c3R1ZGVudA== | base64 -d` prints `student` |
| Dot-stuffing | the message line `.a line starting with a dot` travels as `..a line…`; the server removes the extra dot |
| Message switching | the message is stored by the SMTP server, then fetched later by POP3: store-and-forward |

## 4. TLS: what encryption hides (and what it does not)
*Syllabus: HTTPS with SSL/TLS, TLS protecting POP3/SMTP.*

### 4a. POP3S (port 995): everything after the handshake is encrypted
1. Capture on `en0`, filter `tcp.port == 995`. In ScamShield: **Protocol Lab → 2. Live POP3 session** (log in first; use the ScamShield Gmail and its app password).
2. Point at: TCP handshake → **Client Hello** (filter `tls.handshake.type == 1`; expand *Extension: server_name* → `pop.gmail.com`, the **SNI**, is still visible; also
   *supported_versions*, *ALPN*) → **Server Hello** (`tls.handshake.type == 2`; chosen version TLS 1.3 and cipher `TLS_AES_256_GCM_SHA384`) → then only `Application Data`.
   You cannot read `USER` or `PASS`: that is the protection. (In TLS 1.3 even the server certificate is encrypted; in TLS 1.2 it was visible.)

### 4b. SMTP submission (port 587): STARTTLS upgrades a plain connection
1. Filter `tcp.port == 587`, then **Protocol Lab → 3. Live SMTP session** (tick nothing: dry run).
2. The **first part is clear text**: `220 smtp.gmail.com ESMTP`, `EHLO`, the server's extension list including `250-STARTTLS`, `STARTTLS`, `220 2.0.0 Ready to start TLS`.
   **Right after that, a TLS Client Hello starts on the same TCP connection**, and everything after is encrypted (`AUTH LOGIN`, the password, the message).
   Note: the server only lists `AUTH` in the *second* EHLO, after TLS. This is why an attacker who can strip the `250-STARTTLS` line
   (a "downgrade attack") matters, and why our client refuses to send credentials unless TLS is active.

### 4c. Decrypt your OWN TLS traffic with a key log (optional, impressive in a demo)
Our Python clients write the TLS secrets to the file named in `SSLKEYLOGFILE` (verified).
1. In Terminal: `export SSLKEYLOGFILE=~/sslkeys.log` and start the capture on `en0`.
2. Run something that uses our TLS clients, e.g. `python scripts/phase1_demo.py 1` (a raw POP3S session to the ScamShield Gmail).
3. Wireshark → *Settings → Protocols → TLS → (Pre)-Master-Secret log filename* → choose `~/sslkeys.log`.
4. The `Application Data` packets now decode: you see `USER …` and `PASS …` **in your own capture**. This proves the data was protected only by
   the TLS keys. **Delete `~/sslkeys.log` and the capture afterwards:** they contain your login. Never share them.

## 5. ICMP: ping and traceroute
*Syllabus: IP, ICMP, network layer, packet switching.*
1. Filter `icmp || icmpv6`. In Terminal: `ping -c 4 8.8.8.8`. (On your carrier network the packets are IPv6/NAT64, so look under `icmpv6` too.)
2. Point at **Echo (ping) request** and **Echo reply** pairs: same `Identifier`, increasing `Sequence number`, the `ttl`, the round-trip time Wireshark computes in the reply.
3. ScamShield's **Network** tab does the same with `icmplib` (ping) and TCP connects to ports 80/443.
4. **Traceroute:** `traceroute -n -q 1 -w 1 -m 8 8.8.8.8`, filter `udp || icmp || icmpv6`. You will see probes with TTL 1, 2, 3 …;
   each router that drops TTL to 0 should answer **ICMP Time Exceeded (type 11)**.
   **On the carrier/phone-hotspot network used for development those replies never arrive** (we measured this: every hop was `*`), so you
   will only see the outgoing probes: that is itself a good observation (the network filters ICMP). On home broadband or campus Wi-Fi you usually get real replies.

## 6. HTTP/2 negotiation (ALPN) and the redirect tracer
1. Filter `tls.handshake.type == 1`, then in ScamShield check a link such as `http://github.com/` (it redirects to HTTPS).
2. First a **plain HTTP** request to port 80 (`GET /` → `301 Moved`; filter `http`), then a TLS connection to port 443.
3. In the Client Hello open *Extension: application_layer_protocol_negotiation*: the offered list is `h2, http/1.1`. The server's choice (`h2`) is in
   TLS 1.3's encrypted part, but the report's Certificate tab shows it (`ALPN h2`), obtained by the same handshake.

## 7. The forward-to-check loop on the wire
Run the worker (`make worker`) and capture on `en0` with `tcp.port == 995 || tcp.port == 587`:
* every ~45 s a short **POP3S** connection to `pop.gmail.com` (the poller; each is: handshake, encrypted login, encrypted `UIDL`, close);
* after you forward a mail, a longer one that downloads it, then an **SMTP + STARTTLS** connection to `smtp.gmail.com:587` carrying the PDF report out.
  Sizes of the `Application Data` records roughly match the mail and the ~6 KB PDF.

## 8. FTP: two connections, clear text, passive mode
*Syllabus: FTP, TCP, client-server.* ScamShield's admin FTP drop folder is plain FTP on `127.0.0.1:2121`, ideal for Wireshark.
1. Capture on **`Loopback: lo0`**, filter `tcp.port == 2121 || tcp.portrange == 30000-30009`.
2. Upload a file with Cyberduck (see `docs/FTP.md`) or Python: `python -c "import ftplib; f=ftplib.FTP(); f.connect('127.0.0.1',2121); f.login('admin1','PASSWORD'); f.storbinary('STOR t.eml', open('tests/fixtures/sample_clean.eml','rb'))"`.
3. Follow the TCP stream of the **control connection** (port 2121): `220` banner, `USER admin1`, `PASS …` **in clear text**, `230 Login successful`,
   `TYPE I`, `EPSV`/`PASV`, then **`227 Entering Passive Mode (127,0,0,1,117,48)`**: the data port is `117*256 + 48 = 30000`.
4. The file itself travels on a **second TCP connection** to that port (a new handshake, then the raw bytes, then FIN); back on the control connection
   you see `STOR t.eml`, `150 Opening data connection`, `226 Transfer complete`. This "out-of-band" control channel is what makes FTP different from HTTP or SMTP.
5. Compare with **active mode** (`ftp.set_pasv(False)`): the *client* sends `PORT 127,0,0,1,x,y` and the *server* connects back to it, which is why firewalls and NAT dislike it.

## Cheat-sheet of display filters
| Goal | Filter |
|---|---|
| SYN / FIN / RST packets | `tcp.flags.syn == 1 \|\| tcp.flags.fin == 1 \|\| tcp.flags.reset == 1` |
| One TCP conversation | `tcp.stream == 3` |
| DNS only / DNS over TCP | `dns` / `tcp.port == 53` |
| Truncated DNS answers | `dns.flags.truncated == 1` |
| TLS Client Hello / Server Hello | `tls.handshake.type == 1` / `tls.handshake.type == 2` |
| See the SNI | `tls.handshake.extensions_server_name` |
| ICMP (IPv4 and IPv6) | `icmp \|\| icmpv6` |
| Time Exceeded only | `icmp.type == 11 \|\| icmpv6.type == 3` |
| Mail ports | `tcp.port in {110 995 25 587 465}` |
| The offline lab | `tcp.port == 1110 \|\| tcp.port == 1025` |
| FTP control + data | `tcp.port == 2121 \|\| tcp.portrange == 30000-30009` |

## Troubleshooting
| Problem | Fix |
|---|---|
| "No interfaces" / permission error | reinstall *ChmodBPF* (Wireshark's `Install ChmodBPF.pkg`), log out and in |
| Loopback capture shows nothing | choose `Loopback: lo0`, not `en0`; run the demo **after** the capture started |
| Too much noise | quit browsers; use the display filters above |
| Packets for 8.8.8.8 do not appear under `ip.addr` | they are NAT64 IPv6 (`64:ff9b::808:808`); filter by port or use `ipv6.addr` |
