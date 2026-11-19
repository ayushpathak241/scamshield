# 40 likely viva questions, with short answers grounded in this project

**Project and design**
1. **What problem does ScamShield solve?** Ordinary users cannot read headers or judge links; it returns Safe/Suspicious/Scam, a 0-100 score, reasons in English/Hindi/Marathi and a complaint summary for cybercrime.gov.in/1930. (`analysis/risk.py`, `analysis/complaint.py`)
2. **Why a separate worker and a jobs table, not a queue server?** Network checks take seconds; the web process must stay responsive. A MySQL table gives atomic claims, retries and visibility with no extra software. A job is claimed by one `UPDATE ... WHERE status='queued'` and the row count must be 1. (`worker/queue.py`)
3. **Why write your own DNS/POP3/SMTP clients?** The course is about protocols: they show raw bytes and conversations. Libraries (`dnspython`, `poplib`, `smtplib`) are used as cross-checks or for robustness. (`analysis/dns_raw.py`, `protocols/`)

**Layers, switching, addressing**
4. **Which layer is each check?** Report → Layers tab: DNS/HTTP/SMTP/POP3/FTP are application layer; TLS sits between application and transport; TCP/UDP transport; IP/ICMP network. (`app/static/js/report.js` LAYERS)
5. **Message vs packet vs circuit switching?** E-mail is store-and-forward message switching (each `Received:` hop stores and forwards the whole message); traceroute/HTTP use packet switching; circuit switching reserves a path for a whole call (old telephone). (Headers tab)
6. **Public vs private IPs?** RFC 1918 ranges (10/8, 172.16/12, 192.168/16), IPv6 ULA fc00::/7 and CGNAT 100.64/10 are not routable on the Internet; `classify_ip` labels each hop. (`analysis/headers.py`)
7. **What is NAT64/464XLAT, and where did you see it?** On the carrier network the Mac has IPv4 only through translation: 8.8.8.8 appears as `64:ff9b::808:808` in Wireshark; the IPv4 gateway is `192.0.0.1`. (WIRESHARK.md §0)

**Transport**
8. **TCP three-way handshake?** SYN (client ISN) → SYN-ACK (server ISN, ack = client ISN+1) → ACK. The port check does a real `connect()` and reports open (handshake done), closed (RST) or filtered (no reply). (`analysis/network.py` `check_port`)
9. **Why does DNS use UDP, and when TCP?** One small request/response is cheaper over UDP. If the answer exceeds 512 bytes (no EDNS) the server sets the **TC** flag and we repeat over TCP with a 2-byte length prefix. Demo: `google.com` TXT. (`analysis/dns_raw.py`)
10. **What are Berkeley sockets?** The API (`socket`, `connect`, `send`, `recv`) used by all our clients and servers; no HTTP library hides the protocol in the raw clients.
11. **How does connection release work?** FIN/ACK in each direction; RST aborts. Visible in Wireshark §1.

**DNS and e-mail authentication**
12. **How does your resolver build a query?** 12-byte header (ID, flags=RD, counts) + question (length-prefixed labels, QTYPE, QCLASS) using `struct.pack("!HHHHHH")`; responses are parsed including **name compression** (pointer `0xC0xx`) with a loop guard.
13. **SPF vs DKIM vs DMARC?** SPF: which IPs may send for the envelope domain. DKIM: a cryptographic signature checked with a public key in DNS. DMARC: the From-domain owner's policy plus *alignment* with SPF/DKIM domains. (`analysis/auth_checks.py`)
14. **How do you know the sending IP?** The last public IP in the oldest-first `Received` chain, i.e. where the mail entered the recipient's system; the IP inside parentheses is preferred over the forgeable HELO. (`pick_sending_hop`, `_extract_ip`)
15. **What is reverse DNS / FCrDNS?** PTR of the IP, then the A/AAAA of that name must contain the IP again; otherwise the PTR can be faked by the IP's owner. (`check_ptr`)
16. **Why compare with Gmail's Authentication-Results?** It is the receiving server's own verdict; our independent result must agree (it did on real mail), which validates the code.

**Web, TLS, redirects**
17. **How do you detect HTTP/2?** The TLS handshake offers ALPN `h2, http/1.1`; httpx reports the negotiated version per hop. (`analysis/links.py`, Certificate tab)
18. **What do you check in a certificate?** Issuer/subject, SAN match for the host, validity dates and age, self-signed, TLS version/cipher, and whether a normal browser would trust it: two handshakes, one unverified to read bad certs, one verified. (`analysis/tls_cert.py`)
19. **What is SSRF and how do you stop it?** A link could make *our* server fetch `127.0.0.1` or cloud metadata. We resolve the host ourselves, refuse non-public addresses (including `2130706433`, `0x7f.1`, `::ffff:10.0.0.1`), connect to the validated IP (anti DNS-rebinding) and allow only ports 80/443/8080/8443, on **every** redirect hop. (`analysis/netsafe.py`)
20. **Why `follow_redirects=False`?** So each hop can be SSRF-checked and recorded (status, `Location`, HTTP version) before we follow it.
21. **How does traceroute work?** Packets with TTL 1, 2, 3...; the router that decrements TTL to 0 answers ICMP *time exceeded*, revealing one hop. On the hotspot those replies never arrive, so the report says so instead of showing an empty list. (`analysis/network.py`)

**Mail protocols**
22. **POP3 vs IMAP?** POP3 downloads messages (simple: USER/PASS/STAT/LIST/UIDL/RETR/QUIT); IMAP keeps them on the server with folders and flags. Gmail serves each message once per POP client, so we log in as `recent:addr` and remember each UIDL. (`worker/mail_loop.py`)
23. **STARTTLS vs implicit TLS?** STARTTLS upgrades a plain connection on the same TCP connection (port 587); implicit TLS is TLS from byte 1 (465/995). Our SMTP client refuses `AUTH` before TLS, defeating a downgrade that strips `250-STARTTLS`. (`protocols/smtp_raw.py`)
24. **What is dot-stuffing?** In `DATA`, a line that is just `.` ends the message, so real lines starting with `.` get a second dot and the receiver removes it. Tested against a real server. 
25. **Is base64 in `AUTH LOGIN` secure?** No, it is encoding, not encryption: decode `c3R1ZGVudA==` yourself. Security comes from TLS around it. (WIRESHARK.md §3)
26. **What is MIME?** A way to carry text, HTML, attachments and nested messages in e-mail: headers like `Content-Type`, `Content-Transfer-Encoding` (base64, quoted-printable), `multipart/*` boundaries, `message/rfc822` for forwarded mail. (`analysis/mime.py`)
27. **Why must users forward as an attachment?** A normal forward rewrites the headers, so SPF/DKIM and the delivery path are lost; the attachment keeps the original `message/rfc822`. A normal forward still works with a "limited" notice.
28. **How do you avoid being a spam robot?** We reply only to senders Gmail has authenticated (no backscatter), never to bots/lists/ourselves, set `Auto-Submitted: auto-replied` (loop prevention), cap replies per sender/day, and a unique `(source, source_uid)` guarantees one reply even with two pollers. (`worker/mail_loop.py`, `db/models.py`)

**Detection logic and ML**
29. **How does the BK-tree work?** A tree where each child edge is the Levenshtein distance to its parent; by the triangle inequality a search for distance ≤ d only visits children whose edge is in [dist-d, dist+d], so most words are skipped. Levenshtein itself is a two-row dynamic programme. (`analysis/lookalike.py`)
30. **How do you detect homoglyphs?** A *skeleton*: map confusable letters (Cyrillic а→a, ο→o), `rn`→`m`, `1`/`i`→`l`, `0`→`o`, then compare with the brand; plus mixed-script and punycode checks.
31. **Why check domain age (RDAP)?** Scam sites are usually days old. RDAP is the JSON-over-HTTPS successor of WHOIS; IANA's bootstrap file maps each TLD to its registry. (`analysis/rdap.py`)
32. **What ML models did you compare and which won?** TF-IDF + logistic regression, naive Bayes, linear SVM, random forest with stratified 5-fold CV; linear SVM won (F1 0.981). For URLs: 53 lexical features + random forest, evaluated by domain. (`ml/REPORT.md`)
33. **Why is ML only a small part of the score?** Honest evaluation: on SpamAssassin hard-ham 10 % false alarms and on Indian-style messages 65 % accuracy, because public data has no Indian bank/OTP mail. It is capped (max ~25 points), cut to 30 % for verified senders, and can never make a Scam alone. (`analysis/risk.py`)
34. **What problem did you find in the URL data?** 80 % of bare-domain URLs were phishing, so the first model flagged 88 % of official homepages; we balanced the bare-domain share (false positives → 0 %). Lesson: check evaluation against independent data.
35. **How is the verdict explained?** Every flag adds points and a sentence in English/Hindi/Marathi; per-category caps stop noise adding up; trust signals subtract (verified official sender -30); threat-intel hits force ≥ 90. (`analysis/risk.py`, `analysis/i18n.py`)

**Web security and client side**
36. **How do you stop XSS from a hostile e-mail?** nh3 strips scripts/styles/images/forms/targets; the preview is an `<iframe sandbox>` with its own CSP; the page CSP forbids inline scripts; the JS never uses `innerHTML`. (`app/routers/inbox.py`, tests)
37. **How are passwords and sessions protected?** bcrypt hashes, identical error and timing for unknown users, JWT with expiry, role read from the DB, httpOnly cookie plus a CSRF header, rate limits. (`app/security.py`)
38. **Show AJAX in your code.** `api()` in `app/static/js/common.js` uses `fetch` with JSON and the CSRF header; pages update the DOM from the response without reloading. Classes: `Tabs`, `ApiError`.

**FTP, limits, reflection**
39. **How does FTP work and why is yours restricted?** Two TCP connections: control (commands, port 2121) and a new data connection per transfer to the port announced in the reply to PASV. Plain FTP sends passwords in clear text, so ours is localhost-only, upload-only, jailed, with a separate per-admin password and a size limit enforced during upload. (`ftp/server.py`, `docs/FTP.md`)
40. **What would you improve?** FTPS (needs pyOpenSSL), Indian-language training data for the text model, defence against cloaking (render in a sandboxed headless browser), a shared rate-limit store, native-speaker review of Hindi/Marathi, IMAP IDLE instead of polling.

*Trick question:* **"HTTP/1.2?"** There is none: HTTP/1.0, 1.1, 2 and 3 exist.
