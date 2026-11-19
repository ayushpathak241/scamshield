"""Tiny POP3 and SMTP servers for the Protocol Lab and for tests. THEY ARE NOT FOR PRODUCTION USE.

Why they exist:
  * Real mail servers use TLS, so Wireshark only shows encrypted bytes. These servers speak plain text on the loopback
    interface, so every command (USER, PASS, MAIL FROM, ...) can be read in a capture. That is the point of the lab.
  * They let the whole protocol demo run offline (no Gmail, no accounts, no internet), e.g. when campus Wi-Fi blocks ports.
  * Tests use them (the SMTP one can also offer STARTTLS) to check our raw clients without any network.
Lab credentials: user "student", password "lab-pass". The SMTP server keeps what it receives in `server.received`.
"""
import base64
import socketserver
import ssl
import threading

LAB_USER, LAB_PASSWORD = "student", "lab-pass"
LAB_MESSAGE = (b"From: Bank Alerts <alerts@sbi-kyc-update.example>\r\nTo: student@lab.local\r\n"
               b"Subject: URGENT: KYC expiring\r\nDate: Wed, 18 Nov 2026 09:59:50 +0530\r\n\r\n"
               b"Dear customer, verify at http://sbi-kyc-update.example/login\r\n.starts with a dot on purpose\r\n")


class _Base(socketserver.StreamRequestHandler):
    def reply(self, text: str):
        self.wfile.write(text.encode() + b"\r\n")
        self.wfile.flush()

    def line(self) -> str | None:
        raw = self.rfile.readline(4096)
        return raw.decode("utf-8", "replace").rstrip("\r\n") if raw else None


class LabPop3Handler(_Base):
    def handle(self):
        self.reply("+OK ScamShield plain-text POP3 lab ready")
        user_ok = False
        authed = False
        while (cmd := self.line()) is not None:
            verb, _, arg = cmd.partition(" ")
            verb = verb.upper()
            if verb == "USER":
                user_ok = arg == LAB_USER
                self.reply("+OK send PASS")
            elif verb == "PASS":
                authed = user_ok and arg == LAB_PASSWORD
                self.reply("+OK welcome" if authed else "-ERR invalid credentials")
            elif not authed and verb != "QUIT":
                self.reply("-ERR authenticate first")
            elif verb == "STAT":
                self.reply(f"+OK 1 {len(LAB_MESSAGE)}")
            elif verb == "LIST":
                self.reply(f"+OK\r\n1 {len(LAB_MESSAGE)}\r\n.")
            elif verb == "UIDL":
                self.reply("+OK\r\n1 LabId0001\r\n.")
            elif verb in ("RETR", "TOP"):
                body = LAB_MESSAGE if verb == "RETR" else LAB_MESSAGE.split(b"\r\n\r\n")[0] + b"\r\n"
                stuffed = b"\r\n".join((b"." + ln) if ln.startswith(b".") else ln for ln in body.rstrip(b"\r\n").split(b"\r\n"))
                self.wfile.write(b"+OK message follows\r\n" + stuffed + b"\r\n.\r\n")
                self.wfile.flush()
            elif verb == "QUIT":
                self.reply("+OK bye")
                return
            else:
                self.reply("-ERR unknown command")


class LabSmtpHandler(_Base):
    def handle(self):
        server = self.server
        self.reply("220 lab.local ESMTP ScamShield plain-text lab")
        sender, recipients, authed = None, [], False
        while (cmd := self.line()) is not None:
            verb = cmd.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                lines = ["250-lab.local greets you"]
                if server.tls_context and not isinstance(self.request, ssl.SSLSocket):
                    lines.append("250-STARTTLS")
                lines += ["250-AUTH LOGIN", "250-8BITMIME", "250 SIZE 1048576"]
                self.wfile.write(("\r\n".join(lines) + "\r\n").encode())
                self.wfile.flush()
            elif verb == "STARTTLS" and server.tls_context:
                self.reply("220 Ready to start TLS")
                self.request = server.tls_context.wrap_socket(self.request, server_side=True)
                self.rfile, self.wfile = self.request.makefile("rb"), self.request.makefile("wb", 0)
            elif verb == "AUTH" and "LOGIN" in cmd.upper():
                self.reply("334 VXNlcm5hbWU6")
                user = base64.b64decode(self.line() or "").decode("utf-8", "replace")
                self.reply("334 UGFzc3dvcmQ6")
                password = base64.b64decode(self.line() or "").decode("utf-8", "replace")
                authed = (user, password) == (LAB_USER, LAB_PASSWORD)
                self.reply("235 2.7.0 Authentication successful" if authed else "535 5.7.8 Authentication failed")
            elif verb == "MAIL":
                if not authed:
                    self.reply("530 5.7.0 Authentication required")
                else:
                    sender, recipients = cmd.split(":", 1)[1].strip(" <>"), []
                    self.reply("250 2.1.0 Sender ok")
            elif verb == "RCPT":
                recipients.append(cmd.split(":", 1)[1].strip(" <>"))
                self.reply("250 2.1.5 Recipient ok")
            elif verb == "DATA":
                self.reply("354 End data with <CR><LF>.<CR><LF>")
                lines = []
                while (ln := self.line()) is not None and ln != ".":
                    lines.append(ln[1:] if ln.startswith("..") else ln)  # undo dot-stuffing
                server.received.append({"from": sender, "to": recipients, "data": "\r\n".join(lines)})
                self.reply("250 2.0.0 Message accepted")
            elif verb == "RSET":
                sender, recipients = None, []
                self.reply("250 2.0.0 Reset")
            elif verb == "NOOP":
                self.reply("250 2.0.0 OK")
            elif verb == "QUIT":
                self.reply("221 2.0.0 Bye")
                return
            else:
                self.reply("502 5.5.2 Command not recognised")


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # a client that aborts (e.g. refuses our certificate) is normal in tests: no stack trace


def start_server(handler, host: str = "127.0.0.1", port: int = 0, tls_context: ssl.SSLContext | None = None):
    """Start a lab server in a background thread. Returns the server (its `.server_address[1]` is the real port)."""
    server = _Server((host, port), handler)
    server.tls_context = tls_context
    server.received = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
