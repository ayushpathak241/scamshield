"""Minimal SMTP client written directly on socket + ssl.

Standards: RFC 5321 (SMTP), RFC 3207 (STARTTLS), RFC 4954 (AUTH). Layers: application protocol (SMTP) over
TCP (transport), upgraded in place to TLS. Used by the Protocol Lab page; the production forward-to-check
replies use the standard-library smtplib for robustness, and both paths are kept working.

A typical submission session (port 587):
    S: 220 smtp.example ESMTP                  C: EHLO scamshield.local
    S: 250-smtp.example / 250-STARTTLS ...     C: STARTTLS         S: 220 Ready to start TLS   (TLS handshake)
    C: EHLO ...  (again, over TLS)             C: AUTH LOGIN       S: 334 VXNlcm5hbWU6  ("Username:" in base64)
    C: <base64 user>   S: 334 UGFzc3dvcmQ6     C: <base64 password>   S: 235 Accepted
    C: MAIL FROM:<a@x>   C: RCPT TO:<b@y>      C: DATA   S: 354   C: <message> CRLF.CRLF   S: 250 OK    C: QUIT

Every command and reply is recorded in `client.log` (the password line is masked) so it can be shown in the UI.
Safety: arguments containing control characters are refused (SMTP command injection), credentials are never sent
before TLS is active, and message size and line length are capped.
"""
import base64
import socket
import ssl

MAX_MESSAGE_BYTES = 1024 * 1024
MAX_LINE = 4096


class SmtpError(Exception):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def _safe_arg(value: str, what: str) -> str:
    """Refuse CR/LF and other control characters: they would let an attacker inject extra SMTP commands."""
    if not value or len(value) > 254 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise SmtpError(f"invalid {what}")
    return value


def _address(addr: str, what: str) -> str:
    addr = _safe_arg(addr, what)
    if any(c in addr for c in "<>\" ") or addr.count("@") != 1:
        raise SmtpError(f"invalid {what}")
    return addr


class Smtp:
    def __init__(self, host: str, port: int = 587, timeout: float = 15, implicit_tls: bool = False,
                 connect_ip: str | None = None, context: ssl.SSLContext | None = None,
                 local_name: str = "scamshield.local", allow_insecure_auth: bool = False):
        # connect_ip: connect to an already-validated address while TLS still verifies the certificate for `host`
        self.host, self.port, self.timeout, self.implicit_tls = host, port, timeout, implicit_tls
        self.connect_ip, self.local_name, self.allow_insecure_auth = connect_ip, local_name, allow_insecure_auth
        self._context = context
        self.log: list[tuple[str, str]] = []
        self.capabilities: dict[str, str] = {}
        self.tls = False
        self._sock = None
        self._file = None

    # --- connection ------------------------------------------------------------------------------------------
    def _wrap(self, sock: socket.socket) -> ssl.SSLSocket:
        context = self._context or ssl.create_default_context()  # verifies the certificate chain and the host name
        return context.wrap_socket(sock, server_hostname=self.host)

    def connect(self) -> str:
        sock = socket.create_connection((self.connect_ip or self.host, self.port), timeout=self.timeout)  # TCP handshake
        if self.implicit_tls:  # port 465 style: TLS from the first byte
            sock = self._wrap(sock)
            self.tls = True
        self._sock, self._file = sock, sock.makefile("rb")
        code, lines = self._read_reply()
        if code != 220:
            raise SmtpError(f"unexpected greeting: {code}", code)
        return lines[0]

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        for obj in (self._file, self._sock):
            try:
                if obj:
                    obj.close()
            except OSError:
                pass
        self._file = self._sock = None

    # --- low-level I/O -------------------------------------------------------------------------------------------
    def _read_reply(self) -> tuple[int, list[str]]:
        """A reply is one or more lines 'CODE-text' ... 'CODE text' (a space after the code marks the last line)."""
        lines: list[str] = []
        while True:
            raw = self._file.readline(MAX_LINE + 1)
            if not raw:
                raise SmtpError("connection closed by server")
            if len(raw) > MAX_LINE:
                raise SmtpError("reply line too long")
            line = raw.rstrip(b"\r\n").decode("utf-8", "replace")
            self.log.append(("S", line))
            if len(line) < 3 or not line[:3].isdigit():
                raise SmtpError(f"malformed reply: {line[:40]!r}")
            lines.append(line[4:])
            if line[3:4] != "-":
                return int(line[:3]), lines

    def _send(self, text: str, show: str | None = None):
        self.log.append(("C", show if show is not None else text))
        self._sock.sendall(text.encode("utf-8") + b"\r\n")

    def _cmd(self, text: str, expect: tuple[int, ...] = (2,), show: str | None = None) -> tuple[int, list[str]]:
        self._send(text, show)
        code, lines = self._read_reply()
        if code // 100 not in expect:
            raise SmtpError(f"{text.split()[0]} failed: {code} {lines[0][:80]}", code)
        return code, lines

    # --- SMTP commands -----------------------------------------------------------------------------------------------
    def ehlo(self) -> dict[str, str]:
        _, lines = self._cmd(f"EHLO {self.local_name}")
        self.capabilities = {}
        for line in lines[1:]:  # first line is the server's greeting, the rest are extensions
            keyword, _, rest = line.partition(" ")
            self.capabilities[keyword.upper()] = rest
        return self.capabilities

    def starttls(self) -> None:
        if "STARTTLS" not in self.capabilities:
            raise SmtpError("the server does not offer STARTTLS")
        self._cmd("STARTTLS", expect=(2,))
        self._file.close()
        self._sock = self._wrap(self._sock)  # TLS handshake happens here, on the same TCP connection
        self._file = self._sock.makefile("rb")
        self.tls = True
        self.capabilities = {}  # what the server offers may differ now: ask again with EHLO

    def auth_login(self, user: str, password: str) -> None:
        if not (self.tls or self.allow_insecure_auth):
            raise SmtpError("refusing to send credentials without TLS")
        if "LOGIN" not in self.capabilities.get("AUTH", "").upper().split():
            raise SmtpError("the server does not offer AUTH LOGIN")
        user, password = _safe_arg(user, "user name"), _safe_arg(password, "password")
        self._cmd("AUTH LOGIN", expect=(3,))                                   # 334 VXNlcm5hbWU6  = "Username:"
        self._cmd(base64.b64encode(user.encode()).decode(), expect=(3,))     # 334 UGFzc3dvcmQ6  = "Password:"
        self._cmd(base64.b64encode(password.encode()).decode(), show="********")  # 235 authenticated

    def mail_from(self, address: str) -> None:
        self._cmd(f"MAIL FROM:<{_address(address, 'sender address')}>")

    def rcpt_to(self, address: str) -> None:
        self._cmd(f"RCPT TO:<{_address(address, 'recipient address')}>")

    def data(self, message: bytes) -> None:
        if len(message) > MAX_MESSAGE_BYTES:
            raise SmtpError("message too large")
        self._cmd("DATA", expect=(3,))
        lines = message.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        out = []
        for line in lines:
            out.append((b"." + line) if line.startswith(b".") else line)  # dot-stuffing: a lone "." would end the message
        self._sock.sendall(b"\r\n".join(out) + b"\r\n.\r\n")
        shown = [ln.decode("utf-8", "replace") for ln in out[:30]]
        self.log.extend(("C", s) for s in shown)
        if len(out) > 30:
            self.log.append(("C", f"<{len(out) - 30} more lines omitted from log>"))
        self.log.append(("C", "."))
        code, text = self._read_reply()
        if code // 100 != 2:
            raise SmtpError(f"message rejected: {code} {text[0][:80]}", code)

    def rset(self) -> None:
        self._cmd("RSET")

    def quit(self) -> None:
        try:
            self._cmd("QUIT")
        finally:
            self.close()

    def tls_info(self) -> dict | None:
        if not self.tls or not hasattr(self._sock, "version"):
            return None
        cert = self._sock.getpeercert() or {}
        flat = {k: v for rdn in cert.get("subject", ()) for k, v in rdn}
        issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
        return {"version": self._sock.version(), "cipher": self._sock.cipher()[0], "subject_cn": flat.get("commonName"),
                "issuer": issuer.get("organizationName"), "not_after": cert.get("notAfter")}

    # --- the whole submission dance in one call -----------------------------------------------------------------------
    def submit(self, user: str, password: str, sender: str, recipient: str, message: bytes | None,
               use_starttls: bool = True) -> None:
        """connect -> EHLO -> STARTTLS -> EHLO -> AUTH LOGIN -> MAIL FROM -> RCPT TO -> (DATA | RSET) -> QUIT.
        With message=None nothing is delivered: the session stops at RSET (a safe 'dry run')."""
        self.connect()
        self.ehlo()
        if use_starttls and not self.tls:
            self.starttls()
            self.ehlo()
        self.auth_login(user, password)
        self.mail_from(sender)
        self.rcpt_to(recipient)
        if message is None:
            self.rset()
        else:
            self.data(message)
        self.quit()
