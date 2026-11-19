"""Minimal POP3 client written directly on socket + ssl (RFC 1939, TLS per RFC 8314).

Layers: application protocol (POP3) over TLS (presentation/session) over TCP
(transport, port 995). Written from scratch for learning; the production email
loop may use the standard-library poplib instead.

Every command and reply is recorded in `client.log` so the Protocol Lab page can
show the conversation. The PASS argument is masked in the log, and the password
is only ever held in memory for the session.
"""
import socket
import ssl

MAX_MESSAGE_BYTES = 25 * 1024 * 1024  # refuse absurdly large messages


class Pop3Error(Exception):
    """Server replied -ERR, or the connection broke."""


class Pop3Client:
    def __init__(self, host: str, port: int = 995, timeout: float = 15, use_tls: bool = True,
                 connect_ip: str | None = None):
        # connect_ip: connect to this already-validated address, while TLS still checks the certificate for `host`
        # (stops a DNS answer from changing between the SSRF check and the connection)
        self.host, self.port, self.timeout, self.use_tls, self.connect_ip = host, port, timeout, use_tls, connect_ip
        self.log: list[tuple[str, str]] = []  # ("C"|"S", text)
        self._sock = None
        self._file = None

    # --- connection -------------------------------------------------------
    def connect(self) -> str:
        # TCP three-way handshake happens inside create_connection().
        raw = socket.create_connection((self.connect_ip or self.host, self.port), timeout=self.timeout)
        if self.use_tls:
            # TLS handshake; certificate + hostname are verified by default context.
            ctx = ssl.create_default_context()
            raw = ctx.wrap_socket(raw, server_hostname=self.host)
        self._sock = raw
        self._file = raw.makefile("rb")
        return self._read_status()  # server greeting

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

    # --- low-level I/O ----------------------------------------------------
    def _readline(self) -> bytes:
        line = self._file.readline(65536)
        if not line:
            raise Pop3Error("connection closed by server")
        return line.rstrip(b"\r\n")

    def _read_status(self) -> str:
        line = self._readline().decode("latin-1")
        self.log.append(("S", line))
        if not line.startswith("+OK"):
            raise Pop3Error(line)
        return line

    def _read_multiline(self, log_body: bool = True) -> list[bytes]:
        """Read lines until a lone '.', undoing dot-stuffing (RFC 1939 section 3)."""
        lines: list[bytes] = []
        total = 0
        while True:
            line = self._readline()
            if line == b".":
                break
            if line.startswith(b".."):
                line = line[1:]  # a leading '.' was doubled by the server
            total += len(line) + 2
            if total > MAX_MESSAGE_BYTES:
                raise Pop3Error("message too large")
            lines.append(line)
        if log_body:
            self.log.extend(("S", ln.decode("latin-1")) for ln in lines)
            self.log.append(("S", "."))
        else:
            self.log.append(("S", f"<{len(lines)} lines of message omitted from log>"))
            self.log.append(("S", "."))
        return lines

    def _send(self, command: str, secret: bool = False):
        shown = command.split()[0] + " ********" if secret else command
        self.log.append(("C", shown))
        self._sock.sendall(command.encode("ascii") + b"\r\n")

    # --- POP3 commands ----------------------------------------------------
    def user(self, name: str) -> str:
        self._send(f"USER {name}")
        return self._read_status()

    def pass_(self, password: str) -> str:
        self._send(f"PASS {password}", secret=True)
        return self._read_status()

    def stat(self) -> tuple[int, int]:
        self._send("STAT")
        _, count, size = self._read_status().split()[:3]
        return int(count), int(size)

    def list_messages(self) -> list[tuple[int, int]]:
        self._send("LIST")
        self._read_status()
        return [(int(a), int(b)) for a, b in (ln.split() for ln in self._read_multiline())]

    def uidl(self) -> list[tuple[int, str]]:
        self._send("UIDL")
        self._read_status()
        return [(int(a), b) for a, b in (ln.decode().split() for ln in self._read_multiline())]

    def retr(self, number: int) -> bytes:
        self._send(f"RETR {number}")
        self._read_status()
        return b"\r\n".join(self._read_multiline(log_body=False)) + b"\r\n"

    def top(self, number: int, lines: int = 0) -> bytes:
        """TOP n 0 = only the headers of message n (RFC 1939, optional command; Gmail supports it)."""
        self._send(f"TOP {number} {lines}")
        self._read_status()
        return b"\r\n".join(self._read_multiline(log_body=False)) + b"\r\n"

    def tls_info(self) -> dict | None:
        """What was negotiated: shown in the Protocol Lab (TLS version, cipher, server certificate)."""
        if not (self.use_tls and hasattr(self._sock, "version")):
            return None
        cert = self._sock.getpeercert() or {}
        flat = lambda items: {k: v for rdn in items for k, v in rdn}  # noqa: E731 - tiny local helper
        return {"version": self._sock.version(), "cipher": self._sock.cipher()[0],
                "subject_cn": flat(cert.get("subject", ())).get("commonName"),
                "issuer": flat(cert.get("issuer", ())).get("organizationName"), "not_after": cert.get("notAfter")}

    def quit(self) -> str:
        self._send("QUIT")
        try:
            return self._read_status()
        finally:
            self.close()
