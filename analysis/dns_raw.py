"""DNS resolver written from scratch on socket + struct (RFC 1035, RFC 3596 for AAAA).

Layers: application protocol (DNS) over UDP port 53 (transport layer). If the
server sets the TC (truncated) flag, the answer did not fit in a UDP datagram, so
we repeat the query over TCP port 53 with a 2-byte length prefix.

We deliberately do NOT use EDNS0, so replies are limited to 512 bytes over UDP;
that makes the TCP fallback easy to demonstrate (e.g. a domain with many TXT records).

Packet layout (all integers big-endian, "network byte order"):
    Header (12 bytes): ID, flags, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    Question:          QNAME (length-prefixed labels), QTYPE, QCLASS
    Resource record:   NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA
    Names may be compressed: a 2-byte pointer (top bits 11) refers to an earlier offset.
"""
import ipaddress
import secrets
import socket
import struct
import time

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
QTYPE_NAMES = {v: k for k, v in QTYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
DEFAULT_SERVERS = ["8.8.8.8", "1.1.1.1"]


class DnsError(Exception):
    """Network failure, malformed packet, or a server error such as SERVFAIL."""


# --------------------------------------------------------------------------
# Building queries
# --------------------------------------------------------------------------
def encode_name(name: str) -> bytes:
    """'mail.example.com' -> 04mail 07example 03com 00 (each label length-prefixed)."""
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    try:
        labels = name.encode("idna").decode("ascii").split(".")  # IDN -> xn-- punycode
    except UnicodeError as exc:
        raise DnsError(f"invalid domain name {name!r}") from exc
    out = b""
    for label in labels:
        raw = label.encode("ascii")
        if not 1 <= len(raw) <= 63:
            raise DnsError(f"label length out of range in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: str = "A", qid: int | None = None) -> bytes:
    if qtype not in QTYPES:
        raise DnsError(f"unsupported type {qtype}")
    qid = secrets.randbits(16) if qid is None else qid  # random ID makes spoofing harder
    flags = 0x0100  # only RD (recursion desired) set
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", QTYPES[qtype], 1)  # class IN = 1


# --------------------------------------------------------------------------
# Parsing responses
# --------------------------------------------------------------------------
def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Read a (possibly compressed) name. Returns (name, offset just after it)."""
    labels, end, jumped, hops = [], offset, False, 0
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:  # compression pointer: 14-bit offset into the packet
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end, jumped = offset + 2, True
            offset = pointer
            hops += 1
            if hops > 50:
                raise DnsError("compression pointer loop")
            continue
        if length & 0xC0:
            raise DnsError("unsupported label type")
        offset += 1
        if length == 0:
            if not jumped:
                end = offset
            return ".".join(labels), end
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length


def _parse_rdata(rtype: int, data: bytes, start: int, length: int):
    """Return (structured value, human-readable text) for one record's RDATA."""
    raw = data[start:start + length]
    if rtype == 1 and length == 4:
        ip = str(ipaddress.IPv4Address(raw))
        return ip, ip
    if rtype == 28 and length == 16:
        ip = str(ipaddress.IPv6Address(raw))
        return ip, ip
    if rtype in (2, 5, 12):  # NS, CNAME, PTR: a single domain name
        name, _ = decode_name(data, start)
        return name, name
    if rtype == 15:  # MX: 2-byte preference then a name
        pref = struct.unpack_from("!H", data, start)[0]
        host, _ = decode_name(data, start + 2)
        return {"preference": pref, "host": host}, f"{pref} {host}"
    if rtype == 16:  # TXT: one or more <length><bytes> strings
        strings, i = [], 0
        while i < len(raw):
            n = raw[i]
            strings.append(raw[i + 1:i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
        return {"strings": strings, "text": "".join(strings)}, " ".join(f'"{s}"' for s in strings)
    if rtype == 6:  # SOA
        mname, off = decode_name(data, start)
        rname, off = decode_name(data, off)
        serial, refresh, retry, expire, minimum = struct.unpack_from("!IIIII", data, off)
        value = {"mname": mname, "rname": rname, "serial": serial, "refresh": refresh,
                 "retry": retry, "expire": expire, "minimum": minimum}
        return value, f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    return raw.hex(), raw.hex()


def _parse_rr(data: bytes, offset: int) -> tuple[dict, int]:
    name, offset = decode_name(data, offset)
    rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", data, offset)
    offset += 10
    value, text = _parse_rdata(rtype, data, offset, rdlength)
    rr = {"name": name, "type": QTYPE_NAMES.get(rtype, str(rtype)),
          "class": "IN" if rclass == 1 else str(rclass), "ttl": ttl,
          "rdlength": rdlength, "data": value, "text": text}
    return rr, offset + rdlength


def parse_response(data: bytes) -> dict:
    try:
        return _parse_response(data)
    except (struct.error, IndexError) as exc:
        raise DnsError(f"malformed packet: {exc}") from exc


def _parse_response(data: bytes) -> dict:
    qid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data, 0)
    header = {
        "id": qid, "qr": flags >> 15 & 1, "opcode": flags >> 11 & 0xF,
        "aa": flags >> 10 & 1, "tc": flags >> 9 & 1, "rd": flags >> 8 & 1,
        "ra": flags >> 7 & 1, "rcode": flags & 0xF,
        "rcode_name": RCODES.get(flags & 0xF, str(flags & 0xF)),
        "qdcount": qd, "ancount": an, "nscount": ns, "arcount": ar,
    }
    offset, questions = 12, []
    for _ in range(qd):
        qname, offset = decode_name(data, offset)
        qtype, qclass = struct.unpack_from("!HH", data, offset)
        offset += 4
        questions.append({"name": qname, "type": QTYPE_NAMES.get(qtype, str(qtype)), "class": qclass})
    sections = {}
    for label, count in (("answers", an), ("authority", ns), ("additional", ar)):
        rrs = []
        for _ in range(count):
            rr, offset = _parse_rr(data, offset)
            rrs.append(rr)
        sections[label] = rrs
    return {"header": header, "questions": questions, **sections}


# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------
def _udp_exchange(server: str, query: bytes, timeout: float) -> bytes:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, 53))
        deadline = time.monotonic() + timeout
        while True:
            data, _ = sock.recvfrom(4096)
            if data[:2] == query[:2]:  # ignore datagrams whose ID does not match
                return data
            if time.monotonic() > deadline:
                raise TimeoutError("no matching DNS reply")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise DnsError("TCP connection closed early")
        buf += chunk
    return buf


def _tcp_exchange(server: str, query: bytes, timeout: float) -> bytes:
    # TCP handshake first, then DNS messages are prefixed by a 2-byte length.
    with socket.create_connection((server, 53), timeout=timeout) as sock:
        sock.sendall(struct.pack("!H", len(query)) + query)
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        return _recv_exact(sock, length)


def resolve(name: str, qtype: str = "A", servers: list[str] | None = None,
            timeout: float = 3.0, retries: int = 1, force_tcp: bool = False) -> dict:
    """Send one query and return the full decoded exchange (used by the Packet Inspector)."""
    query = build_query(name, qtype)
    qid = struct.unpack("!H", query[:2])[0]
    last_error: Exception | None = None
    for server in servers or DEFAULT_SERVERS:
        for _ in range(retries + 1):
            try:
                start = time.perf_counter()
                transport, tc_retry = "tcp" if force_tcp else "udp", False
                data = (_tcp_exchange if force_tcp else _udp_exchange)(server, query, timeout)
                parsed = parse_response(data)
                if parsed["header"]["tc"] and not force_tcp:  # truncated: retry over TCP
                    data = _tcp_exchange(server, query, timeout)
                    parsed, transport, tc_retry = parse_response(data), "tcp", True
                if parsed["header"]["id"] != qid:
                    raise DnsError("response ID mismatch")
                return {
                    "server": server, "qname": name, "qtype": qtype, "transport": transport,
                    "tc_retry": tc_retry, "rtt_ms": round((time.perf_counter() - start) * 1000, 1),
                    "query_hex": query.hex(), "response_hex": data.hex(),
                    "query": parse_response(query), "response": parsed,
                }
            except (OSError, DnsError) as exc:  # TimeoutError is an OSError
                last_error = exc
    raise DnsError(f"all DNS servers failed: {last_error}")


def hexdump(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hexpart:<47}  {text}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Convenience lookups (NXDOMAIN / no data -> empty list; server errors -> DnsError)
# --------------------------------------------------------------------------
def _answers(name: str, qtype: str, servers: list[str] | None = None) -> list[dict]:
    result = resolve(name, qtype, servers=servers)["response"]
    rcode = result["header"]["rcode"]
    if rcode == 3:
        return []
    if rcode != 0:
        raise DnsError(f"{name} {qtype}: {result['header']['rcode_name']}")
    return [rr for rr in result["answers"] if rr["type"] == qtype]


def a_records(name: str) -> list[str]:
    return [rr["data"] for rr in _answers(name, "A")]


def aaaa_records(name: str) -> list[str]:
    return [rr["data"] for rr in _answers(name, "AAAA")]


def mx_records(name: str) -> list[tuple[int, str]]:
    return sorted((rr["data"]["preference"], rr["data"]["host"]) for rr in _answers(name, "MX"))


def txt_records(name: str) -> list[str]:
    return [rr["data"]["text"] for rr in _answers(name, "TXT")]


def ptr_records(ip: str) -> list[str]:
    return [rr["data"] for rr in _answers(ipaddress.ip_address(ip).reverse_pointer, "PTR")]
