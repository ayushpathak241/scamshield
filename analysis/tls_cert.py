"""TLS certificate inspection with ssl + cryptography.

Layer: TLS sits between application and transport (runs over TCP port 443).
We make two handshakes: one WITHOUT verification so we can still read a bad
certificate (self-signed, expired, wrong host), and one WITH verification to learn
whether a normal browser would trust it. The server certificate is only read, never trusted.
"""
import socket
import ssl
from datetime import UTC, datetime

from cryptography import x509
from cryptography.x509.oid import NameOID

from analysis import netsafe
from analysis.netsafe import NetError, SsrfBlocked


def _flag(code, severity, detail, **extra):
    return {"code": code, "severity": severity, "detail": detail, **extra}


def hostname_matches(host: str, pattern: str) -> bool:
    """RFC 6125 style: a wildcard may replace only the whole left-most label."""
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        head, _, rest = host.partition(".")
        return bool(head) and rest == pattern[2:]
    return host == pattern


def _cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0, allow_private: bool = False,
                connect_ip: str | None = None) -> dict:
    try:
        ip = connect_ip or netsafe.resolve_public(host, allow_private=allow_private)[0]
        if connect_ip and not allow_private:
            netsafe.resolve_public(connect_ip)  # an explicit IP must pass the guard too
    except SsrfBlocked as exc:
        return {"host": host, "error": str(exc), "flags": [_flag("ssrf_blocked", "high", str(exc))]}
    except NetError as exc:
        return {"host": host, "error": str(exc), "flags": []}

    result: dict = {"host": host, "ip": ip, "port": port, "flags": []}
    # 1) handshake without verification: read whatever certificate is presented
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])  # ALPN: how client and server agree on HTTP/2
    last_error = None
    for _attempt in range(2):  # some hosts reset the first of several quick connections
        try:
            with socket.create_connection((ip, port), timeout=timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                result.update(tls_version=tls.version(), cipher=tls.cipher()[0], cipher_bits=tls.cipher()[2],
                              alpn=tls.selected_alpn_protocol())
            break
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
    else:
        result.update(error=f"{type(last_error).__name__}: {last_error}")
        result["flags"].append(_flag("tls_unavailable", "low", f"No TLS connection on port {port}."))
        return result

    cert = x509.load_der_x509_certificate(der)
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san = san_ext.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    now = datetime.now(UTC)
    not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    names = san or ([_cn(cert.subject)] if _cn(cert.subject) else [])
    result.update(
        subject_cn=_cn(cert.subject), issuer=cert.issuer.rfc4514_string(), issuer_cn=_cn(cert.issuer),
        san=san, not_before=not_before.isoformat(), not_after=not_after.isoformat(),
        age_days=(now - not_before).days, days_left=(not_after - now).days,
        self_signed=cert.issuer == cert.subject,
        hostname_match=any(hostname_matches(host, n) for n in names),
    )

    # 2) handshake with full verification: would a browser trust this?
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=timeout) as raw, \
                vctx.wrap_socket(raw, server_hostname=host):
            result.update(trusted=True, verify_error=None)
    except ssl.SSLCertVerificationError as exc:
        result.update(trusted=False, verify_error=exc.verify_message)
    except (OSError, ssl.SSLError) as exc:
        result.update(trusted=None, verify_error=str(exc))

    f = result["flags"]
    if result["self_signed"]:
        f.append(_flag("cert_self_signed", "high", "Certificate is self-signed (no trusted authority vouched for it)."))
    elif result["trusted"] is False:
        f.append(_flag("cert_untrusted", "high", f"Certificate not trusted: {result['verify_error']}."))
    if not result["hostname_match"]:
        f.append(_flag("cert_hostname_mismatch", "high", f"Certificate is not valid for {host} (it covers {names[:3]})."))
    if not_after < now:
        f.append(_flag("cert_expired", "high", f"Certificate expired on {not_after.date()}."))
    elif not_before > now:
        f.append(_flag("cert_not_yet_valid", "high", "Certificate is not valid yet."))
    if result["age_days"] < 7:
        f.append(_flag("cert_very_new", "medium", f"Certificate was issued only {result['age_days']} day(s) ago.", days=result["age_days"]))
    elif result["age_days"] < 30:
        f.append(_flag("cert_new", "low", f"Certificate was issued {result['age_days']} days ago.", days=result["age_days"]))
    return result
