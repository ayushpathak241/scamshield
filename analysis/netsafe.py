"""SSRF guard shared by every module that touches a suspicious host.

SSRF (server-side request forgery): a scam link could point at 127.0.0.1,
192.168.x.x or 169.254.169.254 (cloud metadata) so that OUR server, not the
attacker, makes the request. Rule: resolve the host ourselves, refuse anything that
is not a public (globally routable) address, then connect to the IP we validated
(pinning), so DNS cannot change its answer between the check and the connection.

Layer: network layer (IPv4/IPv6 address scopes) + DNS lookups via our own resolver.
"""
import ipaddress
import re
import socket

from analysis import dns_raw
from analysis.dns_raw import DnsError

ALLOWED_WEB_PORTS = {80, 443, 8080, 8443}  # we never probe other ports on a scam host

_NUMERIC_HOST = re.compile(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", re.IGNORECASE)


class NetError(Exception):
    """DNS failure or no address for the host."""


class SsrfBlocked(Exception):
    """Host resolves to a private/loopback/link-local/reserved address."""


def literal_ip(host: str):
    """Return an ip_address if `host` is an IP literal, including browser-style
    obfuscations such as 2130706433, 0x7f.1 or 0177.0.0.1 (all mean 127.0.0.1)."""
    host = host.strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if _NUMERIC_HOST.fullmatch(host):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(host))  # accepts legacy forms
        except OSError:
            return None
    return None


def is_public(addr) -> bool:
    if addr.version == 6 and addr.ipv4_mapped:  # ::ffff:10.0.0.1 is really 10.0.0.1
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def resolve_public(host: str, allow_private: bool = False) -> list[str]:
    """Resolve `host` and return its addresses (IPv4 first). Raises SsrfBlocked if ANY
    address is non-public. `allow_private` exists only for local unit tests."""
    literal = literal_ip(host)
    if literal is not None:
        addrs = [literal]
    else:
        try:
            names = dns_raw.a_records(host) + dns_raw.aaaa_records(host)
        except DnsError as exc:
            raise NetError(f"DNS lookup failed for {host}: {exc}") from exc
        addrs = [ipaddress.ip_address(a) for a in names]
    if not addrs:
        raise NetError(f"{host} has no A/AAAA record")
    if not allow_private:
        for addr in addrs:
            if not is_public(addr):
                raise SsrfBlocked(f"{host} resolves to non-public address {addr}")
    return [str(a) for a in sorted(addrs, key=lambda a: a.version)]
