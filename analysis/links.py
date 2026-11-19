"""Link extraction, static URL checks, and a SAFE server-side redirect tracer.

Layers: application (HTTP/1.1 vs HTTP/2, negotiated through TLS ALPN) over TLS over TCP.

Safety rules enforced here (see docs/SECURITY.md):
  * GET only. Forms are never submitted, files are never downloaded.
  * follow_redirects=False: WE follow each hop so every hop is SSRF-checked.
  * <= 10 hops, <= 5 s per hop, <= 30 s total, <= 1 MB of body, generic User-Agent.
  * Body is read only for uncompressed text responses (no decompression bombs) and is
    only searched with regexes; no JavaScript or HTML is ever executed or rendered.
  * Only ports 80/443/8080/8443; host resolved by us and the connection pinned to the
    validated public IP.
"""
import itertools
import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from analysis import netsafe
from analysis.netsafe import ALLOWED_WEB_PORTS, NetError, SsrfBlocked
from analysis.util import base_domain

MAX_BODY = 1024 * 1024
MAX_LINKS = 50
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
USER_AGENT = "Mozilla/5.0 (compatible; LinkChecker/1.0)"  # deliberately generic
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "s.id", "bit.do", "lnkd.in", "short.io",
}
_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\]\)]+", re.IGNORECASE)
_DISPLAY_DOMAIN = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", re.IGNORECASE)
_PASSWORD_INPUT = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.IGNORECASE)
_META_REFRESH = re.compile(r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh[^>]*url=([^\"'>\s]+)", re.IGNORECASE)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _flag(code: str, severity: str, detail: str, **extra) -> dict:
    return {"code": code, "severity": severity, "detail": detail, **extra}


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------
class _Collector(HTMLParser):
    """Collects <a href> (with visible text) and <form action>. Never renders anything."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []
        self._href = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self._href, self._text = a["href"], []
        elif tag == "form" and a.get("action"):
            self.links.append({"url": a["action"], "display": "", "source": "form"})

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append({"url": self._href, "display": " ".join("".join(self._text).split()),
                               "source": "html"})
            self._href = None


def extract_links(text: str = "", html: str = "") -> list[dict]:
    found = []
    parser = _Collector()
    parser.feed(html or "")
    found.extend(parser.links)
    for match in _URL_RE.findall(text or ""):
        found.append({"url": match.rstrip(".,;:!?)>\"'"), "display": "", "source": "text"})
    out, seen = [], set()
    for link in found:
        url = link["url"].strip()
        if url.lower().startswith("www."):
            url = "http://" + url
        if not url.lower().startswith(("http://", "https://")) or url in seen:
            continue  # ignore mailto:, tel:, javascript:, relative links, duplicates
        seen.add(url)
        out.append({**link, "url": url})
    return out[:MAX_LINKS]


# --------------------------------------------------------------------------
# Static checks (no network)
# --------------------------------------------------------------------------
def analyze_link(link: dict) -> dict:
    url, display = link["url"], link.get("display", "")
    flags = []
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        userinfo = parsed.username
        port = parsed.port
    except ValueError:
        return {**link, "host": "", "flags": [_flag("malformed_url", "medium", "URL cannot be parsed.")]}

    if display:
        m = _DISPLAY_DOMAIN.search(display)
        if m and base_domain(m.group(1)) != base_domain(host):
            flags.append(_flag("display_mismatch", "high",
                               f"Link text shows '{m.group(1)}' but it really goes to '{host}'.",
                               shown=m.group(1), real=host))
    if userinfo:
        flags.append(_flag("at_sign_trick", "high",
                           f"'{userinfo}@' makes the URL look like {userinfo} but it goes to {host}."))
    literal = netsafe.literal_ip(host) if host else None
    if literal is not None:
        flags.append(_flag("ip_address_url", "high", f"URL uses the raw IP address {literal} instead of a domain name."))
    if host in SHORTENERS or base_domain(host) in SHORTENERS:
        flags.append(_flag("url_shortener", "medium", f"{host} is a URL shortener; the real destination is hidden."))
    if "xn--" in host:
        flags.append(_flag("punycode_domain", "medium", f"{host} uses punycode (possible look-alike characters)."))
    if parsed.scheme == "http":
        flags.append(_flag("no_https", "low", "Link is not encrypted (http, not https)."))
    if host.count(".") >= 4:
        flags.append(_flag("many_subdomains", "low", f"{host} has an unusually long chain of subdomains."))
    if port and port not in (80, 443):
        flags.append(_flag("odd_port", "low", f"Link uses non-standard port {port}."))
    return {**link, "host": host, "flags": flags}


# --------------------------------------------------------------------------
# Safe redirect tracer
# --------------------------------------------------------------------------
def _fetch_hop(url: str, timeout: float, allow_private: bool) -> dict:
    parsed = urlparse(url)
    host, scheme = (parsed.hostname or "").lower(), parsed.scheme
    port = parsed.port or (443 if scheme == "https" else 80)
    hop = {"url": url, "host": host, "port": port, "ip": None, "status": None, "http_version": None,
           "location": None, "content_type": None, "server": None, "rtt_ms": None,
           "tls_verified": None, "blocked": False, "error": None, "body_bytes": 0}
    if scheme not in ("http", "https") or not host:
        hop.update(blocked=True, error="unsupported scheme")
        return hop
    if port not in ALLOWED_WEB_PORTS and not allow_private:
        hop.update(blocked=True, error=f"port {port} not allowed")
        return hop
    try:
        ip = netsafe.resolve_public(host, allow_private=allow_private)[0]
    except SsrfBlocked as exc:
        hop.update(blocked=True, error=str(exc))
        return hop
    except NetError as exc:
        hop.update(error=f"dns: {exc}")
        return hop
    hop["ip"] = ip

    # Connect to the validated IP; Host header + TLS SNI still carry the real name.
    ip_for_url = f"[{ip}]" if ":" in ip else ip
    target = f"{scheme}://{ip_for_url}:{port}{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")
    headers = {"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": USER_AGENT,
               "Accept": "text/html,*/*;q=0.5", "Accept-Encoding": "identity"}
    for verify in (True, False):
        try:
            started = time.perf_counter()
            with httpx.Client(http2=True, verify=verify, follow_redirects=False,
                              timeout=httpx.Timeout(timeout)) as client, \
                    client.stream("GET", target, headers=headers, extensions={"sni_hostname": host}) as r:
                hop["rtt_ms"] = round((time.perf_counter() - started) * 1000, 1)
                hop.update(status=r.status_code, http_version=r.http_version,
                           location=r.headers.get("location"), server=r.headers.get("server"),
                           content_type=r.headers.get("content-type", "").split(";")[0].strip().lower())
                if scheme == "https":
                    hop["tls_verified"] = verify
                readable = (r.status_code not in REDIRECT_STATUSES
                            and hop["content_type"].startswith("text/")
                            and "attachment" not in r.headers.get("content-disposition", "").lower()
                            and r.headers.get("content-encoding", "identity").lower() == "identity")
                if readable:  # never download files; only peek at HTML, capped at 1 MB
                    body = b""
                    for chunk in r.iter_bytes():
                        body += chunk
                        if len(body) >= MAX_BODY:
                            break
                    body = body[:MAX_BODY]
                    hop["body_bytes"] = len(body)
                    _inspect_body(hop, body.decode("utf-8", "replace"))
            hop["error"] = None
            break
        except httpx.ConnectError as exc:
            if verify and scheme == "https" and "CERTIFICATE_VERIFY_FAILED" in str(exc):
                hop["tls_error"] = str(exc)[:200]
                continue  # retry once without verification so we can still inspect the site
            hop["error"] = f"{type(exc).__name__}: {exc}"
            break
        except httpx.HTTPError as exc:
            hop["error"] = f"{type(exc).__name__}: {exc}"
            break
    return hop


def _inspect_body(hop: dict, text: str) -> None:
    """Regex-only look at the page; nothing is rendered or executed."""
    title = _TITLE.search(text)
    refresh = _META_REFRESH.search(text)
    hop["title"] = " ".join(title.group(1).split())[:200] if title else None
    hop["has_password_field"] = bool(_PASSWORD_INPUT.search(text))
    hop["meta_refresh"] = refresh.group(1) if refresh else None


def trace_redirects(url: str, max_hops: int = 10, timeout: float = 5.0, deadline: float = 30.0,
                    allow_private: bool = False) -> dict:
    chain: list[dict] = []
    flags: list[dict] = []
    seen, current, started = {url}, url, time.monotonic()
    for n in range(1, max_hops + 1):
        if time.monotonic() - started > deadline:
            flags.append(_flag("trace_timeout", "low", "Stopped tracing: total time limit reached."))
            break
        hop = _fetch_hop(current, timeout, allow_private)
        hop["n"] = n
        chain.append(hop)
        if hop["blocked"] or hop["error"]:
            break
        location = hop["location"]
        if hop["status"] in REDIRECT_STATUSES and location:
            nxt = urljoin(current, location)
            if not nxt.lower().startswith(("http://", "https://")):
                flags.append(_flag("odd_redirect_scheme", "medium", f"Redirect to non-web scheme: {nxt[:60]}"))
                break
            if nxt in seen:
                flags.append(_flag("redirect_loop", "medium", "The redirects loop back on themselves."))
                break
            seen.add(nxt)
            current = nxt
        else:
            break
    else:
        flags.append(_flag("too_many_redirects", "medium", f"More than {max_hops} redirects; tracing stopped."))
    flags.extend(_chain_flags(chain))
    last = chain[-1] if chain else {}
    return {"start_url": url, "final_url": last.get("url"), "hops": chain,
            "redirect_count": sum(1 for h in chain if h["status"] in REDIRECT_STATUSES),
            "title": last.get("title"), "has_password_field": last.get("has_password_field", False),
            "meta_refresh": last.get("meta_refresh"), "flags": flags}


def _chain_flags(chain: list[dict]) -> list[dict]:
    flags = []
    if not chain:
        return flags
    first, last = chain[0], chain[-1]
    for hop in chain:
        if hop["blocked"]:
            flags.append(_flag("ssrf_blocked", "high", f"Not fetched: {hop['error']}"))
        elif hop["error"] and hop["error"].startswith("dns"):
            flags.append(_flag("domain_unresolvable", "medium", f"{hop['host']} could not be resolved."))
        if hop.get("tls_verified") is False:
            flags.append(_flag("tls_invalid", "high", f"{hop['host']} presented a certificate that failed validation."))
    for a, b in itertools.pairwise(chain):
        if a["url"].startswith("https://") and b["url"].startswith("http://"):
            flags.append(_flag("https_downgrade", "medium", f"Redirect from https to http at {b['host']}."))
    if first["host"] and last["host"] and base_domain(first["host"]) != base_domain(last["host"]):
        sev = "low" if base_domain(first["host"]) in SHORTENERS else "medium"
        flags.append(_flag("redirects_to_other_domain", sev,
                           f"{first['host']} redirects to a different site: {last['host']}."))
    if last.get("has_password_field"):
        if last["url"].startswith("http://"):
            flags.append(_flag("password_on_http", "high", "Page asks for a password over an unencrypted connection."))
        else:
            flags.append(_flag("login_form", "low", "Landing page contains a password field."))
    if last.get("meta_refresh"):
        flags.append(_flag("meta_refresh", "low", "Page tries to redirect the browser with a meta refresh."))
    return flags
