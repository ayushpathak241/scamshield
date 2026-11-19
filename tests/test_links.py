import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from analysis import dns_raw, links, netsafe
from analysis.links import analyze_link, extract_links, trace_redirects

HITS = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, headers=(), body=b""):
        HITS.append((self.path, self.headers.get("Host"), self.headers.get("User-Agent"), self.command))
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/r1":
            self._send(302, [("Location", "/r2")])
        elif p == "/r2":
            self._send(301, [("Location", "/final")])
        elif p == "/final":
            html = b"<html><title> Bank  Login </title><input type='password' name=p></html>"
            self._send(200, [("Content-Type", "text/html; charset=utf-8")], html)
        elif p == "/loop":
            self._send(302, [("Location", "/loop")])
        elif p.startswith("/chain/"):
            self._send(302, [("Location", f"/chain/{int(p.split('/')[-1]) + 1}")])
        elif p == "/big":
            self._send(200, [("Content-Type", "text/html")], b"<p>x</p>" * 400_000)  # ~3 MB
        elif p == "/file":
            self._send(200, [("Content-Type", "application/octet-stream"),
                             ("Content-Disposition", "attachment; filename=a.exe")], b"MZ" + b"\0" * 5000)
        elif p == "/to-meta":
            self._send(302, [("Location", "http://169.254.169.254/latest/meta-data")])
        else:
            self._send(404)

    def do_POST(self):
        self._send(405)


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def trace(url, **kw):
    return trace_redirects(url, allow_private=True, **kw)  # allow_private: local test server only


# ---- extraction & static checks --------------------------------------------
def test_extract_links_from_html_and_text():
    html = '<a href="http://evil.example/x">https://www.onlinesbi.sbi</a><a href="mailto:a@b.c">m</a>'
    found = extract_links("visit www.foo.example/page, or http://bar.example/a.", html)
    urls = [lnk["url"] for lnk in found]
    assert urls == ["http://evil.example/x", "http://www.foo.example/page", "http://bar.example/a"]
    assert found[0]["display"] == "https://www.onlinesbi.sbi"


def test_static_flags():
    def codes(url, display=""):
        return {f["code"] for f in analyze_link({"url": url, "display": display})["flags"]}
    assert "display_mismatch" in codes("http://evil.example/", "https://www.onlinesbi.sbi")
    assert "display_mismatch" not in codes("https://www.sbi.co.in/a", "www.sbi.co.in")
    assert "at_sign_trick" in codes("http://www.sbi.co.in@evil.example/")
    assert "ip_address_url" in codes("http://192.0.2.5/login")
    assert "ip_address_url" in codes("http://2130706433/")
    assert "url_shortener" in codes("https://bit.ly/abc")
    assert "punycode_domain" in codes("https://xn--sb-yja.example/")
    assert "no_https" in codes("http://x.example/")
    assert codes("https://www.sbi.co.in/") == set()


# ---- safe tracing (local server) ---------------------------------------------
def test_follows_redirect_chain_and_reads_page(server):
    HITS.clear()
    r = trace(f"{server}/r1")
    assert [h["status"] for h in r["hops"]] == [302, 301, 200]
    assert r["redirect_count"] == 2 and r["title"] == "Bank Login"
    assert r["has_password_field"] is True
    assert {f["code"] for f in r["flags"]} >= {"password_on_http"}
    # safety: only GET, generic user agent, Host header carries the real host
    assert {h[3] for h in HITS} == {"GET"}
    assert all("LinkChecker" in h[2] for h in HITS)


def test_loop_and_max_hops(server):
    assert "redirect_loop" in {f["code"] for f in trace(f"{server}/loop")["flags"]}
    r = trace(f"{server}/chain/0", max_hops=10)
    assert len(r["hops"]) == 10 and "too_many_redirects" in {f["code"] for f in r["flags"]}


def test_body_capped_and_files_not_downloaded(server):
    big = trace(f"{server}/big")["hops"][0]
    assert 0 < big["body_bytes"] <= 1024 * 1024
    f = trace(f"{server}/file")["hops"][0]
    assert f["status"] == 200 and f["body_bytes"] == 0  # attachment never read


def test_ssrf_blocks_loopback_by_default(server):
    HITS.clear()
    r = trace_redirects(f"{server}/final")  # allow_private defaults to False
    assert r["hops"][0]["blocked"] is True and HITS == []  # no request was even sent
    assert "ssrf_blocked" in {f["code"] for f in r["flags"]}


def test_redirect_into_private_network_blocked(server, monkeypatch):
    real = netsafe.resolve_public
    port = server.rsplit(":", 1)[1]

    def fake(host, allow_private=False):
        return ["127.0.0.1"] if host == "good.test" else real(host, allow_private)

    monkeypatch.setattr(netsafe, "resolve_public", fake)
    monkeypatch.setattr(links, "ALLOWED_WEB_PORTS", {int(port)})  # let the test server's port through
    r = trace_redirects(f"http://good.test:{port}/to-meta")  # real SSRF guard stays ON
    # hop 1 reaches our server; hop 2 (169.254.169.254, cloud metadata) must be refused
    assert r["hops"][0]["status"] == 302
    assert r["hops"][1]["blocked"] is True


def test_disallowed_port_and_scheme_blocked():
    assert links._fetch_hop("http://8.8.8.8:22/", 2, False)["blocked"] is True
    assert links._fetch_hop("ftp://8.8.8.8/", 2, False)["blocked"] is True


# ---- live -------------------------------------------------------------------
@pytest.fixture(scope="module")
def net():
    try:
        dns_raw.resolve("example.com", timeout=2)
    except dns_raw.DnsError:
        pytest.skip("offline")


def test_live_redirect_and_http2(net):
    r = trace_redirects("http://github.com/")  # http -> https redirect, then HTTP/2
    assert r["hops"][0]["status"] == 301 and r["redirect_count"] == 1
    https_hops = [h for h in r["hops"] if h["url"].startswith("https://") and h["http_version"]]
    assert https_hops and https_hops[-1]["http_version"] == "HTTP/2"  # ALPN negotiated h2
