import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from analysis import threat_feeds as tf
from db.models import Base

OPENPHISH = "http://www.bad-bank.example/login\nhttps://evil.github.io/phish\n\nnot a url\nhttp://x.example/\n"
URLHAUS = '''################
# abuse.ch URLhaus
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1","2026-11-01","http://malware.example/a.exe","online","2026-11-02","malware_download","","l","r"
"2","2026-11-01","https://shared.github.io/m","online","2026-11-02","malware_download","","l","r"
'''


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def mock(routes):
    def handler(req):
        for part, (status, body) in routes.items():
            if part in str(req.url):
                return httpx.Response(status, text=body, json=None) if isinstance(body, str) else httpx.Response(status, json=body)
        return httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_normalize_url():
    assert tf.normalize_url("HTTPS://Www.Bad.Example/Login/?a=1#frag") == ("www.bad.example/Login?a=1", "www.bad.example")
    assert tf.normalize_url("http://x.example:8080/") == ("x.example:8080/", "x.example")


def test_parsers():
    assert tf.parse_openphish(OPENPHISH) == ["http://www.bad-bank.example/login", "https://evil.github.io/phish", "http://x.example/"]
    assert tf.parse_urlhaus_csv(URLHAUS) == ["http://malware.example/a.exe", "https://shared.github.io/m"]
    assert tf.parse_urlhaus_csv("id,url\n1,http://a.example/\n") == ["http://a.example/"]


def test_refresh_and_lookup_openphish(session):
    client = mock({"openphish": (200, OPENPHISH)})
    assert tf.refresh_openphish(session, client)["entries"] == 3
    exact = tf.lookup_url(session, "https://WWW.bad-bank.example/login/")      # scheme/case/slash ignored
    assert exact["listed"] and exact["flags"][0]["code"] == "listed_openphish"
    host = tf.lookup_url(session, "http://www.bad-bank.example/other")          # same host, other path
    assert [f["code"] for f in host["flags"]] == ["host_listed_openphish"]
    assert tf.lookup_url(session, "https://good.example/")["listed"] is False


def test_shared_hosting_only_exact_match(session):
    tf.refresh_openphish(session, mock({"openphish": (200, OPENPHISH)}))
    assert tf.lookup_url(session, "https://evil.github.io/phish")["listed"] is True
    assert tf.lookup_url(session, "https://innocent.github.io/page")["listed"] is False
    assert tf.lookup_url(session, "https://evil.github.io/other")["listed"] is False  # host-level skipped


def test_refresh_replaces_old_rows_and_status(session):
    tf.refresh_openphish(session, mock({"openphish": (200, OPENPHISH)}))
    tf.refresh_openphish(session, mock({"openphish": (200, "http://only.example/\n")}))
    assert tf.feed_status(session)["openphish"]["entries"] == 1


def test_urlhaus_needs_key_and_hides_it(session, monkeypatch):
    monkeypatch.setattr(tf.settings, "abusech_auth_key", "")  # independent of the developer's real .env
    assert "no ABUSECH_AUTH_KEY" in tf.refresh_urlhaus(session)["skipped"]
    client = mock({"exports/SECRETKEY/recent.csv": (200, URLHAUS)})
    assert tf.refresh_urlhaus(session, client, key="SECRETKEY")["entries"] == 2
    bad = tf.refresh_urlhaus(session, mock({"nomatch": (200, "")}), key="SECRETKEY")  # mock answers 404
    assert "SECRETKEY" not in str(bad) and bad["error"] == "HTTP 404"


def test_refresh_if_stale_skips_fresh_feeds(session, monkeypatch):
    monkeypatch.setattr(tf.settings, "abusech_auth_key", "")
    client = mock({"openphish": (200, OPENPHISH)})
    first = tf.refresh_if_stale(session, client)
    assert {r["feed"] for r in first} == {"openphish", "urlhaus"}
    assert [r["feed"] for r in tf.refresh_if_stale(session, client)] == ["urlhaus"]  # openphish fresh; urlhaus empty -> retried


def test_safe_browsing_mock_cache_and_no_key_in_url(monkeypatch):
    tf._SB_CACHE.clear()
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING", "cacheDuration": "300s",
                                                      "threat": {"url": "http://bad.example/"}}]})
    client = httpx.Client(transport=httpx.MockTransport(handler))
    r = tf.check_safe_browsing(["http://bad.example/", "http://ok.example/"], api_key="K123", client=client)
    assert r["results"] == {"http://bad.example/": ["SOCIAL_ENGINEERING"], "http://ok.example/": []}
    assert r["flags"][0]["code"] == "safe_browsing_social_engineering"
    assert "K123" not in str(seen[0].url) and seen[0].headers["x-goog-api-key"] == "K123"
    tf.check_safe_browsing(["http://bad.example/"], api_key="K123", client=client)
    assert len(seen) == 1  # second call served from cache
    monkeypatch.setattr(tf.settings, "safe_browsing_api_key", "")
    assert tf.check_safe_browsing(["http://a.example/"])["available"] is False


def test_safe_browsing_http_error_is_graceful():
    tf._SB_CACHE.clear()
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(403)))
    assert tf.check_safe_browsing(["http://a.example/"], api_key="K", client=client) == {
        "available": False, "reason": "HTTP 403", "results": {}}


def test_live_safe_browsing_test_page():
    from app.config import settings
    if not settings.safe_browsing_api_key:
        pytest.skip("no key")
    tf._SB_CACHE.clear()
    r = tf.check_safe_browsing(["http://testsafebrowsing.appspot.com/s/phishing.html", "https://example.com/"])
    assert r["available"] and r["results"]["http://testsafebrowsing.appspot.com/s/phishing.html"]
    assert r["results"]["https://example.com/"] == []


def test_big_platforms_and_official_brands_never_host_matched(session):
    """Regression: the real URLhaus feed is ~98% github.com; host-level matching flagged github.com itself."""
    tf._replace_feed(session, "urlhaus", [
        "https://github.com/someone/malware.exe", "https://raw.githubusercontent.com/x/y/z.ps1",
        "https://cdn.discordapp.com/attachments/1/2/a.exe", "https://www.sbi.co.in/hacked-page",
        "http://203.0.113.9/bad.exe"])
    assert tf.lookup_url(session, "https://github.com/")["listed"] is False
    assert tf.lookup_url(session, "https://raw.githubusercontent.com/other/repo/main/a.txt")["listed"] is False
    assert tf.lookup_url(session, "https://cdn.discordapp.com/attachments/9/9/b.png")["listed"] is False
    assert tf.lookup_url(session, "https://www.sbi.co.in/")["listed"] is False
    assert tf.lookup_url(session, "https://github.com/someone/malware.exe")["listed"] is True   # exact URL still caught
    assert tf.lookup_url(session, "http://203.0.113.9/other.php")["listed"] is True              # dedicated bad host is host-matched


def test_host_match_reports_one_flag_per_feed(session):
    tf._replace_feed(session, "urlhaus", [f"http://203.0.113.9/p{i}.exe" for i in range(6)])
    flags = tf.lookup_url(session, "http://203.0.113.9/new")["flags"]
    assert [f["code"] for f in flags] == ["host_listed_urlhaus"]
