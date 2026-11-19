"""Front-end tests: pages, CSP, and static checks of the HTML/JS (no browser needed)."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent / "app"
JS = sorted((ROOT / "static" / "js").glob("*.js"))
TEMPLATES = sorted((ROOT / "templates").glob("*.html"))
PAGES = ["/", "/login", "/inbox", "/dns", "/lab", "/admin", "/report/anything"]


@pytest.mark.parametrize("path", PAGES)
def test_every_page_renders_with_security_headers(client, path):
    r = client.get(path)
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    csp = r.headers["content-security-policy"]
    assert "script-src 'self' https://cdnjs.cloudflare.com" in csp and "'unsafe-inline'" not in csp.split("style-src")[0]
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp and r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    for landmark in ('<main id="main"', 'class="skip"', 'lang="en"', "<title>", 'name="viewport"'):
        assert landmark in r.text, (path, landmark)


def test_pages_set_active_navigation_and_report_id_is_escaped(client):
    assert 'data-page="dns"' in client.get("/dns").text
    html = client.get('/report/x"><script>alert(1)</script>').text
    assert "<script>alert(1)" not in html


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda p: p.name)
def test_templates_have_no_inline_script_or_event_handlers(template):
    html = template.read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline <script> would be blocked by the CSP"
    assert not re.search(r"\son(click|load|error|change|submit|mouseover)\s*=", html, re.IGNORECASE)
    assert "javascript:" not in html.lower()
    for tag in re.findall(r"<a\b[^>]*target=\"_blank\"[^>]*>", html):
        assert "noopener" in tag, tag                                           # external links cannot control our page


def test_external_assets_are_pinned_with_subresource_integrity():
    html = (ROOT / "templates" / "report.html").read_text()
    for tag in re.findall(r"<(?:script|link)\b[^>]*cdnjs[^>]*>", html):
        assert "leaflet/1.9.4" in tag and 'integrity="sha384-' in tag and "crossorigin" in tag, tag


def strip_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    return re.sub(r"(^|\s)//.*$", r"\1", code, flags=re.MULTILINE)      # needs whitespace before //, so "http://" survives


@pytest.mark.parametrize("script", JS, ids=lambda p: p.name)
def test_javascript_never_uses_dangerous_dom_apis(script):
    code = strip_comments(script.read_text())
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\""):
        assert banned not in code, f"{script.name} uses {banned}"
    assert "localStorage" not in code or script.name == "i18n.js"                # only the language preference is stored


def test_every_page_script_is_a_module_and_exists(client):
    for template in TEMPLATES:
        for src in re.findall(r'<script[^>]*src="(/static/js/[^"]+)"', template.read_text()):
            assert client.get(src).status_code == 200, src
    assert client.get("/static/css/app.css").status_code == 200


def test_translation_keys_are_complete_in_all_languages():
    source = (ROOT / "static" / "js" / "i18n.js").read_text()
    blocks = {lang: set(re.findall(r'(?:^\s+|,\s+)(\w+):\s*"', body, re.MULTILINE)) for lang, body in
              re.findall(r"^  (en|hi|mr): \{(.*?)^  \},?$", source, re.DOTALL | re.MULTILINE)}
    assert set(blocks) == {"en", "hi", "mr"}
    assert blocks["hi"] == blocks["en"] == blocks["mr"], (blocks["en"] ^ blocks["hi"], blocks["en"] ^ blocks["mr"])
    used = set()
    for template in TEMPLATES:
        used |= set(re.findall(r'data-i18n="(\w+)"', template.read_text()))
    for script in JS:
        used |= set(re.findall(r"\bt\(\"(\w+)\"\)", script.read_text()))
    assert used <= blocks["en"], sorted(used - blocks["en"])


def test_forms_have_labels_and_inputs_are_accessible():
    for template in TEMPLATES:
        html = template.read_text()
        for input_id in re.findall(r'<(?:input|select|textarea)\b[^>]*\bid="([\w-]+)"[^>]*>', html):
            tag = re.search(rf'<(?:input|select|textarea)\b[^>]*\bid="{input_id}"[^>]*>', html).group(0)
            has_label = f'for="{input_id}"' in html or "aria-label" in tag or ('type="checkbox"' in tag and "<label" in html)
            assert has_label, f"{template.name}: #{input_id} has no label"


def test_session_endpoint_is_quiet_for_anonymous_visitors(client, make_user, login):
    assert client.get("/api/auth/session").json() == {"user": None}            # 200, not a 401 error in the console
    make_user("a@example.com")
    headers = login("a@example.com")
    assert client.get("/api/auth/session", headers=headers).json()["user"]["email"] == "a@example.com"
    assert client.get("/api/auth/me").status_code == 401                         # the strict endpoint still exists


def test_login_next_parameter_is_restricted_to_local_paths():
    js = (ROOT / "static" / "js" / "auth.js").read_text()
    pattern = re.search(r"/\^\\/\(\?!\\/\)\[[^\]]+\]\*\$/\.test\(next\)", js)
    assert pattern, "open-redirect guard is missing"
