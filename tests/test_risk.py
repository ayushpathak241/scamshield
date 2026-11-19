import re
import string
from pathlib import Path

from analysis import i18n, risk
from analysis.risk import assess

ROOT = Path(__file__).resolve().parent.parent


def flag(code, severity="high", **extra):
    return {"code": code, "severity": severity, "detail": "x", **extra}


def link(url="http://x.example/a", host="x.example", **kw):
    return {"url": url, "host": host, "flags": [], **kw}


def good_auth(domain="google.com"):
    return {"from_domain": domain, "sending_ip": "1.2.3.4", "spf": {"result": "pass", "domain": domain},
            "dkim": {"result": "pass", "signatures": [{"domain": domain, "result": "pass"}]},
            "dmarc": {"result": "pass"}, "mx": {"has_mx": True}, "ptr": {"forward_confirmed": True, "ip": "1.2.3.4"}}


# ---- completeness guards ----------------------------------------------------------------
SCORED = set(risk.POINTS) | {"ml_text_high", "ml_url_high", "sender_verified", "dmarc_pass"}


def placeholders(text):
    return {f for _, f, _, _ in string.Formatter().parse(text) if f}


def test_every_scored_code_has_all_three_languages_with_same_placeholders():
    assert set(i18n.REASONS) >= SCORED, sorted(SCORED - set(i18n.REASONS))
    for code, table in {**i18n.REASONS, **i18n.LIMITATIONS}.items():
        assert set(table) == {"en", "hi", "mr"}, code
        assert all(table[lang].strip() for lang in table), code
        assert placeholders(table["hi"]) == placeholders(table["en"]) == placeholders(table["mr"]), code
    assert set(risk.CATEGORY_OF) >= SCORED


def test_ui_strings_complete():
    for lang in i18n.LANGS:
        ui = i18n.UI[lang]
        assert set(ui["verdict"]) == set(ui["headline"]) == set(ui["advice"]) == {"Safe", "Suspicious", "Scam"}
        assert all("{score}" in h for h in ui["headline"].values())
        assert len(ui["complaint_steps"]) == len(i18n.UI["en"]["complaint_steps"])
        assert all(len(ui["advice"][v]) == len(i18n.UI["en"]["advice"][v]) for v in ui["advice"])
    assert "Marathi" not in str(i18n.UI) and "देवनागरी" not in str(i18n.UI)


def test_every_flag_code_emitted_by_analysis_modules_is_scored_or_explicitly_ignored():
    ignored = {"tls_unavailable", "trace_timeout",   # informational only
               "safe_browsing_"}                    # prefix of a dynamically built code (see threat_feeds)
    emitted = set()
    for path in (ROOT / "analysis").glob("*.py"):
        if path.name in ("risk.py", "i18n.py", "complaint.py", "pipeline.py"):
            continue
        src = path.read_text()
        emitted |= set(re.findall(r'_flag\(\s*"(\w+)"', src)) | set(re.findall(r'"code":\s*"(\w+)"', src))
        emitted |= set(re.findall(r'\("(\w+_mismatch)"', src))
    missing = emitted - set(risk.POINTS) - ignored - {"code"}
    assert not missing, f"flags with no points/translations: {sorted(missing)}"


# ---- scoring behaviour --------------------------------------------------------------------
def test_empty_bundle_is_safe():
    r = assess({})
    assert r["score"] == 0 and r["verdict"] == "Safe" and r["reasons"] == []


def test_verdict_boundaries():
    def auth(**results):
        return {"from_domain": "x.example", "sending_ip": "1.2.3.4", "spf": {"result": results.get("spf", "pass")},
                "dkim": {"result": results.get("dkim", "pass")}, "dmarc": {"result": "pass"}}
    assert assess({"auth": auth(spf="fail", dkim="fail")})["verdict"] == "Safe"          # 15+12 -5 = 22
    two = assess({"auth": {**auth(spf="fail", dkim="fail"), "dmarc": {"result": "fail", "policy": "reject"}}})
    assert two["score"] == 45 and two["verdict"] == "Suspicious"   # 15+12+20 = 47, auth category capped at 45
    three = assess({"auth": {**auth(spf="fail", dkim="fail"), "dmarc": {"result": "fail"}},
                    "domains": [{"domain": "hdfcbnak.com", "source": "from", "official": False,
                                 "flags": [flag("typosquat", brand="HDFC Bank", official="hdfcbank.com")]}]})
    assert three["score"] == 70 and three["verdict"] == "Scam"      # 45 (auth, capped) + 25 (typosquat)


def test_category_cap_and_repeat_dampening():
    flags = [flag("display_mismatch", shown="a.com", real=f"e{i}.example") for i in range(6)]
    checks = {"links": [link(f"http://e{i}.example/", f"e{i}.example", flags=[flags[i]]) for i in range(6)]}
    r = assess(checks)
    pts = sorted((i["points"] for i in r["reasons"]), reverse=True)
    assert pts == [25, 12, 6]                      # 1st full, 2nd half, 3rd quarter, rest nothing
    checks["links"][0]["flags"] += [flag("at_sign_trick"), flag("ip_address_url"), flag("password_on_http")]
    assert assess(checks)["breakdown"]["links"] == 45  # links category capped at 45


def test_verified_official_sender_is_safe_even_when_ml_is_alarmed():
    checks = {"domains": [{"domain": "accounts.google.com", "source": "from", "official": True, "brand": "Google", "flags": []}],
              "auth": good_auth("accounts.google.com"),
              "ml": {"text": {"phishing_probability": 0.95}}}
    r = assess(checks)
    assert r["verdict"] == "Safe" and r["trusted_sender"] and r["score"] == 0
    assert [g["code"] for g in r["good_signs"]] == ["sender_verified"]
    # the ML reason is still reported, but cut to 30% (13 -> 4)
    assert next(x for x in r["reasons"] if x["code"] == "ml_text_high")["points"] == 4


def test_same_ml_score_without_trust_counts_fully():
    r = assess({"ml": {"text": {"phishing_probability": 0.95}}})
    assert r["score"] == 13 and r["verdict"] == "Safe"   # ML alone can never make a Scam (max 15 + 10 points)


def test_spoofed_official_domain_is_penalised():
    auth = good_auth("sbi.co.in")
    auth["dmarc"] = {"result": "fail", "policy": "reject"}
    r = assess({"domains": [{"domain": "sbi.co.in", "source": "from", "official": True, "brand": "SBI", "flags": []}], "auth": auth})
    codes = {x["code"] for x in r["reasons"]}
    assert {"dmarc_fail", "official_sender_fails_auth"} <= codes and not r["trusted_sender"]


def test_threat_intel_match_forces_scam():
    r = assess({"links": [link(feeds={"flags": [flag("listed_openphish")]})]})
    assert r["verdict"] == "Scam" and r["score"] == 90 and "threat_intelligence_match" in r["overrides"]
    r2 = assess({"safe_browsing": {"available": True, "results": {"http://bad.example/": ["SOCIAL_ENGINEERING"]}}})
    assert r2["score"] >= 90


def test_disguised_executable_attachment_override():
    att = {"filename": "inv.pdf.exe", "flags": [flag("double_extension"), flag("dangerous_type")]}
    r = assess({"mime": {"attachments": [att]}})
    assert r["score"] >= 75 and r["verdict"] == "Scam"


def test_no_sending_ip_does_not_penalise_spf_and_limitations_are_listed():
    r = assess({"headers": {"headers_limited": True, "mismatches": []},
                "auth": {"from_domain": "x.example", "sending_ip": None, "spf": {"result": "none"},
                         "dkim": {"result": "none"}, "dmarc": {"result": "none"}}})
    codes = {x["code"] for x in r["reasons"]}
    assert "spf_none" not in codes and "dkim_none" in codes
    assert [lim["code"] for lim in r["limitations"]] == ["headers_limited"] and r["confidence"] == 85


def test_unknown_flag_codes_never_crash():
    r = assess({"links": [link(flags=[flag("brand_new_future_flag")])]})
    assert r["unscored_flags"] == ["brand_new_future_flag"] and r["score"] == 0


def test_every_reason_has_three_rendered_languages_without_leftover_braces():
    checks = {"domains": [{"domain": "paypa1.com", "source": "from", "official": False,
                           "flags": [flag("homoglyph", brand="PayPal", official="paypal.com")]}],
              "sender_rdap": {"domain": "paypa1.com", "flags": [flag("domain_very_new", days=3)]},
              "links": [link(flags=[flag("display_mismatch", shown="paypal.com", real="x.example")])]}
    for reason in assess(checks)["reasons"]:
        assert set(reason["text"]) == {"en", "hi", "mr"}
        assert all("{" not in t and "?" not in t for t in reason["text"].values()), reason["text"]
    dn = next(x for x in assess(checks)["reasons"] if x["code"] == "domain_very_new")
    assert "3" in dn["text"]["hi"] and "3" in dn["text"]["mr"]


def test_display_mismatch_to_an_official_domain_counts_less():
    mismatch = flag("display_mismatch", shown="abuse.ch", real="c.gle")
    official = {"domain": "c.gle", "source": "link", "official": True, "brand": "Google", "flags": []}
    weak = assess({"domains": [official], "links": [link("https://c.gle/x", "c.gle", flags=[mismatch])]})
    strong = assess({"links": [link("https://c.gle/x", "c.gle", flags=[mismatch])]})
    assert weak["score"] == 8 and strong["score"] == 25
