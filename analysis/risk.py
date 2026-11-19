"""Explainable risk engine: combines every check into a 0-100 score and a verdict.

Design (kept simple on purpose, so it can be explained in a viva):
  * Each finding ("flag") has a points value from the POINTS table. Points are ADDED, and every
    point added produces a reason with a human-readable sentence in English, Hindi and Marathi.
  * Each category (auth, lookalike, links, ...) has a cap, so one noisy area cannot dominate and
    twenty tiny findings cannot add up to a "Scam" on their own.
  * Trust signals SUBTRACT points: a genuine, authenticated mail from an official domain (e.g. a
    real Google security notice) is not a scam even if its wording looks alarming to the ML model.
  * Machine-learning scores are weighted lightly (max ~15 + ~10 points), and cut to 30% when the
    sender is verified, because public training data does not cover Indian transactional mail.
  * Threat-intelligence hits (known phishing/malware URLs) force a minimum score of 90.
  * Failed or skipped checks never crash a scan: they lower `confidence` and are listed in `limitations`.
"""
from analysis import i18n

# ---- points per finding: int, or {severity: points} --------------------------------------------------------
POINTS: dict[str, int | dict[str, int]] = {
    # headers
    "reply_to_mismatch": 12, "return_path_mismatch": 4, "message_id_mismatch": 2, "no_from_domain": 10,
    # authentication
    "spf_fail": 15, "spf_softfail": 8, "spf_none": 3, "spf_permerror": 5, "dkim_fail": 12, "dkim_none": 3,
    "dmarc_fail": 20, "dmarc_none": 4, "official_sender_fails_auth": 25, "no_mx": 12, "ptr_unconfirmed": 4,
    # lookalike domains
    "typosquat": {"high": 25, "medium": 15}, "homoglyph": 30, "brand_in_domain": 25, "brand_as_subdomain": 28,
    "same_name_other_tld": 12, "mixed_script": 25, "punycode_domain": 8,
    "suspicious_keywords": {"medium": 8, "low": 4}, "risky_tld": 5,
    # links
    "display_mismatch": 25, "at_sign_trick": 25, "ip_address_url": 20, "url_shortener": 8, "no_https": 3,
    "many_subdomains": 4, "odd_port": 4, "malformed_url": 5, "ssrf_blocked": 20, "domain_unresolvable": 6,
    "tls_invalid": 15, "https_downgrade": 8, "redirects_to_other_domain": {"medium": 8, "low": 3},
    "password_on_http": 25, "login_form": 6, "meta_refresh": 4, "redirect_loop": 6, "too_many_redirects": 8,
    "odd_redirect_scheme": 8,
    # TLS certificate / network
    "cert_self_signed": 15, "cert_untrusted": 12, "cert_hostname_mismatch": 15, "cert_expired": 12,
    "cert_not_yet_valid": 12, "cert_very_new": 8, "cert_new": 3, "host_unreachable": 3,
    # domain age
    "domain_very_new": 25, "domain_new": 15, "domain_recent": 5, "domain_not_registered": 5, "age_unknown": 2,
    # threat intelligence
    "listed_openphish": 60, "listed_urlhaus": 60, "host_listed_openphish": 20, "host_listed_urlhaus": 20,
    "safe_browsing_social_engineering": 60, "safe_browsing_malware": 60,
    "safe_browsing_unwanted_software": 40, "safe_browsing_potentially_harmful_application": 40,
    # attachments
    "dangerous_type": 30, "double_extension": 35, "type_mismatch": {"high": 25, "medium": 12},
    "macro_office": 15, "password_protected_archive": 25,
}
CATEGORY_OF = {
    **dict.fromkeys(["reply_to_mismatch", "return_path_mismatch", "message_id_mismatch", "no_from_domain"], "headers"),
    **dict.fromkeys(["spf_fail", "spf_softfail", "spf_none", "spf_permerror", "dkim_fail", "dkim_none", "dmarc_fail",
                     "dmarc_none", "official_sender_fails_auth", "no_mx", "ptr_unconfirmed"], "auth"),
    **dict.fromkeys(["typosquat", "homoglyph", "brand_in_domain", "brand_as_subdomain", "same_name_other_tld",
                     "mixed_script", "punycode_domain", "suspicious_keywords", "risky_tld"], "lookalike"),
    **dict.fromkeys(["display_mismatch", "at_sign_trick", "ip_address_url", "url_shortener", "no_https",
                     "many_subdomains", "odd_port", "malformed_url", "ssrf_blocked", "domain_unresolvable",
                     "tls_invalid", "https_downgrade", "redirects_to_other_domain", "password_on_http",
                     "login_form", "meta_refresh", "redirect_loop", "too_many_redirects", "odd_redirect_scheme"], "links"),
    **dict.fromkeys(["cert_self_signed", "cert_untrusted", "cert_hostname_mismatch", "cert_expired",
                     "cert_not_yet_valid", "cert_very_new", "cert_new"], "tls"),
    "host_unreachable": "network",
    **dict.fromkeys(["domain_very_new", "domain_new", "domain_recent", "domain_not_registered", "age_unknown"], "domain_age"),
    **dict.fromkeys([c for c in POINTS if c.startswith(("listed_", "host_listed_", "safe_browsing_"))], "threat"),
    **dict.fromkeys(["dangerous_type", "double_extension", "type_mismatch", "macro_office",
                     "password_protected_archive"], "attachments"),
    "ml_text_high": "ml", "ml_url_high": "ml", "sender_verified": "trust", "dmarc_pass": "trust",
}
CAPS = {"headers": 20, "auth": 45, "lookalike": 50, "links": 45, "tls": 25, "network": 5, "domain_age": 25,
        "threat": 100, "attachments": 45, "ml": 22, "trust": 0}
TRUST_FLOOR = -35
REPEAT_FACTORS = (1.0, 0.5, 0.25)  # the 1st, 2nd and 3rd finding of the same kind; further ones add nothing
SAFE_BELOW, SCAM_FROM = 30, 60
THREAT_MIN_SCORE, DANGEROUS_ATTACHMENT_MIN_SCORE = 90, 75


def _points(code: str, severity: str) -> int:
    value = POINTS[code]
    if isinstance(value, dict):
        return value.get(severity, min(value.values()))
    return value


class _Collector:
    def __init__(self):
        self.items: list[dict] = []
        self._seen: set = set()
        self.unscored: list[str] = []

    def add(self, code, where, severity="", points=None, dedupe_key=None, **params):
        if points is None:
            if code not in POINTS:
                self.unscored.append(code)
                return
            points = _points(code, severity)
        key = (code, dedupe_key or where)
        if key in self._seen or points == 0:
            return
        self._seen.add(key)
        self.items.append({"code": code, "category": CATEGORY_OF[code], "severity": severity, "where": where,
                           "base_points": points, "params": {"subject": where, **params}})

    def flags(self, flags, where, key=None, **extra):
        for f in flags or []:
            params = {k: v for k, v in f.items() if k not in ("code", "severity", "detail")}
            self.add(f["code"], where, f.get("severity", ""), dedupe_key=key, **{**extra, **params})


def _collect(checks: dict) -> tuple[_Collector, dict]:
    c = _Collector()
    ctx = {"trusted": False}
    c.flags((checks.get("headers") or {}).get("mismatches"), "headers")
    attachments = (checks.get("mime") or {}).get("attachments", [])
    for att in attachments:
        c.flags(att.get("flags"), att["filename"])

    # --- sender authentication (+ trust signals)
    auth = checks.get("auth") or {}
    from_domain = auth.get("from_domain")
    official = next((d for d in checks.get("domains", []) if d.get("source") == "from" and d.get("official")), None)
    if auth:
        have_ip = bool(auth.get("sending_ip"))
        spf = (auth.get("spf") or {}).get("result")
        if have_ip and spf in ("fail", "softfail", "none", "permerror"):
            c.add(f"spf_{spf}", from_domain or "?", domain=(auth["spf"].get("domain") or from_domain))
        dkim = (auth.get("dkim") or {}).get("result")
        if dkim in ("fail", "none"):
            c.add(f"dkim_{dkim}", from_domain or "?")
        dmarc = auth.get("dmarc") or {}
        if dmarc.get("result") == "fail":
            c.add("dmarc_fail", from_domain or "?", domain=from_domain, policy=dmarc.get("policy") or "none")
            if official:
                c.add("official_sender_fails_auth", from_domain, domain=from_domain)
        elif dmarc.get("result") == "none" and not official:
            c.add("dmarc_none", from_domain or "?", domain=from_domain)
        elif dmarc.get("result") == "pass":
            if official:
                ctx["trusted"] = True
                c.add("sender_verified", from_domain, points=-30, domain=from_domain, brand=official.get("brand"))
            else:
                c.add("dmarc_pass", from_domain, points=-5, domain=from_domain)
        mx = auth.get("mx") or {}
        if mx.get("has_mx") is False and not mx.get("implicit_mx_via_address"):
            c.add("no_mx", from_domain or "?", domain=from_domain)
        ptr = auth.get("ptr") or {}
        if ptr.get("forward_confirmed") is False:
            c.add("ptr_unconfirmed", ptr.get("ip", "?"))

    # --- lookalike domains (sender and link hosts)
    for d in checks.get("domains", []):
        c.flags(d.get("flags"), d["domain"])

    # --- domain age of the sender domain
    c.flags((checks.get("sender_rdap") or {}).get("flags"), (checks.get("sender_rdap") or {}).get("domain", "?"))

    # --- links
    url_ml_best = (0.0, None)
    official_hosts = {d["domain"] for d in checks.get("domains", []) if d.get("official")}
    for link in checks.get("links", []):
        host = link.get("host") or link["url"]
        for f in link.get("flags") or []:
            if f["code"] == "display_mismatch" and host in official_hosts:
                # text says one site but the link goes to an official brand domain (typical of tracking
                # wrappers such as c.gle): far weaker evidence than a link to an unknown domain
                c.add("display_mismatch", host, f.get("severity", ""), points=8, shown=f.get("shown"), real=f.get("real"))
            else:
                c.flags([f], host)
        trace = link.get("trace") or {}
        c.flags(trace.get("flags"), host)
        c.flags((link.get("tls") or {}).get("flags"), host)
        c.flags((link.get("network") or {}).get("flags"), host)
        c.flags((link.get("rdap") or {}).get("flags"), (link.get("rdap") or {}).get("domain", host))
        c.flags((link.get("feeds") or {}).get("flags"), link["url"], key=link["url"])
        p = (link.get("ml") or {}).get("phishing_probability")
        if p is not None and p > url_ml_best[0]:
            url_ml_best = (p, host)
    for url, types in ((checks.get("safe_browsing") or {}).get("results") or {}).items():
        for t in types:
            c.add(f"safe_browsing_{t.lower()}", url)

    # --- machine learning (light weights; cut to 30% for a verified sender)
    weight = 0.3 if ctx["trusted"] else 1.0
    p_text = ((checks.get("ml") or {}).get("text") or {}).get("phishing_probability")
    if p_text is not None and p_text > 0.5:
        pts = round(min(15.0, (p_text - 0.5) * 2 * 15) * weight)
        c.add("ml_text_high", "message", points=pts, pct=round(p_text * 100))
    if url_ml_best[0] > 0.6:
        pts = round(min(10.0, (url_ml_best[0] - 0.6) / 0.4 * 10) * weight)
        c.add("ml_url_high", url_ml_best[1], points=pts, pct=round(url_ml_best[0] * 100))
    return c, ctx


def _limitations(checks: dict) -> list[str]:
    out = []
    if checks.get("offline"):
        out.append("offline_mode")
    if (checks.get("headers") or {}).get("headers_limited"):
        out.append("headers_limited")
    auth = checks.get("auth") or {}
    if auth and not checks.get("offline") and any(
            (auth.get(k) or {}).get("result") == "temperror" for k in ("spf", "dmarc")):
        out.append("dns_incomplete")
    links = checks.get("links", [])
    if not checks.get("offline") and any(
            (lk.get("trace") or {}).get("hops") and (lk["trace"]["hops"][-1].get("error")) for lk in links):
        out.append("links_not_traced")
    if not checks.get("offline") and checks.get("feeds_empty"):
        out.append("no_threat_feeds")
    if not checks.get("offline") and links and (checks.get("safe_browsing") or {}).get("available") is False:
        out.append("safe_browsing_unavailable")
    ml = checks.get("ml") or {}
    if (ml.get("text") or {}).get("available") is False:
        out.append("ml_unavailable")
    return out


def assess(checks: dict) -> dict:
    """checks = the dict produced by analysis.pipeline.analyze_email (or hand-built in tests)."""
    collector, ctx = _collect(checks)

    # repeat dampening per code, then category caps
    seen_codes: dict[str, int] = {}
    for item in sorted(collector.items, key=lambda i: -i["base_points"]):
        n = seen_codes.get(item["code"], 0)
        seen_codes[item["code"]] = n + 1
        factor = REPEAT_FACTORS[n] if n < len(REPEAT_FACTORS) else 0.0
        item["points"] = round(item["base_points"] * factor)
    items = [i for i in collector.items if i["points"] != 0]

    totals: dict[str, int] = {}
    for item in items:
        totals[item["category"]] = totals.get(item["category"], 0) + item["points"]
    capped = {cat: (max(total, TRUST_FLOOR) if cat == "trust" else min(total, CAPS[cat])) for cat, total in totals.items()}
    score = max(0, min(100, sum(capped.values())))

    codes = {i["code"] for i in items}
    overrides = []
    if any(c.startswith(("listed_", "safe_browsing_")) for c in codes):
        if score < THREAT_MIN_SCORE:
            overrides.append("threat_intelligence_match")
        score = max(score, THREAT_MIN_SCORE)
    if {"double_extension", "dangerous_type"} <= codes and score < DANGEROUS_ATTACHMENT_MIN_SCORE:
        overrides.append("disguised_executable_attachment")
        score = DANGEROUS_ATTACHMENT_MIN_SCORE
    verdict = "Scam" if score >= SCAM_FROM else "Suspicious" if score >= SAFE_BELOW else "Safe"

    for item in items:
        item["text"] = i18n.render_all(item["code"], item["params"])
    reasons = sorted((i for i in items if i["points"] > 0), key=lambda i: -i["points"])
    good = sorted((i for i in items if i["points"] < 0), key=lambda i: i["points"])
    limitations = _limitations(checks)
    confidence = max(20, 100 - 15 * len(limitations))

    def ui(lang):
        u = i18n.UI[lang]
        return {"verdict": u["verdict"][verdict], "headline": u["headline"][verdict].format(score=score),
                "advice": u["advice"][verdict]}

    return {
        "score": score, "verdict": verdict, "confidence": confidence,
        "reasons": reasons, "top_reasons": reasons[:5], "good_signs": good,
        "breakdown": capped, "overrides": overrides, "trusted_sender": ctx["trusted"],
        "limitations": [{"code": code, "text": i18n.render_all(code, {})} for code in limitations],
        "summary": {lang: ui(lang) for lang in i18n.LANGS},
        "unscored_flags": sorted(set(collector.unscored)),
    }
