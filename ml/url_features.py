"""Hand-crafted lexical features for the URL classifier (no network access needed).

Everything is computed from the URL string only. The scheme and a leading "www." are
removed first: in the training data benign URLs are mostly stored WITHOUT "https://", so a
model could otherwise "cheat" by learning that the scheme is present.
"""
import math
import re
from collections import Counter

import numpy as np

from analysis.links import SHORTENERS
from analysis.lookalike import KEYWORDS

TOP_TLDS = ["com", "net", "org", "in", "xyz", "top", "info", "ru", "cn", "io", "co", "de"]
EXTRA_WORDS = ("paypal", "bank", "amazon", "apple", "microsoft", "webscr", "password", "free", "bonus", "ebay")
_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_VOWELS = set("aeiou")
_SPECIALS = {"at": "@", "qmark": "?", "equals": "=", "amp": "&", "percent": "%", "underscore": "_",
             "tilde": "~", "hash": "#"}
_KEYWORDS = tuple(KEYWORDS) + EXTRA_WORDS

FEATURE_NAMES = (
    ["url_len", "host_len", "path_len", "query_len", "dots_total", "host_dots", "hyphens_host", "hyphens_total",
     "digits", "digit_ratio", "letter_ratio", "upper_ratio", "host_digits", "entropy_url", "entropy_host",
     "is_ip_host", "keyword_count", "path_depth", "n_params", "longest_digit_run", "max_label_len",
     "avg_label_len", "has_punycode", "double_slash_path", "ext_php", "ext_html", "ext_exec", "is_shortener",
     "vowel_ratio_host", "max_consonant_run", "has_userinfo", "has_port"]
    + [f"count_{name}" for name in _SPECIALS] + [f"tld_{t}" for t in TOP_TLDS] + ["tld_other"]
)


def entropy(text: str) -> float:
    """Shannon entropy in bits per character: random-looking strings score higher."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def normalize(url: str) -> str:
    u = _SCHEME.sub("", url.strip())
    return u[4:] if u.lower().startswith("www.") else u


def split_url(url: str) -> tuple[str, str, str, str]:
    """-> (host_without_port_or_userinfo, path, query, raw_host_part)"""
    u = normalize(url)
    raw_host = re.split(r"[/?#]", u, maxsplit=1)[0]
    rest = u[len(raw_host):]
    host = raw_host.rsplit("@", 1)[-1].split(":")[0].lower()
    path_query = rest.split("#", 1)[0]
    path, _, query = path_query.partition("?")
    return host, path, query, raw_host


def _longest_run(text: str, predicate) -> int:
    best = cur = 0
    for ch in text:
        cur = cur + 1 if predicate(ch) else 0
        best = max(best, cur)
    return best


def extract(url: str) -> list[float]:
    u = normalize(url)
    host, path, query, raw_host = split_url(url)
    labels = host.split(".") if host else [""]
    letters = sum(c.isalpha() for c in u)
    digits = sum(c.isdigit() for c in u)
    n = max(len(u), 1)
    sld = "".join(c for c in labels[-2] if c.isalpha()) if len(labels) >= 2 else ""
    lower = u.lower()
    tld = labels[-1]
    feats = [
        len(u), len(host), len(path), len(query), u.count("."), host.count("."), host.count("-"), u.count("-"),
        digits, digits / n, letters / n, sum(c.isupper() for c in u) / n, sum(c.isdigit() for c in host),
        entropy(u), entropy(host), 1.0 if _IP.match(host) else 0.0,
        sum(k in lower for k in _KEYWORDS), path.count("/"), (query.count("&") + 1) if query else 0,
        _longest_run(u, str.isdigit), max(len(x) for x in labels), sum(len(x) for x in labels) / len(labels),
        1.0 if "xn--" in host else 0.0, 1.0 if "//" in path else 0.0,
        1.0 if path.lower().endswith(".php") else 0.0, 1.0 if path.lower().endswith((".html", ".htm")) else 0.0,
        1.0 if path.lower().endswith((".exe", ".zip", ".apk", ".scr", ".js", ".rar")) else 0.0,
        1.0 if host in SHORTENERS else 0.0,
        (sum(c in _VOWELS for c in sld) / len(sld)) if sld else 0.0,
        _longest_run(sld, lambda c: c not in _VOWELS),
        1.0 if "@" in raw_host else 0.0, 1.0 if ":" in raw_host.rsplit("@", 1)[-1] else 0.0,
    ]
    feats += [float(u.count(ch)) for ch in _SPECIALS.values()]
    feats += [1.0 if tld == t else 0.0 for t in TOP_TLDS] + [1.0 if tld not in TOP_TLDS else 0.0]
    return feats


def extract_many(urls) -> np.ndarray:
    return np.array([extract(u) for u in urls], dtype=np.float32)
