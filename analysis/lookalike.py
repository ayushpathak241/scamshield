"""Lookalike-domain detection: BK-tree + Levenshtein, homoglyphs, punycode, keywords.

Layer: application (DNS names). Scammers register domains that LOOK like a real
brand: typos (hdfcbnak.com), added words (sbi-kyc-update.com), look-alike characters
(paypa1.com, Cyrillic "а" for Latin "a"), or the real name used as a subdomain
(sbi.co.in.secure-login.xyz).

BK-tree (Burkhard-Keller): a tree for fast "find all words within edit distance d".
Each child edge is labelled with its distance to the parent. By the triangle inequality,
a query only needs to visit children whose edge label lies in [dist - d, dist + d],
so most of the tree is skipped. Levenshtein distance = minimum single-character
insertions, deletions and substitutions needed to turn one string into another.
"""
import json
import re
import unicodedata
from collections.abc import Callable
from pathlib import Path

import idna

from analysis.util import base_domain

BRANDS: dict[str, tuple[str, str]] = {
    d: (v[0], v[1]) for d, v in json.loads((Path(__file__).parent / "brands.json").read_text()).items()
    if not d.startswith("_")
}
KEYWORDS = (
    "kyc", "verify", "verification", "update", "refund", "secure", "security", "login", "signin", "account",
    "support", "helpdesk", "reward", "claim", "lucky", "prize", "otp", "alert", "wallet", "customer",
    "care", "lottery", "gift", "cashback", "blocked", "suspend", "confirm", "invoice", "payment",
)
RISKY_TLDS = {"xyz", "top", "click", "loan", "icu", "cfd", "sbs", "monster", "work", "zip", "mov", "gq", "tk", "ml", "cf"}

# Visually confusable non-Latin letters -> the Latin letter they imitate.
CONFUSABLES = {
    "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "һ": "h", "ԁ": "d", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ı": "i",
    "ο": "o", "α": "a", "ε": "e", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "υ": "u", "χ": "x",
}
_ASCII_LOOKALIKES = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "3": "e", "5": "s", "$": "s"})


def _flag(code: str, severity: str, detail: str, **extra) -> dict:
    return {"code": code, "severity": severity, "detail": detail, **extra}


# --------------------------------------------------------------------------
# Levenshtein + BK-tree (written from scratch)
# --------------------------------------------------------------------------
def levenshtein(a: str, b: str) -> int:
    """Dynamic programming over two rows: O(len(a) * len(b)) time, O(len(b)) memory."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1,                # deletion
                               current[j - 1] + 1,             # insertion
                               previous[j - 1] + (ca != cb)))  # substitution
        previous = current
    return previous[-1]


class BKTree:
    def __init__(self, distance: Callable[[str, str], int] = levenshtein):
        self.distance = distance
        self.root: list | None = None  # node = [word, payload, {edge_distance: child_node}]
        self.size = 0
        self.distance_calls = 0  # lets tests/viva show how much the tree prunes

    def _dist(self, a: str, b: str) -> int:
        self.distance_calls += 1
        return self.distance(a, b)

    def add(self, word: str, payload=None) -> None:
        if self.root is None:
            self.root, self.size = [word, payload, {}], 1
            return
        node = self.root
        while True:
            d = self._dist(word, node[0])
            if d == 0:
                return  # already present
            child = node[2].get(d)
            if child is None:
                node[2][d] = [word, payload, {}]
                self.size += 1
                return
            node = child

    def search(self, word: str, max_distance: int) -> list[tuple[int, str, object]]:
        """All stored words within `max_distance` edits, closest first."""
        found, stack = [], [self.root] if self.root else []
        while stack:
            node = stack.pop()
            d = self._dist(word, node[0])
            if d <= max_distance:
                found.append((d, node[0], node[1]))
            for edge, child in node[2].items():
                if d - max_distance <= edge <= d + max_distance:  # triangle inequality prune
                    stack.append(child)
        return sorted(found, key=lambda t: (t[0], t[1]))


def _build_tree() -> BKTree:
    tree = BKTree()
    for domain, info in BRANDS.items():
        tree.add(domain, info)
    return tree


_TREE = _build_tree()


# --------------------------------------------------------------------------
# Homoglyphs
# --------------------------------------------------------------------------
def skeleton(text: str) -> str:
    """Reduce look-alike characters to a canonical form so 'paypa1' == 'paypal'."""
    text = unicodedata.normalize("NFKC", text).lower()
    text = "".join(CONFUSABLES.get(c, c) for c in text)
    text = text.replace("rn", "m").replace("vv", "w")
    return text.translate(_ASCII_LOOKALIKES)


def scripts_in(text: str) -> set[str]:
    out = set()
    for ch in text:
        if ch.isalpha():
            out.add(unicodedata.name(ch, "UNKNOWN").split()[0])  # LATIN, CYRILLIC, GREEK...
    return out


def to_unicode(domain: str) -> str:
    try:
        return idna.decode(domain)
    except (idna.IDNAError, UnicodeError):
        return domain


def is_transposition(a: str, b: str) -> bool:
    """True if b is a with two ADJACENT characters swapped (hdfcbnak vs hdfcbank).
    Plain Levenshtein counts that as 2 edits, but it is the most common typing slip."""
    if len(a) != len(b):
        return False
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]


def _label(domain: str) -> str:
    return base_domain(domain).split(".")[0]


def _tokens(label: str) -> list[str]:
    return [t for t in re.split(r"[-_.0-9]+", label) if t]


# --------------------------------------------------------------------------
# Main entry points
# --------------------------------------------------------------------------
def analyze_domain(domain: str) -> dict:
    d = domain.lower().strip().rstrip(".")
    d = d.removeprefix("www.")
    out = {"domain": d, "official": False, "brand": None, "matches": [], "keywords": [], "flags": []}
    if not d or "." not in d:
        return out

    for official, (brand, _cat) in BRANDS.items():
        if d == official or d.endswith("." + official):
            return {**out, "official": True, "brand": brand}

    unicode_form = to_unicode(d)
    base = base_domain(d)
    label = _label(d)
    unicode_label = _label(unicode_form)
    flags, matches = out["flags"], out["matches"]

    def add_match(official_domain, reason, severity, detail, distance=None):
        brand, category = BRANDS[official_domain]
        if any(_label(m["official_domain"]) == _label(official_domain) and m["reason"] == reason for m in matches):
            return  # amazon.in and amazon.com share a name; report the impersonation once
        matches.append({"brand": brand, "category": category, "official_domain": official_domain,
                        "reason": reason, "distance": distance})
        flags.append(_flag(reason, severity, detail, brand=brand, official=official_domain, distance=distance))

    # 1) real brand domain used as a subdomain of something else: sbi.co.in.evil.com
    for official in BRANDS:
        if f".{official}." in f".{d}.":
            add_match(official, "brand_as_subdomain", "high",
                      f"'{d}' contains the real domain {official} but actually belongs to {base}.")

    # 2) look-alike characters: mixed scripts, IDN, or skeleton equal to a brand's name
    if "xn--" in d or unicode_form != d:
        flags.append(_flag("punycode_domain", "medium", f"{d} is an internationalised domain ({unicode_form})."))
    if len(scripts_in(unicode_label)) > 1:
        flags.append(_flag("mixed_script", "high",
                           f"'{unicode_label}' mixes alphabets {sorted(scripts_in(unicode_label))}, a classic homograph trick."))
    sk_label = skeleton(unicode_label)
    for official in BRANDS:
        brand_label = _label(official)
        if base != official and sk_label == skeleton(brand_label) and unicode_label != brand_label:
            add_match(official, "homoglyph", "high",
                      f"'{unicode_label}' is built from look-alike characters imitating '{brand_label}' ({official}).")

    # 3) typos / near matches via BK-tree on whole registrable domains
    for dist, official, _info in _TREE.search(base, 2):
        if dist == 0:
            continue
        swap = is_transposition(base, official)
        if (dist <= (1 if len(official) <= 8 else 2) or swap) and not any(m["official_domain"] == official for m in matches):
            add_match(official, "typosquat", "high" if dist == 1 or swap else "medium",
                      f"'{base}' is only {dist} character(s) away from {official}.", distance=dist)

    # 4) brand name inside the label (combosquatting) or same name with another TLD
    tokens = _tokens(label)
    for official in BRANDS:
        brand_label = _label(official)
        if base == official or any(m["official_domain"] == official for m in matches):
            continue
        in_tokens = brand_label in tokens
        substring = len(brand_label) >= 6 and brand_label in label
        if label == brand_label:
            add_match(official, "same_name_other_tld", "medium",
                      f"'{base}' reuses the name '{brand_label}' with a different ending (real site: {official}).")
        elif in_tokens or substring:
            add_match(official, "brand_in_domain", "high",
                      f"'{base}' contains the brand name '{brand_label}' but is not {official}.")

    # 5) scam vocabulary and risky TLD
    out["keywords"] = [k for k in KEYWORDS if k in label]
    if out["keywords"]:
        sev = "medium" if matches else "low"
        flags.append(_flag("suspicious_keywords", sev, f"Domain contains scam-style words: {', '.join(out['keywords'])}."))
    if d.rsplit(".", 1)[-1] in RISKY_TLDS:
        flags.append(_flag("risky_tld", "low", f".{d.rsplit('.', 1)[-1]} is a TLD frequently used for throwaway scam sites."))
    return out


def analyze_domains(domains: list[str]) -> list[dict]:
    seen, results = set(), []
    for raw_domain in domains:
        d = (raw_domain or "").lower().strip()
        if d and d not in seen:
            seen.add(d)
            results.append(analyze_domain(d))
    return results
