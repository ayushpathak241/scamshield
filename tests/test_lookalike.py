import random

import pytest

from analysis.lookalike import (
    BKTree,
    analyze_domain,
    analyze_domains,
    is_transposition,
    levenshtein,
    skeleton,
)


def test_levenshtein_known_values():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("", "abc") == 3 and levenshtein("same", "same") == 0
    assert levenshtein("hdfcbank", "hdfcbnak") == 2 and is_transposition("hdfcbnak", "hdfcbank")


def test_bktree_matches_brute_force_and_prunes():
    rng = random.Random(7)
    words = {"".join(rng.choices("abcde", k=rng.randint(3, 7))) for _ in range(400)}
    tree = BKTree()
    for w in words:
        tree.add(w)
    assert tree.size == len(words)
    for query in ["abcd", "edcba", "aaaa", "bcdea"]:
        expected = sorted((levenshtein(query, w), w) for w in words if levenshtein(query, w) <= 2)
        got = [(d, w) for d, w, _ in tree.search(query, 2)]
        assert got == expected
    tree.distance_calls = 0
    tree.search("abcd", 1)
    assert tree.distance_calls < len(words)  # pruning: far fewer comparisons than a linear scan


def codes(domain):
    return {f["code"] for f in analyze_domain(domain)["flags"]}


def test_official_domains_and_subdomains_pass():
    for d in ["sbi.co.in", "mail.sbi.co.in", "www.hdfcbank.com", "netbanking.hdfcbank.com", "echallan.parivahan.gov.in"]:
        r = analyze_domain(d)
        assert r["official"] and r["flags"] == []


@pytest.mark.parametrize("domain,expected", [
    ("hdfcbnak.com", "typosquat"),                         # swapped letters
    ("icicibank.co", "typosquat"),                         # one letter off
    ("sbi-kyc-update.example", "brand_in_domain"),         # brand + scam words
    ("paypa1.com", "homoglyph"),                           # 1 for l
    ("rnicrosoft.com", "homoglyph"),                       # rn for m
    ("xn--80ak6aa92e.com", "homoglyph"),                   # Cyrillic 'apple'
    ("sbi.co.in.secure-login.example", "brand_as_subdomain"),
    ("hdfcbank.org", "same_name_other_tld"),
])
def test_scam_patterns_detected(domain, expected):
    assert expected in codes(domain)


def test_mixed_script_and_keywords_and_tld():
    assert "mixed_script" in codes("pаypal.com")  # Cyrillic а inside Latin letters
    assert {"suspicious_keywords", "risky_tld"} <= codes("refund-claim-now.top")


@pytest.mark.parametrize("domain", ["example.com", "github.com", "visibility.com", "localhost", "stackoverflow.com"])
def test_innocent_domains_not_flagged(domain):
    assert analyze_domain(domain)["flags"] == []


def test_skeleton_and_dedupe():
    assert skeleton("paypa1") == skeleton("paypal")
    assert [c for c in codes("amaz0n.in")].count("homoglyph") == 1
    assert len(analyze_domains(["a.example", "A.example", "b.example", ""])) == 2
