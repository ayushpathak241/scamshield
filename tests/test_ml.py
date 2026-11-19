"""ML tests: feature extraction and text prep are exact; training/prediction run on tiny fake data."""
import numpy as np
import pytest

from analysis.mime import parse_bytes
from ml import common, predict
from ml.text_prep import email_to_text, html_to_text
from ml.url_features import FEATURE_NAMES, entropy, extract, normalize, split_url


def feat(url):
    return dict(zip(FEATURE_NAMES, extract(url), strict=True))


def test_url_normalisation_and_split():
    assert normalize("HTTPS://www.Example.com/a") == "Example.com/a"
    assert split_url("http://user@evil.example:8080/p/q?x=1&y=2#f") == ("evil.example", "/p/q", "x=1&y=2", "user@evil.example:8080")


def test_scheme_does_not_change_features():
    assert extract("https://www.site.example/login") == extract("site.example/login")


def test_feature_values():
    f = feat("http://192.168.0.1/a/b.php?x=1&y=2")
    assert f["is_ip_host"] == 1 and f["ext_php"] == 1 and f["path_depth"] == 2 and f["n_params"] == 2
    g = feat("https://secure-login.paypal.com.evil.top/verify@x")
    assert g["host_dots"] == 4 and g["hyphens_host"] == 1 and g["count_at"] == 1 and g["tld_top"] == 1
    assert g["keyword_count"] >= 3 and g["has_userinfo"] == 0
    assert feat("https://xn--80ak6aa92e.com/")["has_punycode"] == 1
    assert len(extract("a.example")) == len(FEATURE_NAMES)


def test_entropy():
    assert entropy("aaaa") == 0
    assert entropy("abcd") == pytest.approx(2.0)
    assert entropy("qzxjvkw93") > entropy("google.com")


def test_html_to_text_skips_scripts_and_styles():
    html = "<html><head><title>x</title><style>p{}</style></head><body><script>alert(1)</script><p>Hello <b>KYC</b></p></body></html>"
    assert html_to_text(html) == "Hello KYC"


def test_email_to_text_uses_subject_and_html_fallback():
    raw = (b"Subject: URGENT Verify\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
           b"<p>Dear customer, <script>evil()</script>update your KYC now at the link below.</p>")
    text = email_to_text(parse_bytes(raw))
    assert text.startswith("urgent verify") and "update your kyc" in text and "evil" not in text


def test_model_versioning_and_graceful_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "MODELS_DIR", tmp_path)
    predict.reload_models()
    assert predict.predict_text("hello") ["available"] is False
    assert predict.predict_url("a.example")["available"] is False
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    model = make_pipeline(TfidfVectorizer(), LogisticRegression())
    model.fit(["verify kyc now urgent", "update bank account urgent", "lunch tomorrow team", "meeting notes attached"], [1, 1, 0, 0])
    common.save_model("email_text", model, {"selected": "test"})
    common.save_model("email_text", model, {"selected": "test"})
    assert (tmp_path / "email_text_v2.joblib").exists() and (tmp_path / "email_text_v2.json").exists()
    assert common.load_latest("email_text")[1]["version"] == 2
    predict.reload_models()
    p = predict.predict_text("URGENT verify your kyc")
    assert p["available"] and p["phishing_probability"] > 0.5 and p["version"] == 2
    predict.reload_models()


def test_metrics_helper():
    m = common.metrics([1, 1, 0, 0], [1, 0, 0, 0])
    assert m["precision"] == 1.0 and m["recall"] == 0.5 and m["confusion_matrix"] == [[2, 0], [1, 1]]


def test_url_forest_trains_on_features():
    from sklearn.ensemble import RandomForestClassifier

    from ml.url_features import extract_many
    urls = ["github.com/a/b", "wikipedia.org/wiki/X", "secure-paypal-verify.top/login.php?id=1", "192.168.4.4/bank/confirm.php"] * 10
    y = np.array([0, 0, 1, 1] * 10)
    clf = RandomForestClassifier(n_estimators=10, random_state=0).fit(extract_many(urls), y)
    assert clf.predict(extract_many(["amazon-account-verify.xyz/signin.php"]))[0] == 1
