"""Load the latest saved models and score emails / URLs.

Never raises when a model is missing: returns {"available": False, ...} so a scan still
completes (a missing check lowers confidence; it never crashes the scan).
"""
from functools import lru_cache

from ml.common import load_latest
from ml.text_prep import email_to_text
from ml.url_features import extract


@lru_cache(maxsize=2)
def _model(kind: str):
    return load_latest(kind)


def reload_models() -> None:
    _model.cache_clear()


def predict_text(text: str) -> dict:
    loaded = _model("email_text")
    if loaded is None:
        return {"available": False, "reason": "email model not trained (run `make train`)"}
    model, meta = loaded
    prob = float(model.predict_proba([text.lower()[:20000]])[0][1])
    return {"available": True, "phishing_probability": round(prob, 4), "model": meta.get("selected"),
            "version": meta.get("version")}


def predict_email(msg) -> dict:
    return predict_text(email_to_text(msg))


def predict_url(url: str) -> dict:
    loaded = _model("url_lexical")
    if loaded is None:
        return {"available": False, "reason": "URL model not trained (run `make train`)"}
    model, meta = loaded
    prob = float(model.predict_proba([extract(url)])[0][1])
    return {"available": True, "phishing_probability": round(prob, 4), "version": meta.get("version")}
