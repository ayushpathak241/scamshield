"""Train the URL classifier: lexical features + Random Forest.

Run: python -m ml.train_url
Evaluation is GROUPED BY DOMAIN: all URLs of one domain land on the same side of every split,
so scores measure how well the model handles domains it has never seen (a random split would
inflate scores because one site contributes thousands of near-identical URLs).
External checks: live OpenPhish URLs from our feed cache (phishing recall) and the homepages of
the official brand domains (false-positive rate).
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold,
    cross_validate,
)

from analysis.lookalike import BRANDS
from analysis.util import base_domain
from ml.common import RAW_DIR, REPORTS_DIR, metrics, save_model, sha256_file
from ml.url_features import FEATURE_NAMES, extract_many, normalize, split_url

SEED = 42
URL_JSON = RAW_DIR / "hf_urls" / "urls.json"
CV_SAMPLE = 200_000  # CV on a sample keeps training time reasonable


def forest() -> RandomForestClassifier:
    # Kept deliberately small: unlimited trees on 800k rows would be hundreds of MB.
    return RandomForestClassifier(n_estimators=80, max_depth=18, min_samples_leaf=8, max_samples=0.25,
                                  n_jobs=-1, random_state=SEED, class_weight="balanced_subsample")


def is_bare(key: str) -> pd.Series:
    return ~key.str.contains(r"[/?#]", regex=True) | key.str.fullmatch(r"[^/?#]+/")


def equalise_bare_domains(df: pd.DataFrame, target: float = 0.25) -> tuple[pd.DataFrame, dict]:
    """In the raw data 52% of phishing URLs are bare domains vs 11% of benign ones, so a model learns
    'bare domain => phishing' and flags real homepages (88% of official brand homepages in our first run).
    Fix the confound: give BOTH classes the same bare-domain share by (a) adding homepage URLs for benign
    domains already in the data and (b) dropping some bare phishing domains."""
    rng = np.random.default_rng(SEED)
    df = df.copy()
    df["bare"] = is_bare(df["key"])
    info = {"bare_share_before": {int(k): round(float(v), 3) for k, v in df.groupby("label")["bare"].mean().items()}}
    ben, phi = df[df.label == 0], df[df.label == 1]
    need = int((target * len(ben) - ben.bare.sum()) / (1 - target))
    hosts = ben[~ben.bare].drop_duplicates("host")
    add = hosts.sample(n=min(need, len(hosts)), random_state=SEED).copy()
    add["key"] = add["host"] + "/"
    add["text"] = add["key"]
    add["bare"] = True
    bare_phi = phi[phi.bare]
    keep_bare = int(target / (1 - target) * (~phi.bare).sum())
    drop = bare_phi.sample(n=max(len(bare_phi) - keep_bare, 0), random_state=SEED).index
    out = pd.concat([df.drop(index=drop), add]).drop_duplicates("key").reset_index(drop=True)
    info["added_benign_homepages"] = len(add)
    info["dropped_phishing_bare"] = len(drop)
    info["bare_share_after"] = {int(k): round(float(v), 3) for k, v in out.groupby("label")["bare"].mean().items()}
    _ = rng  # reserved for future randomised steps
    return out, info


def load() -> pd.DataFrame:
    df = pd.DataFrame(json.load(open(URL_JSON)))  # noqa: SIM115 - one-shot read of a trusted local file
    df["key"] = df["text"].astype(str).map(lambda u: normalize(u).lower().rstrip("/"))
    df["host"] = df["key"].map(lambda k: split_url(k)[0])
    df = df[df["host"].str.contains(".", regex=False)]  # drop rows that are not URLs
    conflicting = df.groupby("key")["label"].nunique()
    df = df[~df["key"].isin(conflicting[conflicting > 1].index)].drop_duplicates("key")
    df["group"] = df["host"].map(base_domain)
    return df.reset_index(drop=True)


def load_balanced() -> tuple[pd.DataFrame, dict]:
    df, info = equalise_bare_domains(load())
    df["group"] = df["host"].map(base_domain)
    return df, info


def external_sets() -> dict:
    out = {}
    try:
        from sqlalchemy import select

        from db.models import FeedCache
        from db.session import SessionLocal
        with SessionLocal() as s:
            phish = s.execute(select(FeedCache.entry).where(FeedCache.feed == "openphish")).scalars().all()
        if phish:
            out["openphish_live"] = (phish, 1)
    except Exception as exc:  # noqa: BLE001 - feed cache is optional for training
        print(f"[external] feed cache unavailable: {type(exc).__name__}", flush=True)
    homepages = [f"{p}{d}/" for d in BRANDS for p in ("", "www.")]
    out["brand_homepages"] = (homepages, 0)
    return out


def main() -> None:
    t0 = time.time()
    df, balance_info = load_balanced()
    print(f"[balance] {balance_info}", flush=True)
    print(f"[data] {len(df)} unique URLs, {df.group.nunique()} domains, phishing share {df.label.mean():.1%}", flush=True)
    x = extract_many(df["key"])
    y = df["label"].to_numpy()
    groups = df["group"].to_numpy()
    print(f"[features] {x.shape[1]} features in {time.time() - t0:.0f}s", flush=True)

    train_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED).split(x, y, groups))
    x_tr, y_tr, g_tr = x[train_idx], y[train_idx], groups[train_idx]

    rng = np.random.default_rng(SEED)
    sample = rng.choice(len(x_tr), size=min(CV_SAMPLE, len(x_tr)), replace=False)
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    res = cross_validate(forest(), x_tr[sample], y_tr[sample], groups=g_tr[sample], cv=cv,
                         scoring=["precision", "recall", "f1", "accuracy"])
    cv_summary = {m: {"mean": round(float(res[f"test_{m}"].mean()), 4), "std": round(float(res[f"test_{m}"].std()), 4)}
                  for m in ("precision", "recall", "f1", "accuracy")}
    print(f"[cv] grouped 5-fold on {len(sample)} URLs: {cv_summary}", flush=True)

    model = forest().fit(x_tr, y_tr)
    holdout = metrics(y[test_idx], model.predict(x[test_idx]))
    print(f"[holdout] unseen domains: {holdout}", flush=True)

    external = {}
    for name, (urls, label) in external_sets().items():
        pred = model.predict(extract_many(urls))
        external[name] = {"n": len(urls), "flagged_as_phishing_rate": round(float(pred.mean()), 4),
                          "expected_label": label}
    print(f"[external] {external}", flush=True)

    importances = sorted(zip(FEATURE_NAMES, model.feature_importances_, strict=True), key=lambda t: -t[1])[:12]
    final = forest().fit(x, y)  # deployed model: same recipe on 100% of the data
    report = {"dataset": {"file": URL_JSON.name, "sha256": sha256_file(URL_JSON), "unique_urls": len(df),
                          "domains": int(df.group.nunique()), "phishing_share": round(float(df.label.mean()), 4),
                          "train": len(train_idx), "test": len(test_idx)},
              "bare_domain_balancing": balance_info, "features": len(FEATURE_NAMES), "cv_grouped_5fold": cv_summary, "holdout_unseen_domains": holdout,
              "external": external, "top_features": [(n, round(float(v), 4)) for n, v in importances]}
    REPORTS_DIR.mkdir(exist_ok=True)
    (REPORTS_DIR / "url_metrics.json").write_text(json.dumps(report, indent=2))
    path = save_model("url_lexical", final, {"holdout": holdout, "external": external, "feature_names": list(FEATURE_NAMES),
                                             "dataset_sha256": report["dataset"]["sha256"]})
    print(f"[saved] {path.name} ({path.stat().st_size / 1e6:.1f} MB)  total {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    main()
