"""Train and compare email text classifiers (TF-IDF + 4 models, stratified 5-fold CV).

Run: python -m ml.train_email
Data (see ml/DATASETS.md): public phishing-vs-safe email corpus for training/testing, plus two
EXTERNAL checks the model never trains on: SpamAssassin mail (different source and era) and a
small hand-written synthetic set of Indian-style scams.
"""
import json
import sys
import tarfile
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from analysis.mime import parse_bytes
from ml.common import ML_DIR, RAW_DIR, REPORTS_DIR, metrics, save_model, sha256_file
from ml.text_prep import clean, email_to_text

SEED = 42
EMAIL_CSV = RAW_DIR / "hf_emails" / "Phishing_Email.csv"
SYNTHETIC_CSV = ML_DIR / "data" / "synthetic_india.csv"


def load_public() -> pd.DataFrame:
    df = pd.read_csv(EMAIL_CSV).rename(columns={"Email Text": "text", "Email Type": "label"})
    df = df.dropna(subset=["text"])
    df["text"] = df["text"].astype(str).map(clean)
    df = df[df["text"].str.len() > 20]
    df["y"] = (df["label"] == "Phishing Email").astype(int)
    conflicting = df.groupby("text")["y"].nunique()
    df = df[~df["text"].isin(conflicting[conflicting > 1].index)]  # same text labelled both ways: drop
    return df.drop_duplicates("text")[["text", "y"]].reset_index(drop=True)  # duplicates would leak across folds


def load_spamassassin() -> tuple[list[str], list[str]]:
    base = RAW_DIR / "spamassassin"
    out = []
    for archive in ("hard_ham.tar.bz2", "spam_2.tar.bz2"):
        dest = base / archive.split(".")[0]
        if not dest.exists():
            with tarfile.open(base / archive) as tar:
                tar.extractall(dest, filter="data")  # 'data' filter blocks unsafe paths/links
        texts = []
        for f in sorted(p for p in dest.rglob("*") if p.is_file() and p.name != "cmds"):
            texts.append(email_to_text(parse_bytes(f.read_bytes())))  # parsed only, never executed
        out.append([t for t in texts if len(t) > 20])
    return out[0], out[1]


def make_models() -> dict:
    return {
        "logistic_regression": LogisticRegression(max_iter=2000, C=10, class_weight="balanced"),
        "naive_bayes": MultinomialNB(alpha=0.1),
        "linear_svm": LinearSVC(C=1.0, class_weight="balanced"),
        "random_forest": RandomForestClassifier(n_estimators=150, n_jobs=-1, random_state=SEED,
                                                class_weight="balanced_subsample"),
    }


def pipeline(clf) -> Pipeline:
    tfidf = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_df=0.9, max_features=30000,
                            sublinear_tf=True, stop_words="english")
    return Pipeline([("tfidf", tfidf), ("clf", clf)])


def main() -> None:
    t0 = time.time()
    df = load_public()
    print(f"[data] {len(df)} unique emails after cleaning; phishing share {df.y.mean():.1%}", flush=True)
    x_train, x_test, y_train, y_test = train_test_split(df.text, df.y, test_size=0.2, stratify=df.y, random_state=SEED)
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    scoring = ["precision", "recall", "f1", "accuracy"]

    comparison = {}
    for name, clf in make_models().items():
        start = time.time()
        res = cross_validate(pipeline(clf), x_train, y_train, cv=cv, scoring=scoring,
                             n_jobs=1 if name == "random_forest" else 5)
        comparison[name] = {m: {"mean": round(float(res[f"test_{m}"].mean()), 4), "std": round(float(res[f"test_{m}"].std()), 4)}
                            for m in scoring}
        comparison[name]["seconds"] = round(time.time() - start, 1)
        print(f"[cv] {name:20} F1 {comparison[name]['f1']['mean']:.4f} +/- {comparison[name]['f1']['std']:.4f}  "
              f"P {comparison[name]['precision']['mean']:.4f}  R {comparison[name]['recall']['mean']:.4f}  "
              f"({comparison[name]['seconds']}s)", flush=True)

    best = max(comparison, key=lambda n: (comparison[n]["f1"]["mean"], -comparison[n]["seconds"]))
    print(f"[select] best by mean CV F1: {best}", flush=True)

    # --- held-out test + external checks, using the model fitted on the training split only
    fitted = pipeline(make_models()[best]).fit(x_train, y_train)
    holdout = metrics(y_test, fitted.predict(x_test))
    ham, spam = load_spamassassin()
    syn = pd.read_csv(SYNTHETIC_CSV)
    syn_pred = fitted.predict(syn.text.map(clean))
    external = {
        "spamassassin_hard_ham": {"n": len(ham), "flagged_as_phishing_rate": round(float(fitted.predict(ham).mean()), 4),
                                  "note": "legitimate but spammy-looking mail; flagged rate = false-positive rate"},
        "spamassassin_spam": {"n": len(spam), "flagged_as_phishing_rate": round(float(fitted.predict(spam).mean()), 4),
                              "note": "unsolicited bulk mail (not strictly phishing); flagged rate = detection rate"},
        "synthetic_india": metrics(syn.label, syn_pred),
    }
    print(f"[holdout] {holdout}", flush=True)
    print(f"[external] {json.dumps(external)}", flush=True)

    # --- explainability: strongest words according to a logistic regression on ALL data
    lr = pipeline(LogisticRegression(max_iter=2000, C=10, class_weight="balanced")).fit(df.text, df.y)
    vocab = np.array(lr.named_steps["tfidf"].get_feature_names_out())
    coef = lr.named_steps["clf"].coef_[0]
    top = {"phishing": vocab[np.argsort(coef)[-20:][::-1]].tolist(), "safe": vocab[np.argsort(coef)[:20]].tolist()}

    # --- deployed model: same pipeline refitted on 100% of the data (metrics above come from the held-out 20%)
    deploy_clf = make_models()[best]
    if best == "linear_svm":
        deploy_clf = CalibratedClassifierCV(deploy_clf, cv=5)  # SVM has no probabilities; calibrate them
    final = pipeline(deploy_clf).fit(df.text, df.y)
    report = {
        "dataset": {"file": EMAIL_CSV.name, "sha256": sha256_file(EMAIL_CSV), "unique_emails": len(df),
                    "phishing_share": round(float(df.y.mean()), 4), "train": len(x_train), "test": len(x_test)},
        "cv_5fold_on_train": comparison, "selected": best, "holdout": holdout, "external": external,
        "top_terms": top,
    }
    REPORTS_DIR.mkdir(exist_ok=True)
    (REPORTS_DIR / "email_metrics.json").write_text(json.dumps(report, indent=2))
    path = save_model("email_text", final, {"selected": best, "holdout": holdout, "external": external,
                                            "dataset_sha256": report["dataset"]["sha256"]})
    print(f"[saved] {path.name}  total {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    main()
