"""Shared helpers: versioned model storage and metric calculation.

Models are saved as ml/models/<kind>_v<N>.joblib plus a <kind>_v<N>.json file with the
training metadata (dataset hashes, library versions, metrics). ml/models/latest.json says
which version the app should load.
"""
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import joblib
import sklearn
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

ML_DIR = Path(__file__).resolve().parent
MODELS_DIR = ML_DIR / "models"
REPORTS_DIR = ML_DIR / "reports"
RAW_DIR = ML_DIR / "data" / "raw"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def metrics(y_true, y_pred) -> dict:
    """Positive class = phishing/scam (1). Confusion matrix rows = true, cols = predicted: [[TN, FP], [FN, TP]]."""
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
        "n": len(y_true),
    }


def save_model(kind: str, model, metadata: dict) -> Path:
    MODELS_DIR.mkdir(exist_ok=True)
    existing = [int(p.stem.split("_v")[-1]) for p in MODELS_DIR.glob(f"{kind}_v*.joblib")]
    version = max(existing, default=0) + 1
    path = MODELS_DIR / f"{kind}_v{version}.joblib"
    joblib.dump(model, path, compress=3)
    metadata = {**metadata, "kind": kind, "version": version, "file": path.name,
                "trained_at": datetime.now(UTC).isoformat(), "sklearn": sklearn.__version__,
                "size_mb": round(path.stat().st_size / 1e6, 2)}
    (MODELS_DIR / f"{kind}_v{version}.json").write_text(json.dumps(metadata, indent=2))
    latest_file = MODELS_DIR / "latest.json"
    latest = json.loads(latest_file.read_text()) if latest_file.exists() else {}
    latest[kind] = {"file": path.name, "version": version}
    latest_file.write_text(json.dumps(latest, indent=2))
    return path


def load_latest(kind: str):
    """Return (model, metadata) or None when no model has been trained yet."""
    latest_file = MODELS_DIR / "latest.json"
    if not latest_file.exists():
        return None
    entry = json.loads(latest_file.read_text()).get(kind)
    if not entry or not (MODELS_DIR / entry["file"]).exists():
        return None
    meta_file = MODELS_DIR / entry["file"].replace(".joblib", ".json")
    meta = json.loads(meta_file.read_text()) if meta_file.exists() else {}
    return joblib.load(MODELS_DIR / entry["file"]), meta
