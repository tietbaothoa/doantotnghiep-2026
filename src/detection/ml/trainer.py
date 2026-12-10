"""Content-only LightGBM trainer.

Stage-1 detector trains on `data/webattack_cvss/`
(`chYassine/WebAttack-CVSSMetrics`). The eval pipeline entry point is
`scripts/train_content_webattack.py`; this module is the documented
`python -m src.detection.ml.trainer` command and shares the same artifacts.
"""
from __future__ import annotations

import json
import pickle
from pathlib import Path

import numpy as np
from lightgbm import LGBMClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, f1_score, precision_recall_fscore_support

from src.detection.ml.feature_extractor import build_content_text_from_record

CONTENT_MODEL_PATH = Path("data/models/lgbm_content.pkl")
DEFAULT_TRAIN_PATH = Path("data/webattack_cvss/train.jsonl")
DEFAULT_VAL_PATH = Path("data/webattack_cvss/validation.jsonl")
SOURCE_DATASET = "chYassine/WebAttack-CVSSMetrics"
_ROOT = Path(__file__).resolve().parents[3]


def _read_jsonl(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _resolve(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.exists():
        return candidate
    alt = _ROOT / candidate
    if alt.exists():
        return alt
    raise FileNotFoundError(f"Dataset not found: {path}")


def _best_threshold(y_true: np.ndarray, scores: np.ndarray) -> tuple[float, float]:
    best_t, best_f1 = 0.5, -1.0
    for threshold in np.linspace(0.2, 0.9, 71):
        preds = (scores >= threshold).astype(int)
        f1 = f1_score(y_true, preds, zero_division=0)
        if f1 > best_f1:
            best_t, best_f1 = float(threshold), float(f1)
    return best_t, best_f1


def train_content_model(
    train_path: str | Path = DEFAULT_TRAIN_PATH,
    val_path: str | Path = DEFAULT_VAL_PATH,
    model_out: str | Path = CONTENT_MODEL_PATH,
    report_dir: str | Path | None = None,
) -> dict:
    resolved_train = _resolve(train_path)
    resolved_val = _resolve(val_path)
    model_path = Path(model_out)
    if not model_path.is_absolute():
        model_path = _ROOT / model_path

    train = _read_jsonl(resolved_train)
    val = _read_jsonl(resolved_val)
    x_train_text = [build_content_text_from_record(r) for r in train]
    x_val_text = [build_content_text_from_record(r) for r in val]
    y_train = np.array([1 if int(r.get("label", 0)) > 0 else 0 for r in train])
    y_val = np.array([1 if int(r.get("label", 0)) > 0 else 0 for r in val])

    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(2, 5),
        max_features=10000,
        min_df=2,
    )
    x_train = vectorizer.fit_transform(x_train_text)
    x_val = vectorizer.transform(x_val_text)

    model = LGBMClassifier(
        objective="binary",
        class_weight="balanced",
        n_estimators=100,
        learning_rate=0.05,
        num_leaves=31,
        reg_alpha=0.1,
        reg_lambda=0.1,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(x_train, y_train)

    scores = model.predict_proba(x_val)[:, 1]
    threshold, val_f1 = _best_threshold(y_val, scores)
    preds = (scores >= threshold).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_val,
        preds,
        average="binary",
        zero_division=0,
    )
    report = {
        "threshold": threshold,
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "best_f1": float(val_f1),
        "source_dataset": SOURCE_DATASET,
        "train_path": str(resolved_train),
        "val_path": str(resolved_val),
        "n_train": int(len(train)),
        "n_val": int(len(val)),
        "n_features": int(x_train.shape[1]),
        "classification_report": classification_report(
            y_val,
            preds,
            output_dict=True,
            zero_division=0,
        ),
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    with model_path.open("wb") as f:
        pickle.dump({
            "model": model,
            "vectorizer": vectorizer,
            "threshold": threshold,
            "taxonomy": ["normal", "attack"],
            "source_dataset": SOURCE_DATASET,
        }, f)

    if report_dir is not None:
        out_dir = Path(report_dir)
        if not out_dir.is_absolute():
            out_dir = _ROOT / out_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "content_val_report.json").write_text(
            json.dumps(report, indent=2),
            encoding="utf-8",
        )
        (out_dir / "content_thresholds.json").write_text(
            json.dumps({"threshold": threshold}, indent=2),
            encoding="utf-8",
        )

    print(
        f"Content model saved to {model_path} "
        f"({len(train)} train, {len(val)} val, {x_train.shape[1]} features, "
        f"threshold={threshold:.2f}, val_f1={val_f1:.4f})"
    )
    return report


if __name__ == "__main__":
    train_content_model(report_dir="scripts/generated/webattack_eval")
