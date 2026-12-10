"""Benchmark stage-1 detectors on de-duplicated WebAttack and CSIC 2010 splits.

Compared configurations (same TF-IDF char n-gram features for every ML model):
  rules            - project rule set (custom + CRS regex), flag if score >= 0.5
  logreg           - Logistic Regression
  linear_svm       - Linear SVM
  random_forest    - Random Forest
  lightgbm         - LightGBM (project configuration)
  rules+lightgbm   - project merge() of rule score and LightGBM score, >= 0.5

ML thresholds are tuned on the validation split (max F1) and then frozen.
Also runs cross-dataset evaluation (train on one dataset, test on the other)
and dumps per-record stage-1 scores used later by the LLM experiments.

Usage:
    python scripts/thesis_eval/run_benchmark.py
"""
from __future__ import annotations

import csv
import json
import pickle
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.config import ALERT_THRESHOLD  # noqa: E402
from src.detection.merger import merge  # noqa: E402
from src.detection.ml.feature_extractor import build_content_text_from_record  # noqa: E402
from src.detection.rule_based.detector import RuleDetector  # noqa: E402
from src.ingestion.schema import NormalizedLog  # noqa: E402

DATASETS = {
    "webattack": ROOT / "data/webattack_dedup",
    "csic2010": ROOT / "data/csic2010",
}
OUT = ROOT / "scripts/generated/thesis_eval"


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def to_log(r: dict) -> NormalizedLog:
    return NormalizedLog(
        timestamp=datetime.now(timezone.utc),
        source_ip=r.get("ip") or "0.0.0.0",
        method=r.get("method") or "GET",
        path=r.get("path") or "/",
        query_string=r.get("query") or None,
        status_code=int(r.get("status") or 200),
        response_size=r.get("size"),
        user_agent=r.get("user_agent"),
        source=r.get("source") or "bench",
        raw_line=r.get("raw") or "",
    )


def vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), max_features=10000, min_df=2)


def make_models() -> dict:
    return {
        "logreg": LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000),
        "linear_svm": LinearSVC(C=1.0, class_weight="balanced"),
        "random_forest": RandomForestClassifier(
            n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=42
        ),
        "lightgbm": LGBMClassifier(
            objective="binary", class_weight="balanced", n_estimators=100,
            learning_rate=0.05, num_leaves=31, reg_alpha=0.1, reg_lambda=0.1,
            random_state=42, n_jobs=-1, verbose=-1,
        ),
    }


def model_scores(model, x) -> np.ndarray:
    if hasattr(model, "predict_proba"):
        return model.predict_proba(x)[:, 1]
    return model.decision_function(x)


def tune_threshold(y: np.ndarray, s: np.ndarray) -> float:
    cands = np.unique(np.quantile(s, np.linspace(0.01, 0.99, 197)))
    best_t, best_f1 = float(np.median(s)), -1.0
    for t in cands:
        f1 = f1_score(y, (s >= t).astype(int), zero_division=0)
        if f1 > best_f1:
            best_t, best_f1 = float(t), f1
    return best_t


def metrics(y: np.ndarray, pred: np.ndarray, scores: np.ndarray | None = None) -> dict:
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    out = {
        "precision": round(p, 4),
        "recall": round(r, 4),
        "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0,
        "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "accuracy": round((tp + tn) / len(y), 4),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }
    if scores is not None and len(np.unique(y)) > 1:
        out["pr_auc"] = round(float(average_precision_score(y, scores)), 4)
        out["roc_auc"] = round(float(roc_auc_score(y, scores)), 4)
    return out


def per_type_recall(records: list[dict], pred: np.ndarray) -> dict:
    agg: dict[str, list[int]] = {}
    for r, p in zip(records, pred):
        t = r.get("attack_type", "attack")
        if t == "normal":
            continue
        agg.setdefault(t, []).append(int(p))
    return {t: round(sum(v) / len(v), 4) for t, v in sorted(agg.items())}


def rule_scores(records: list[dict], det: RuleDetector) -> tuple[np.ndarray, list, float]:
    t0 = time.perf_counter()
    res = [det.detect(to_log(r)) for r in records]
    ms = (time.perf_counter() - t0) * 1000 / max(len(records), 1)
    return np.array([x.max_score for x in res]), res, ms


def run_dataset(name: str, det: RuleDetector) -> tuple[dict, dict]:
    d = DATASETS[name]
    train, val, test = (read_jsonl(d / f"{s}.jsonl") for s in ("train", "validation", "test"))
    ytr, yva, yte = (np.array([int(r["label"]) for r in s]) for s in (train, val, test))
    vec = vectorizer()
    t0 = time.perf_counter()
    xtr = vec.fit_transform([build_content_text_from_record(r) for r in train])
    vec_ms = (time.perf_counter() - t0) * 1000
    xva = vec.transform([build_content_text_from_record(r) for r in val])
    t0 = time.perf_counter()
    xte = vec.transform([build_content_text_from_record(r) for r in test])
    vec_test_ms_per_line = (time.perf_counter() - t0) * 1000 / len(test)

    results: dict = {"n": {"train": len(train), "val": len(val), "test": len(test)}}
    fitted: dict = {"vectorizer": vec}

    # rules
    r_te, r_res, r_ms = rule_scores(test, det)
    pred = (r_te >= ALERT_THRESHOLD).astype(int)
    results["rules"] = metrics(yte, pred, r_te) | {
        "ms_per_line": round(r_ms, 4),
        "per_type_recall": per_type_recall(test, pred),
    }

    # ML models
    for mname, model in make_models().items():
        t0 = time.perf_counter()
        model.fit(xtr, ytr)
        train_s = time.perf_counter() - t0
        thr = tune_threshold(yva, model_scores(model, xva))
        t0 = time.perf_counter()
        s = model_scores(model, xte)
        inf_ms = (time.perf_counter() - t0) * 1000 / len(test) + vec_test_ms_per_line
        pred = (s >= thr).astype(int)
        results[mname] = metrics(yte, pred, s) | {
            "threshold": round(thr, 4),
            "train_s": round(train_s + vec_ms / 1000, 2),
            "ms_per_line": round(inf_ms, 4),
            "per_type_recall": per_type_recall(test, pred),
        }
        fitted[mname] = (model, thr)

    # rules + lightgbm (project merge)
    lgbm, _ = fitted["lightgbm"]
    s_lgbm = lgbm.predict_proba(xte)[:, 1]
    merged = np.array([merge(a, b) for a, b in zip(r_te, s_lgbm)])
    pred = (merged >= ALERT_THRESHOLD).astype(int)
    results["rules+lightgbm"] = metrics(yte, pred, merged) | {
        "ms_per_line": round(results["rules"]["ms_per_line"] + results["lightgbm"]["ms_per_line"], 4),
        "per_type_recall": per_type_recall(test, pred),
    }

    # per-record dump for LLM experiments
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / f"stage1_scores_{name}.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["idx", "label", "attack_type", "rule_score", "lgbm_score", "merged",
                    "rule_types", "matched_rules"])
        for i, (r, a, b, m, rr) in enumerate(zip(test, r_te, s_lgbm, merged, r_res)):
            w.writerow([i, r["label"], r.get("attack_type"), round(float(a), 4),
                        round(float(b), 4), round(float(m), 4),
                        "|".join(rr.attack_types), "|".join(rr.matched_rules[:8])])
    return results, fitted


def cross_eval(src: str, dst: str, fitted: dict, det: RuleDetector) -> dict:
    test = read_jsonl(DATASETS[dst] / "test.jsonl")
    y = np.array([int(r["label"]) for r in test])
    vec = fitted["vectorizer"]
    lgbm, thr = fitted["lightgbm"]
    s = lgbm.predict_proba(vec.transform([build_content_text_from_record(r) for r in test]))[:, 1]
    r_te, _, _ = rule_scores(test, det)
    merged = np.array([merge(a, b) for a, b in zip(r_te, s)])
    return {
        "train_on": src,
        "test_on": dst,
        "lightgbm": metrics(y, (s >= thr).astype(int), s),
        "rules+lightgbm": metrics(y, (merged >= ALERT_THRESHOLD).astype(int), merged),
        "rules": metrics(y, (r_te >= ALERT_THRESHOLD).astype(int), r_te),
    }


def main() -> None:
    det = RuleDetector()
    report, fitted_all = {}, {}
    for name in DATASETS:
        print(f"== {name}")
        res, fitted = run_dataset(name, det)
        report[name] = res
        fitted_all[name] = fitted
        for k, v in res.items():
            if isinstance(v, dict) and "f1" in v:
                print(f"  {k:16s} P={v['precision']:.4f} R={v['recall']:.4f} "
                      f"F1={v['f1']:.4f} FPR={v['fpr']:.4f} ms/line={v.get('ms_per_line')}")
    report["cross_dataset"] = [
        cross_eval("webattack", "csic2010", fitted_all["webattack"], det),
        cross_eval("csic2010", "webattack", fitted_all["csic2010"], det),
    ]
    for c in report["cross_dataset"]:
        print(f"  cross {c['train_on']}->{c['test_on']}: "
              + ", ".join(f"{k} F1={c[k]['f1']:.4f}" for k in ("rules", "lightgbm", "rules+lightgbm")))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "benchmark_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    # save in-domain LightGBM artifacts for the LLM / pipeline experiments
    for name, fitted in fitted_all.items():
        model, thr = fitted["lightgbm"]
        with (ROOT / f"data/models/lgbm_content_{name}.pkl").open("wb") as f:
            pickle.dump({"model": model, "vectorizer": fitted["vectorizer"], "threshold": thr,
                         "taxonomy": ["normal", "attack"], "source_dataset": name}, f)
    print("saved", OUT / "benchmark_report.json")


if __name__ == "__main__":
    main()
