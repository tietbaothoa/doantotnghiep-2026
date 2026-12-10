"""Evaluate rule-only, content-only, and rule+content detection on JSONL data."""
from __future__ import annotations

import argparse
import json
import pickle
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import classification_report, confusion_matrix

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.train_content_webattack import content_text, read_jsonl
from src.detection.merger import merge
from src.detection.rule_based.detector import RuleDetector
from src.ingestion.schema import NormalizedLog


def to_log(record: dict) -> NormalizedLog | None:
    if not record.get("method") or not record.get("path") or not record.get("status"):
        return None
    from datetime import datetime, timezone

    return NormalizedLog(
        timestamp=datetime.now(timezone.utc),
        source_ip=record.get("ip") or "0.0.0.0",
        method=record.get("method") or "GET",
        path=record.get("path") or "/",
        query_string=record.get("query"),
        status_code=int(record.get("status") or 200),
        response_size=record.get("size"),
        user_agent=record.get("user_agent"),
        source="webattack_cvss",
        raw_line=record.get("raw") or "",
    )


def metrics(y_true: list[int], y_pred: list[int]) -> dict:
    return {
        "classification_report": classification_report(
            y_true,
            y_pred,
            output_dict=True,
            zero_division=0,
        ),
        "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--test", default="data/webattack_cvss/test.jsonl")
    parser.add_argument("--model", default="data/models/lgbm_content.pkl")
    parser.add_argument("--out", default="scripts/generated/webattack_eval/detection_report.json")
    args = parser.parse_args()

    records = read_jsonl(ROOT / args.test)
    with (ROOT / args.model).open("rb") as f:
        artifact = pickle.load(f)
    model = artifact["model"]
    vectorizer = artifact["vectorizer"]
    threshold = float(artifact.get("threshold", 0.5))

    detector = RuleDetector()
    y_true = []
    rule_pred = []
    content_pred = []
    merged_pred = []
    per_type = {}

    texts = [content_text(r) for r in records]
    content_scores = model.predict_proba(vectorizer.transform(texts))[:, 1]

    for record, content_score in zip(records, content_scores):
        log = to_log(record)
        if log is None:
            continue
        rule = detector.detect(log)
        merged = merge(rule.max_score, float(content_score))
        label = int(record["label"])
        attack_type = record.get("attack_type", "unknown")

        y_true.append(label)
        rule_pred.append(1 if rule.max_score >= 0.5 else 0)
        content_pred.append(1 if content_score >= threshold else 0)
        merged_pred.append(1 if merged >= 0.5 else 0)
        bucket = per_type.setdefault(attack_type, {"total": 0, "merged_hits": 0})
        bucket["total"] += 1
        bucket["merged_hits"] += int(label == 1 and merged >= 0.5)

    report = {
        "threshold": threshold,
        "samples": len(y_true),
        "rule_only": metrics(y_true, rule_pred),
        "content_only": metrics(y_true, content_pred),
        "rule_content": metrics(y_true, merged_pred),
        "per_attack_type_recall": {
            attack_type: round(v["merged_hits"] / v["total"], 4) if v["total"] else 0
            for attack_type, v in per_type.items()
            if attack_type != "normal"
        },
    }

    out = ROOT / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
