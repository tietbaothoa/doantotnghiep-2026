"""Train the content-only LightGBM detector on WebAttack-CVSSMetrics JSONL."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.detection.ml.feature_extractor import build_content_text_from_record as content_text
from src.detection.ml.trainer import _read_jsonl as read_jsonl
from src.detection.ml.trainer import train_content_model


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", default="data/webattack_cvss/train.jsonl")
    parser.add_argument("--val", default="data/webattack_cvss/validation.jsonl")
    parser.add_argument("--model-out", default="data/models/lgbm_content.pkl")
    parser.add_argument("--report-dir", default="scripts/generated/webattack_eval")
    args = parser.parse_args()

    report = train_content_model(
        train_path=args.train,
        val_path=args.val,
        model_out=args.model_out,
        report_dir=args.report_dir,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
