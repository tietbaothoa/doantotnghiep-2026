"""Train the deployed content model on the union of the de-duplicated
WebAttack and CSIC 2010 training splits (threshold tuned on the union of the
validation splits) and overwrite data/models/lgbm_content.pkl.

Same features and hyper-parameters as src/detection/ml/trainer.py; only the
training data changes. The pipeline itself is unchanged."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.detection.ml.trainer import train_content_model  # noqa: E402

OUT = ROOT / "data/combined"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for split in ("train", "validation"):
        lines = []
        for ds in ("webattack_dedup", "csic2010"):
            lines += [l for l in (ROOT / f"data/{ds}/{split}.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        (OUT / f"{split}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    train_content_model(
        train_path=OUT / "train.jsonl",
        val_path=OUT / "validation.jsonl",
        model_out="data/models/lgbm_content.pkl",
        report_dir="scripts/generated/thesis_eval/deploy_model",
    )


if __name__ == "__main__":
    main()
