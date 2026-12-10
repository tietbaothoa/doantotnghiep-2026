"""Evaluate the deployed stage 1 exactly as the pipeline runs it: the deployed
artifact data/models/lgbm_content.pkl (trained on the union of both training
splits), the rule detector, merge() and the alert threshold.

1. Labelled test splits of WebAttack (de-duplicated) and CSIC 2010 -> metrics.
2. The unlabelled lab logs used in the thesis (input/access.log, input/test.log
   of the original project folder by default) -> parse / flag counts, for the
   qualitative check of section 3.4.3.

Output: scripts/generated/thesis_eval/deployed_report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_benchmark import metrics, per_type_recall, read_jsonl, to_log  # noqa: E402
from src.config import ALERT_THRESHOLD  # noqa: E402
from src.detection.merger import merge  # noqa: E402
from src.detection.ml.detector import MLDetector  # noqa: E402
from src.detection.rule_based.detector import RuleDetector  # noqa: E402
from src.ingestion.normalizer import Normalizer  # noqa: E402

OUT = ROOT / "scripts/generated/thesis_eval"


def lab_log(path: Path, norm: Normalizer, rd: RuleDetector, ml: MLDetector) -> dict:
    lines = [l for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    rows = []
    for raw in lines:
        log = norm.parse_line(raw, source="nginx")
        if log is None:
            rows.append({"parsed": False, "raw": raw[:200]})
            continue
        r = rd.detect(log)
        s = ml.score(log)
        m = merge(r.max_score, s)
        rows.append({"parsed": True, "rule": round(r.max_score, 3), "content": round(s, 3), "merged": round(m, 3),
                     "flagged": m >= ALERT_THRESHOLD, "rules": r.matched_rules[:3] if hasattr(r, "matched_rules") else [],
                     "request": f"{log.method} {log.path}{'?' + log.query_string if log.query_string else ''}"[:160]})
    p = [r for r in rows if r["parsed"]]
    return {
        "lines": len(rows), "parsed": len(p), "unparsed": [r["raw"] for r in rows if not r["parsed"]],
        "flagged": sum(r["flagged"] for r in p),
        "flagged_with_rule": sum(r["flagged"] and r["rule"] > 0 for r in p),
        "flagged_without_rule": sum(r["flagged"] and r["rule"] == 0 for r in p),
        "rule_hit_not_flagged": sum((not r["flagged"]) and r["rule"] > 0 for r in p),
        "rows": p,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab-dir", default=str(ROOT.parent / "LLMCaching-Access-Log-Analysis/input"))
    args = ap.parse_args()
    ml, rd, norm = MLDetector(), RuleDetector(), Normalizer()
    report = {"model_threshold": ml._threshold, "alert_threshold": ALERT_THRESHOLD, "test": {}, "lab": {}}
    for ds in ("webattack_dedup", "csic2010"):
        te = read_jsonl(ROOT / f"data/{ds}/test.jsonl")
        y = np.array([int(r["label"]) for r in te])
        logs = [to_log(r) for r in te]
        merged = np.array([merge(rd.detect(l).max_score, ml.score(l)) for l in logs])
        pred = (merged >= ALERT_THRESHOLD).astype(int)
        m = metrics(y, pred, merged)
        m["per_type_recall"] = per_type_recall(te, pred)
        report["test"][ds] = m
        print(ds, {k: m[k] for k in ("precision", "recall", "f1", "fpr", "pr_auc")})
    for name in ("access.log", "test.log"):
        p = Path(args.lab_dir) / name
        if p.exists():
            r = lab_log(p, norm, rd, ml)
            report["lab"][name] = r
            print(name, {k: v for k, v in r.items() if k not in ("rows", "unparsed")}, "unparsed:", len(r["unparsed"]))
    (OUT / "deployed_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False, default=float),
                                             encoding="utf-8")
    print("saved", OUT / "deployed_report.json")


if __name__ == "__main__":
    main()
