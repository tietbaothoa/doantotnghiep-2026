"""Prepare de-duplicated benchmark splits for the thesis experiments.

1. WebAttack-CVSSMetrics: remove records whose content text duplicates another
   record (the original random split leaked ~half of the test set into train),
   drop content strings that appear with conflicting labels, then stratified
   70/15/15 split by attack_type.
2. HTTP DATASET CSIC 2010: parse the raw HTTP requests, convert each request to
   one Nginx combined log record (POST body appended to the query string, since
   combined logs do not keep the body; flag kept in `body_in_query`),
   de-duplicate, stratified 70/15/15 split by label.

Usage:
    python scripts/thesis_eval/prepare_datasets.py --csic-dir ../datasets_ext/csic2010
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.detection.ml.feature_extractor import build_content_text_from_record  # noqa: E402

SEED = 42
RATIOS = (0.70, 0.15, 0.15)


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def dedup(records: list[dict]) -> tuple[list[dict], dict]:
    by_text: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_text[build_content_text_from_record(r)].append(r)
    kept, conflicts, dup_removed = [], 0, 0
    for text, group in by_text.items():
        labels = {int(g["label"]) for g in group}
        if len(labels) > 1:
            conflicts += len(group)
            continue
        kept.append(group[0])
        dup_removed += len(group) - 1
    return kept, {
        "input": len(records),
        "unique_kept": len(kept),
        "duplicates_removed": dup_removed,
        "conflicting_label_records_dropped": conflicts,
    }


def stratified_split(records: list[dict], key: str) -> dict[str, list[dict]]:
    rng = random.Random(SEED)
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        groups[str(r.get(key))].append(r)
    out = {"train": [], "validation": [], "test": []}
    for _, group in sorted(groups.items()):
        rng.shuffle(group)
        n = len(group)
        n_train = round(n * RATIOS[0])
        n_val = round(n * RATIOS[1])
        out["train"] += group[:n_train]
        out["validation"] += group[n_train:n_train + n_val]
        out["test"] += group[n_train + n_val:]
    for split in out.values():
        rng.shuffle(split)
    return out


def split_stats(splits: dict[str, list[dict]]) -> dict:
    return {
        name: {
            "n": len(rows),
            "label": dict(Counter(int(r["label"]) for r in rows)),
            "attack_type": dict(Counter(r.get("attack_type", "?") for r in rows)),
        }
        for name, rows in splits.items()
    }


def leakage(splits: dict[str, list[dict]]) -> int:
    train_texts = {build_content_text_from_record(r) for r in splits["train"]}
    return sum(build_content_text_from_record(r) in train_texts for r in splits["test"])


# ── WebAttack ───────────────────────────────────────────────────────────────

def prepare_webattack(out_dir: Path) -> dict:
    raw = read_jsonl(ROOT / "data/webattack_cvss/raw.jsonl")
    raw = [r for r in raw if r.get("method") and r.get("path") and r.get("status")]
    old_split_leak = None
    try:
        old = {
            "train": read_jsonl(ROOT / "data/webattack_cvss/train.jsonl"),
            "test": read_jsonl(ROOT / "data/webattack_cvss/test.jsonl"),
        }
        old_split_leak = {"test_records": len(old["test"]), "test_in_train": leakage(old)}
    except FileNotFoundError:
        pass
    kept, stats = dedup(raw)
    splits = stratified_split(kept, "attack_type")
    for name, rows in splits.items():
        write_jsonl(out_dir / f"{name}.jsonl", rows)
    report = {
        "dataset": "chYassine/WebAttack-CVSSMetrics",
        "dedup": stats,
        "old_split_leakage": old_split_leak,
        "new_split_leakage_test_in_train": leakage(splits),
        "splits": split_stats(splits),
    }
    (out_dir / "prepare_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


# ── CSIC 2010 ───────────────────────────────────────────────────────────────

_REQ_START = re.compile(r"^(GET|POST|PUT) (http://\S+) HTTP/1\.[01]$")


def parse_csic_file(path: Path, label: int) -> list[dict]:
    lines = path.read_text(encoding="latin-1").splitlines()
    records, i = [], 0
    while i < len(lines):
        m = _REQ_START.match(lines[i].rstrip("\r"))
        if not m:
            i += 1
            continue
        method, url = m.group(1), m.group(2)
        headers, i = {}, i + 1
        while i < len(lines) and lines[i].strip():
            if ":" in lines[i]:
                k, v = lines[i].split(":", 1)
                headers[k.strip().lower()] = v.strip()
            i += 1
        body = ""
        if method in ("POST", "PUT"):
            # body is the first non-empty line after the blank separator
            j = i
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines) and not _REQ_START.match(lines[j].rstrip("\r")):
                body = lines[j].strip()
                i = j + 1
        parts = urlsplit(url)
        query = parts.query
        if body:
            query = f"{query}&{body}" if query else body
        ua = headers.get("user-agent", "-")
        uri = parts.path + (f"?{query}" if query else "")
        raw = (
            f'10.0.0.1 - - [10/Dec/2010:10:00:00 +0100] "{method} {uri} HTTP/1.1" '
            f'200 0 "-" "{ua}"'
        )
        records.append({
            "raw": raw,
            "method": method,
            # store path/query exactly as the pipeline sees them: NormalizedLog
            # URL-decodes both twice (src/ingestion/schema.py); the WebAttack
            # records are stored decoded too. The raw line stays percent-encoded.
            "path": unquote(unquote(parts.path)),
            "query": unquote(unquote(query)),
            "status": 200,
            "size": 0,
            "user_agent": ua,
            "label": label,
            "attack_type": "attack" if label else "normal",
            "body_in_query": bool(body),
            "source": "csic2010",
        })
    return records


def prepare_csic(csic_dir: Path, out_dir: Path) -> dict:
    files = {
        "normalTrafficTraining.txt": 0,
        "normalTrafficTest.txt": 0,
        "anomalousTrafficTest.txt": 1,
    }
    records, per_file = [], {}
    for name, label in files.items():
        rows = parse_csic_file(csic_dir / name, label)
        per_file[name] = len(rows)
        records += rows
    kept, stats = dedup(records)
    splits = stratified_split(kept, "label")
    for name, rows in splits.items():
        write_jsonl(out_dir / f"{name}.jsonl", rows)
    report = {
        "dataset": "HTTP DATASET CSIC 2010",
        "parsed_per_file": per_file,
        "dedup": stats,
        "new_split_leakage_test_in_train": leakage(splits),
        "post_with_body": sum(r["body_in_query"] for r in kept),
        "splits": split_stats(splits),
    }
    (out_dir / "prepare_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csic-dir", default=str(ROOT.parent / "datasets_ext" / "csic2010"))
    args = ap.parse_args()
    wa = prepare_webattack(ROOT / "data/webattack_dedup")
    print(json.dumps({k: wa[k] for k in ("dedup", "old_split_leakage", "new_split_leakage_test_in_train")}, indent=2))
    print({k: v["n"] for k, v in wa["splits"].items()})
    cs = prepare_csic(Path(args.csic_dir), ROOT / "data/csic2010")
    print(json.dumps({k: cs[k] for k in ("parsed_per_file", "dedup", "post_with_body", "new_split_leakage_test_in_train")}, indent=2))
    print({k: (v["n"], v["label"]) for k, v in cs["splits"].items()})


if __name__ == "__main__":
    main()
