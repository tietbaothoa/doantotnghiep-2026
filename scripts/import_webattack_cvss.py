"""Import chYassine/WebAttack-CVSSMetrics into the project JSONL schema."""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from datasets import load_dataset

from src.ingestion.normalizer import Normalizer


TOLERANT_COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>.*)\s+HTTP/[^"]*"\s+'
    r'(?P<status>\d{3}|-)\s+(?P<size>\S+)'
)
TOLERANT_ISO = re.compile(
    r'^(?P<ip>\S+)\s+(?P<time>\S+)\s+"(?P<method>[A-Z]+)\s+'
    r'(?P<uri>.*)\s+HTTP/[^"]*"\s+(?P<status>\d{3}|-)\s+(?P<size>\S+)'
)


TYPE_ALIASES = {
    "normal": "normal",
    "benign": "normal",
    "none": "normal",
    "sql injection": "sqli",
    "sql_injection": "sqli",
    "sqli": "sqli",
    "xss": "xss",
    "cross site scripting": "xss",
    "cross-site scripting": "xss",
    "lfi": "lfi",
    "local file inclusion": "lfi",
    "path traversal": "lfi",
    "directory traversal": "lfi",
    "ssrf": "ssrf",
    "server-side request forgery": "ssrf",
    "ssti": "ssti",
    "server-side template injection": "ssti",
    "file upload": "file_upload",
    "unrestricted file upload": "file_upload",
}


def _get(row: dict[str, Any], *names: str) -> Any:
    lowered = {str(k).lower(): k for k in row.keys()}
    for name in names:
        if name in row:
            return row[name]
        key = lowered.get(name.lower())
        if key is not None:
            return row[key]
    return None


def map_attack_type(value: Any) -> str:
    if value is None:
        return "normal"
    text = str(value).strip().lower()
    if not text or text in {"null", "nan", "n/a", "-"}:
        return "normal"
    return TYPE_ALIASES.get(text, text.replace("-", "_").replace(" ", "_") or "unknown")


def parse_score(value: Any, attack_type: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        fallback = {
            "ssti": 8.5,
            "ssrf": 8.5,
            "file_upload": 8.0,
            "sqli": 7.0,
            "xss": 6.0,
            "lfi": 6.5,
            "normal": 0.0,
        }
        return fallback.get(attack_type)


def parse_raw(raw: str, normalizer: Normalizer):
    for source in ("apache", "nginx"):
        parsed = normalizer.parse_line(raw, source=source)
        if parsed is not None:
            return parsed
    return None


def parse_raw_tolerant(raw: str) -> dict[str, Any] | None:
    line = raw.strip()
    match = TOLERANT_COMBINED.match(line) or TOLERANT_ISO.match(line)
    if not match:
        return None

    uri = match.group("uri") or "/"
    if "?" in uri:
        path, query = uri.split("?", 1)
    else:
        path, query = uri, None

    status_raw = match.group("status")
    size_raw = match.group("size")
    return {
        "ip": match.group("ip"),
        "timestamp": match.group("time"),
        "method": match.group("method"),
        "path": path,
        "query": query,
        "status": int(status_raw) if status_raw.isdigit() else None,
        "size": int(size_raw) if size_raw.isdigit() else None,
        "user_agent": None,
    }


def to_record(row: dict[str, Any], normalizer: Normalizer) -> tuple[dict[str, Any], bool]:
    raw = str(_get(row, "_raw", "raw", "log", "request") or "")
    attack_type = map_attack_type(_get(row, "Type", "type", "attack_type", "label"))
    risk_score = parse_score(_get(row, "Score", "score", "cvss_score"), attack_type)
    parsed = parse_raw(raw, normalizer) if raw else None

    base = {
        "raw": raw,
        "attack_type": attack_type,
        "label": 0 if attack_type == "normal" else 1,
        "cvss": _get(row, "CVSS", "cvss"),
        "risk_score": risk_score,
        "source": "webattack_cvss",
    }
    if parsed is None:
        tolerant = parse_raw_tolerant(raw) if raw else None
        if tolerant is not None:
            base.update(tolerant)
            return base, True

        base.update({
            "ip": None,
            "timestamp": None,
            "method": None,
            "path": None,
            "query": None,
            "status": None,
            "size": None,
            "user_agent": None,
        })
        return base, False

    base.update({
        "ip": parsed.source_ip,
        "timestamp": parsed.timestamp.isoformat(),
        "method": parsed.method,
        "path": parsed.path,
        "query": parsed.query_string,
        "status": parsed.status_code,
        "size": parsed.response_size,
        "user_agent": parsed.user_agent,
    })
    return base, True


def stratified_split(records: list[dict[str, Any]], seed: int):
    rng = random.Random(seed)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups[record["attack_type"]].append(record)

    splits = {"train": [], "validation": [], "test": []}
    for items in groups.values():
        rng.shuffle(items)
        n = len(items)
        n_train = int(n * 0.7)
        n_val = int(n * 0.15)
        splits["train"].extend(items[:n_train])
        splits["validation"].extend(items[n_train:n_train + n_val])
        splits["test"].extend(items[n_train + n_val:])

    for items in splits.values():
        rng.shuffle(items)
    return splits


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="data/webattack_cvss")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--dataset", default="chYassine/WebAttack-CVSSMetrics")
    args = parser.parse_args()

    output = ROOT / args.output
    output.mkdir(parents=True, exist_ok=True)

    dataset = load_dataset(args.dataset)
    split_name = "train" if "train" in dataset else next(iter(dataset.keys()))
    rows = dataset[split_name]
    normalizer = Normalizer()

    records = []
    parse_failures = []
    for idx, row in enumerate(rows):
        record, parsed = to_record(dict(row), normalizer)
        records.append(record)
        if not parsed:
            parse_failures.append({"index": idx, "raw": record["raw"][:300]})

    # Filter out CSRF — cannot be detected from access logs alone
    records = [r for r in records if r["attack_type"] != "csrf"]

    splits = stratified_split(records, args.seed)
    write_jsonl(output / "raw.jsonl", records)
    for split_name, split_records in splits.items():
        write_jsonl(output / f"{split_name}.jsonl", split_records)

    stats = {
        "dataset": args.dataset,
        "total": len(records),
        "parse_success": len(records) - len(parse_failures),
        "parse_failures": len(parse_failures),
        "parse_rate": round((len(records) - len(parse_failures)) / len(records), 4) if records else 0,
        "label_distribution": Counter(r["label"] for r in records),
        "attack_type_distribution": Counter(r["attack_type"] for r in records),
        "splits": {name: len(items) for name, items in splits.items()},
    }
    (output / "stats.json").write_text(json.dumps(stats, indent=2, default=int), encoding="utf-8")
    (output / "mapping_report.json").write_text(
        json.dumps({"parse_failures": parse_failures[:500]}, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(stats, indent=2, default=int))


if __name__ == "__main__":
    main()
