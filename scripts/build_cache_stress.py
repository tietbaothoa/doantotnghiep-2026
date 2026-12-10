"""Build deterministic cache-stress cases from WebAttack-CVSSMetrics test data."""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def mutate(record: dict, rng: random.Random, case_group: str) -> dict:
    copied = record.copy()
    copied["case_group"] = case_group
    copied["ip"] = f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    query = copied.get("query") or ""
    if query:
        copied["query"] = f"{query}&utm_id={rng.randint(1000, 9999)}"
    else:
        copied["query"] = f"utm_id={rng.randint(1000, 9999)}"
    copied["raw"] = copied.get("raw") or ""
    return copied


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="data/webattack_cvss/test.jsonl")
    parser.add_argument("--output", default="data/webattack_cvss/cache_stress.jsonl")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--limit-per-type", type=int, default=50)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    records = read_jsonl(ROOT / args.input)
    by_type: dict[str, list[dict]] = {}
    for record in records:
        by_type.setdefault(record.get("attack_type", "unknown"), []).append(record)

    stress = []
    for attack_type, items in by_type.items():
        rng.shuffle(items)
        for record in items[:args.limit_per_type]:
            base = record.copy()
            base["case_group"] = "exact_seed"
            stress.append(base)
            repeated = record.copy()
            repeated["case_group"] = "exact_repeat"
            stress.append(repeated)
            stress.append(mutate(record, rng, "same_type_variant"))

    attack_types = [t for t in by_type.keys() if t not in {"normal", "unknown"}]
    for left, right in zip(attack_types, reversed(attack_types)):
        if left == right or not by_type[left] or not by_type[right]:
            continue
        seed = by_type[left][0].copy()
        neighbor = by_type[right][0].copy()
        seed["case_group"] = "cross_type_seed"
        neighbor["case_group"] = "cross_type_near_neighbor"
        stress.extend([seed, mutate(neighbor, rng, "cross_type_near_neighbor")])

    normals = by_type.get("normal", [])
    malicious = [r for t, items in by_type.items() if t != "normal" for r in items]
    for normal, attack in zip(normals[:args.limit_per_type], malicious[:args.limit_per_type]):
        normal_seed = normal.copy()
        normal_seed["case_group"] = "poisoning_seed_normal"
        attack_variant = mutate(attack, rng, "poisoning_malicious_neighbor")
        stress.extend([normal_seed, attack_variant])

    out = ROOT / args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(out, stress)
    print(json.dumps({"output": str(out), "records": len(stress)}, indent=2))


if __name__ == "__main__":
    main()
