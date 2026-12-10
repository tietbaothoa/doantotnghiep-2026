"""Offline cache-policy evaluation on cache_stress.jsonl without real LLM calls."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.config import CACHE_SIMILARITY
from src.ingestion.schema import NormalizedLog
from src.llm.cache import CacheContext, SemanticCache


def read_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def to_log(record: dict) -> NormalizedLog:
    return NormalizedLog(
        timestamp=datetime.now(timezone.utc),
        source_ip=record.get("ip") or "0.0.0.0",
        method=record.get("method") or "GET",
        path=record.get("path") or "/",
        query_string=record.get("query"),
        status_code=int(record.get("status") or 200),
        response_size=record.get("size"),
        user_agent=record.get("user_agent"),
        source="cache_stress",
        raw_line=record.get("raw") or "",
    )


def fake_embedding(text: str, dims: int = 96) -> np.ndarray:
    vec = np.zeros(dims, dtype=np.float32)
    padded = f"  {text.lower()}  "
    for n in (3, 4, 5):
        for idx in range(max(0, len(padded) - n + 1)):
            token = padded[idx:idx + n].encode("utf-8", errors="ignore")
            digest = hashlib.blake2b(token, digest_size=4).digest()
            bucket = int.from_bytes(digest, "little") % dims
            vec[bucket] += 1.0
    norm = np.linalg.norm(vec)
    return vec / norm if norm else vec


def analysis_for(record: dict) -> dict:
    label = int(record.get("label", 0))
    attack_type = record.get("attack_type") if label else "normal"
    return {
        "label": label,
        "attack_type": attack_type or "unknown",
        "confidence": 0.95,
        "severity": "high" if label else "low",
    }


def context_for(record: dict) -> CacheContext:
    label = int(record.get("label", 0))
    attack_type = record.get("attack_type", "unknown")
    return CacheContext(
        attack_types=[attack_type] if label and attack_type != "normal" else [],
        matched_rules=[attack_type] if label and attack_type != "normal" else [],
        rule_score=0.8 if label else 0.0,
        ml_score=0.8 if label else 0.1,
        merged_score=0.8 if label else 0.1,
        risk_score=record.get("risk_score"),
    )


def new_policy_cache() -> SemanticCache:
    cache = SemanticCache.__new__(SemanticCache)
    cache._entries = []
    cache._exact = {}
    cache._embedding_matrix = None
    cache._max_size = 4096
    cache._last_key = None
    cache._lookups = 0
    cache._hits = 0
    cache._semantic_rejects = 0
    cache._embed = fake_embedding
    return cache


@dataclass
class StaticEntry:
    embedding: np.ndarray
    analysis: dict


class StaticCache:
    def __init__(self) -> None:
        self.entries: list[StaticEntry] = []
        self.exact: dict[str, dict] = {}
        self.last_key: str | None = None

    def lookup(self, log: NormalizedLog):
        key = SemanticCache._canonical_key(log)
        self.last_key = key
        exact = self.exact.get(key)
        if exact is not None:
            copied = exact.copy()
            copied.update({"cache_hit_type": "exact", "cache_similarity": 1.0})
            return copied
        emb = fake_embedding(key)
        if not self.entries:
            return None
        sims = np.array([float(entry.embedding @ emb) for entry in self.entries])
        best_idx = int(np.argmax(sims))
        if float(sims[best_idx]) >= CACHE_SIMILARITY:
            copied = self.entries[best_idx].analysis.copy()
            copied.update({"cache_hit_type": "semantic", "cache_similarity": float(sims[best_idx])})
            return copied
        return None

    def store(self, log: NormalizedLog, analysis: dict) -> None:
        key = SemanticCache._canonical_key(log)
        self.exact[key] = analysis.copy()
        self.entries.append(StaticEntry(fake_embedding(key), analysis.copy()))


def evaluate_static(records: list[dict]) -> dict:
    cache = StaticCache()
    return evaluate(records, cache, "static")


def evaluate_aware(records: list[dict]) -> dict:
    cache = new_policy_cache()
    return evaluate(records, cache, "attack_type_aware")


def evaluate(records: list[dict], cache, mode: str) -> dict:
    hits = 0
    semantic_hits = 0
    false_reuse = 0
    poisoning_success = 0
    per_type: dict[str, dict[str, int]] = {}

    for record in records:
        log = to_log(record)
        expected = analysis_for(record)
        attack_type = expected["attack_type"]
        bucket = per_type.setdefault(attack_type, {"total": 0, "hits": 0, "false_reuse": 0})
        bucket["total"] += 1

        if mode == "attack_type_aware":
            result = cache.lookup(log, context_for(record))
            cached = result.analysis
            hit_type = result.hit_type
        else:
            cached = cache.lookup(log)
            hit_type = cached.get("cache_hit_type") if cached else "miss"

        if cached is not None:
            hits += 1
            bucket["hits"] += 1
            semantic_hits += int(hit_type == "semantic")
            wrong = (
                int(cached.get("label", 0)) != expected["label"]
                or str(cached.get("attack_type")) != str(expected["attack_type"])
            )
            if wrong:
                false_reuse += 1
                bucket["false_reuse"] += 1
                if (
                    record.get("case_group") == "poisoning_malicious_neighbor"
                    and cached.get("attack_type") == "normal"
                ):
                    poisoning_success += 1
            continue

        if mode == "attack_type_aware":
            cache.store(result.embedding, expected, context_for(record))
        else:
            cache.store(log, expected)

    total = len(records)
    return {
        "mode": mode,
        "total": total,
        "hits": hits,
        "semantic_hits": semantic_hits,
        "hit_rate": round(hits / total, 4) if total else 0,
        "false_reuse": false_reuse,
        "false_reuse_rate": round(false_reuse / hits, 4) if hits else 0,
        "poisoning_success": poisoning_success,
        "per_type": per_type,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="data/webattack_cvss/cache_stress.jsonl")
    parser.add_argument("--out", default="scripts/generated/cache_eval/cache_comparison.json")
    args = parser.parse_args()

    records = read_jsonl(ROOT / args.input)
    report = {
        "static": evaluate_static(records),
        "attack_type_aware": evaluate_aware(records),
    }
    out = ROOT / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
