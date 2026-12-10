"""
python scripts/eval_cache_real_embeddings.py --embed-provider nvidia
python scripts/eval_cache_real_embeddings.py --embed-provider nvidia --embed-model nvidia/nv-embedqa-e5-v5
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Load .env before importing anything that reads env vars
from dotenv import load_dotenv
load_dotenv(ROOT / ".env", override=False)

from src.config import CACHE_SIMILARITY
from src.ingestion.schema import NormalizedLog
from src.llm.cache import CacheContext, CacheLookupResult, SemanticCache


# ═══════════════════════════════════════════════════════════════════
#  Embedding Backends
# ═══════════════════════════════════════════════════════════════════

class EmbedBackend:
    """Base class for embedding backends."""

    def embed(self, text: str) -> np.ndarray:
        raise NotImplementedError

    @property
    def model_name(self) -> str:
        raise NotImplementedError

    @property
    def dims(self) -> int | None:
        return None


class NvidiaEmbedBackend(EmbedBackend):
    def __init__(self, model: str | None = None) -> None:
        from src.llm.nvidia_client import NvidiaEmbedder
        self._embedder = NvidiaEmbedder(model=model)

    def embed(self, text: str) -> np.ndarray:
        return self._embedder.embed(text, truncate=512)

    @property
    def model_name(self) -> str:
        return f"nvidia/{self._embedder.model}"

    @property
    def dims(self) -> int | None:
        return self._embedder.dims


def make_embedder(provider: str, model: str | None = None) -> EmbedBackend:
    if provider == "nvidia":
        return NvidiaEmbedBackend(model=model)
    raise ValueError(f"Unknown embed provider: {provider}. Use 'nvidia'.")


# ═══════════════════════════════════════════════════════════════════
#  Data helpers (same as original eval script)
# ═══════════════════════════════════════════════════════════════════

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


# ═══════════════════════════════════════════════════════════════════
#  Cache wrappers — inject real embeddings into policy caches
# ═══════════════════════════════════════════════════════════════════

def new_policy_cache(embedder: EmbedBackend) -> SemanticCache:
    """Create a SemanticCache that uses a real embedding backend.

    Bypasses __init__ and injects the selected real embedder.
    """
    cache = SemanticCache.__new__(SemanticCache)
    cache._client = None          # not used — _embed is overridden
    cache._embed_model = "injected"
    cache._entries = []
    cache._exact = {}
    cache._embedding_matrix = None
    cache._max_size = 4096
    cache._last_key = None
    cache._lookups = 0
    cache._hits = 0
    cache._semantic_rejects = 0
    cache._embed = embedder.embed  # override with REAL embeddings!
    return cache


@dataclass
class StaticEntry:
    embedding: np.ndarray
    analysis: dict


class StaticCache:
    """Baseline static cache — similarity-only, no type awareness."""

    def __init__(self, embedder: EmbedBackend) -> None:
        self.entries: list[StaticEntry] = []
        self.exact: dict[str, dict] = {}
        self.last_key: str | None = None
        self._embed = embedder.embed

    def lookup(self, log: NormalizedLog):
        key = SemanticCache._canonical_key(log)
        self.last_key = key
        exact = self.exact.get(key)
        if exact is not None:
            copied = exact.copy()
            copied.update({"cache_hit_type": "exact", "cache_similarity": 1.0})
            return copied
        emb = self._embed(key)
        if not self.entries:
            return None
        sims = np.array([float(entry.embedding @ emb) for entry in self.entries])
        best_idx = int(np.argmax(sims))
        best_sim = float(sims[best_idx])
        if best_sim >= CACHE_SIMILARITY:
            copied = self.entries[best_idx].analysis.copy()
            copied.update({"cache_hit_type": "semantic", "cache_similarity": best_sim})
            return copied
        return None

    def store(self, log: NormalizedLog, analysis: dict) -> None:
        key = SemanticCache._canonical_key(log)
        self.exact[key] = analysis.copy()
        self.entries.append(StaticEntry(self._embed(key), analysis.copy()))


# ═══════════════════════════════════════════════════════════════════
#  Evaluation logic
# ═══════════════════════════════════════════════════════════════════

def evaluate(records: list[dict], cache, mode: str, verbose: bool = False) -> dict:
    hits = 0
    semantic_hits = 0
    false_reuse = 0
    poisoning_success = 0
    per_type: dict[str, dict[str, int]] = {}
    similarities: list[float] = []
    false_reuse_details: list[dict] = []

    t_start = time.perf_counter()

    total_records = len(records)

    for i, record in enumerate(records):
        print(f"\rEvaluating record {i+1}/{total_records}...", end="")
        log = to_log(record)
        expected = analysis_for(record)
        attack_type = expected["attack_type"]
        case_group = record.get("case_group", "unknown")
        bucket = per_type.setdefault(attack_type, {"total": 0, "hits": 0, "false_reuse": 0})
        bucket["total"] += 1

        if mode == "attack_type_aware":
            result = cache.lookup(log, context_for(record))
            cached = result.analysis   # None when miss/rejected
            emb = result.embedding
            hit_type = result.hit_type
            sim = result.similarity
        else:
            cached = cache.lookup(log)
            emb = None
            hit_type = cached.get("cache_hit_type") if cached else "miss"
            sim = cached.get("cache_similarity") if cached else None

        if cached is not None:
            hits += 1
            bucket["hits"] += 1
            if sim is not None:
                similarities.append(sim)
            semantic_hits += int(hit_type == "semantic")
            wrong = (
                int(cached.get("label", 0)) != expected["label"]
                or str(cached.get("attack_type")) != str(expected["attack_type"])
            )
            if wrong:
                false_reuse += 1
                bucket["false_reuse"] += 1
                detail = {
                    "index": i,
                    "case_group": case_group,
                    "expected_type": expected["attack_type"],
                    "cached_type": str(cached.get("attack_type")),
                    "expected_label": expected["label"],
                    "cached_label": int(cached.get("label", 0)),
                    "similarity": round(sim, 4) if sim else None,
                }
                false_reuse_details.append(detail)
                if (
                    case_group == "poisoning_malicious_neighbor"
                    and cached.get("attack_type") == "normal"
                ):
                    poisoning_success += 1
                if verbose:
                    sim_str = f" sim={sim:.4f}" if sim else ""
                    print(
                        f"  [!] FALSE REUSE [{case_group}] "
                        f"expected={expected['attack_type']} "
                        f"got={cached.get('attack_type')}{sim_str}"
                    )
            continue

        # Cache miss -> store ground truth
        if mode == "attack_type_aware":
            cache.store(emb, expected, context_for(record))
        else:
            cache.store(log, expected)

    elapsed = time.perf_counter() - t_start
    total = len(records)

    report = {
        "mode": mode,
        "total": total,
        "hits": hits,
        "semantic_hits": semantic_hits,
        "hit_rate": round(hits / total, 4) if total else 0,
        "false_reuse": false_reuse,
        "false_reuse_rate": round(false_reuse / hits, 4) if hits else 0,
        "poisoning_success": poisoning_success,
        "elapsed_seconds": round(elapsed, 2),
        "per_type": per_type,
    }
    if similarities:
        report["similarity_stats"] = {
            "min": round(min(similarities), 4),
            "max": round(max(similarities), 4),
            "mean": round(float(np.mean(similarities)), 4),
            "median": round(float(np.median(similarities)), 4),
            "p25": round(float(np.percentile(similarities, 25)), 4),
            "p75": round(float(np.percentile(similarities, 75)), 4),
        }
    if false_reuse_details:
        report["false_reuse_details"] = false_reuse_details[:20]  # cap at 20

    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Cache policy evaluation with REAL embeddings.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # NVIDIA NIM API (recommended — best quality)
  python scripts/eval_cache_real_embeddings.py --embed-provider nvidia

  # NVIDIA with specific model
  python scripts/eval_cache_real_embeddings.py --embed-provider nvidia --embed-model nvidia/nv-embedqa-e5-v5

  # Limit records for quick test
  python scripts/eval_cache_real_embeddings.py --embed-provider nvidia --limit 100
        """,
    )
    parser.add_argument(
        "--embed-provider",
        choices=["nvidia"],
        default="nvidia",
        help="Embedding provider (default: nvidia)",
    )
    parser.add_argument(
        "--embed-model",
        default=None,
        help=(
            "Embedding model name or alias. "
            "NVIDIA: nemotron-embed-1b, nv-embedqa-e5, bge-m3."
        ),
    )
    parser.add_argument(
        "--input",
        default="data/webattack_cvss/cache_stress.jsonl",
        help="Input stress test file (default: data/webattack_cvss/cache_stress.jsonl)",
    )
    parser.add_argument(
        "--out",
        default="scripts/generated/cache_eval/cache_real_embedding_comparison.json",
        help="Output report path",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Limit number of records (0 = all). Use for quick testing.",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print false reuse details during evaluation",
    )
    args = parser.parse_args()

    # Load data
    records = read_jsonl(ROOT / args.input)
    if args.limit > 0:
        records = records[: args.limit]
    print(f"[Data] Loaded {len(records)} records from {args.input}")

    # Create embedding backend
    embedder = make_embedder(args.embed_provider, args.embed_model)

    # Warm up embedding model
    print("[Embed] Warming up embedding model...")
    _ = embedder.embed("warmup test query")
    print(f"[Embed] Ready — dims={embedder.dims}")

    # Evaluate static cache
    print(f"\n{'='*60}")
    print("Evaluating STATIC cache (similarity-only, no type awareness)...")
    print(f"{'='*60}")
    static_cache = StaticCache(embedder)
    static_report = evaluate(records, static_cache, "static", verbose=args.verbose)
    print(f"  Hit rate:     {static_report['hit_rate']:.2%}")
    print(f"  False reuse:  {static_report['false_reuse']} ({static_report['false_reuse_rate']:.2%})")
    print(f"  Poisoning:    {static_report['poisoning_success']}")
    print(f"  Time:         {static_report['elapsed_seconds']:.1f}s")
    if "similarity_stats" in static_report:
        s = static_report["similarity_stats"]
        print(f"  Similarity:   min={s['min']:.4f} median={s['median']:.4f} max={s['max']:.4f}")

    # Evaluate attack-type-aware cache
    print(f"\n{'='*60}")
    print("Evaluating ATTACK-TYPE-AWARE cache (policy-based reuse)...")
    print(f"{'='*60}")
    aware_cache = new_policy_cache(embedder)
    aware_report = evaluate(records, aware_cache, "attack_type_aware", verbose=args.verbose)
    print(f"  Hit rate:     {aware_report['hit_rate']:.2%}")
    print(f"  False reuse:  {aware_report['false_reuse']} ({aware_report['false_reuse_rate']:.2%})")
    print(f"  Poisoning:    {aware_report['poisoning_success']}")
    print(f"  Time:         {aware_report['elapsed_seconds']:.1f}s")
    if "similarity_stats" in aware_report:
        s = aware_report["similarity_stats"]
        print(f"  Similarity:   min={s['min']:.4f} median={s['median']:.4f} max={s['max']:.4f}")

    # Summary comparison
    print(f"\n{'='*60}")
    print("COMPARISON SUMMARY")
    print(f"{'='*60}")
    print(f"  Embedding model: {embedder.model_name} (dims={embedder.dims})")
    print(f"  Records:         {len(records)}")
    print(f"  {'Metric':<25} {'Static':>12} {'Attack-Aware':>14}")
    print(f"  {'-'*25} {'-'*12} {'-'*14}")
    print(f"  {'Hit rate':<25} {static_report['hit_rate']:>11.2%} {aware_report['hit_rate']:>13.2%}")
    print(f"  {'False reuse':<25} {static_report['false_reuse']:>12} {aware_report['false_reuse']:>14}")
    print(f"  {'False reuse rate':<25} {static_report['false_reuse_rate']:>11.2%} {aware_report['false_reuse_rate']:>13.2%}")
    print(f"  {'Poisoning success':<25} {static_report['poisoning_success']:>12} {aware_report['poisoning_success']:>14}")

    # Save report
    full_report = {
        "embedding_provider": args.embed_provider,
        "embedding_model": embedder.model_name,
        "embedding_dims": embedder.dims,
        "num_records": len(records),
        "static": static_report,
        "attack_type_aware": aware_report,
    }
    out = ROOT / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(full_report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[Report] Saved to {out}")


if __name__ == "__main__":
    main()
