"""Benchmark real LLM latency with no cache, static semantic cache, and
attack-type-aware semantic cache.

This script measures the runtime effect of semantic cache at Stage 2:
flagged request -> cache lookup -> LLM call on miss -> optional cache store.

It is intentionally separate from the offline cache-policy evaluation:
- offline evaluation proves whether a policy reduces false cache reuse;
- this script measures latency, TTFT, tokens, and LLM calls with a real LLM.

Default run is capped to 100 records to avoid accidental API/local-LLM cost.
Use --limit 0 for the full cache-stress benchmark.

Examples:
  python scripts/benchmark_llm_cache_latency.py --modes static,attack_aware --limit 100
  python scripts/benchmark_llm_cache_latency.py --modes no_cache,static,attack_aware --limit 50
  python scripts/benchmark_llm_cache_latency.py --llm-provider nvidia --embed-provider nvidia --limit 100

Environment:
  LLM_PROVIDER=gemini|claude|nvidia
  GEMINI_API_KEY, CLAUDE_API_KEY, or NVIDIA_API_KEY for cloud providers
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv

load_dotenv(ROOT / ".env", override=False)

from src.config import CACHE_SIMILARITY
from src.ingestion.schema import NormalizedLog
from src.llm.cache import CacheContext, SemanticCache


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def to_log(record: dict[str, Any]) -> NormalizedLog:
    return NormalizedLog(
        timestamp=datetime.now(timezone.utc),
        source_ip=record.get("ip") or "0.0.0.0",
        method=record.get("method") or "GET",
        path=record.get("path") or "/",
        query_string=record.get("query"),
        status_code=int(record.get("status") or 200),
        response_size=record.get("size"),
        user_agent=record.get("user_agent"),
        source="cache_latency_benchmark",
        raw_line=record.get("raw") or "",
    )


def expected_for(record: dict[str, Any]) -> dict[str, Any]:
    label = int(record.get("label", 0))
    attack_type = record.get("attack_type") if label else "normal"
    return {
        "label": label,
        "attack_type": attack_type or "unknown",
    }


def context_for(record: dict[str, Any]) -> CacheContext:
    """Use dataset label/type as Stage-1 context for a controlled cache test.

    This isolates cache policy behavior from detector errors. If you want a
    full end-to-end benchmark, run the pipeline separately.
    """
    expected = expected_for(record)
    attack_type = str(expected["attack_type"])
    is_attack = int(expected["label"]) == 1 and attack_type != "normal"
    return CacheContext(
        attack_types=[attack_type] if is_attack else [],
        matched_rules=[attack_type] if is_attack else [],
        rule_score=0.8 if is_attack else 0.0,
        ml_score=0.8 if is_attack else 0.1,
        merged_score=0.8 if is_attack else 0.1,
        risk_score=record.get("risk_score"),
    )


def event_summary_for(record: dict[str, Any], log: NormalizedLog) -> str:
    query = f"?{log.query_string}" if log.query_string else ""
    raw = (record.get("raw") or log.raw_line or "")[:300]
    expected = expected_for(record)
    parts = [
        f"method={log.method}",
        f"path={log.path}",
        f"query={log.query_string or ''}",
        f"status={log.status_code}",
        f"user_agent={log.user_agent or ''}",
        f"dataset_attack_type_hint={expected['attack_type']}",
        f"request_line={log.method} {log.path}{query}",
    ]
    if raw:
        parts.append(f"raw_line={raw}")
    return "\n".join(parts)


def context_summary_for(record: dict[str, Any]) -> str:
    return "\n".join(
        [
            "benchmark_scope=stage2_cache_latency",
            f"case_group={record.get('case_group', 'unknown')}",
            "temporal_context=not_used_in_this_benchmark",
        ]
    )


class EmbedBackend:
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


def make_embedder(provider: str, model: str | None) -> EmbedBackend:
    if provider == "nvidia":
        return NvidiaEmbedBackend(model=model)
    raise ValueError(f"Unsupported embed provider: {provider}")


def new_policy_cache(embedder: EmbedBackend) -> SemanticCache:
    """Create SemanticCache with injected embedding backend."""
    cache = SemanticCache.__new__(SemanticCache)
    cache._client = None
    cache._embed_model = "injected"
    cache._entries = []
    cache._exact = {}
    cache._embedding_matrix = None
    cache._max_size = 4096
    cache._last_key = None
    cache._lookups = 0
    cache._hits = 0
    cache._semantic_rejects = 0
    cache._embed = embedder.embed
    return cache


@dataclass
class StaticEntry:
    embedding: np.ndarray
    analysis: dict[str, Any]


class StaticSemanticCache:
    """Old baseline: exact key + similarity-only semantic reuse."""

    def __init__(self, embedder: EmbedBackend) -> None:
        self.entries: list[StaticEntry] = []
        self.exact: dict[str, dict[str, Any]] = {}
        self._embed = embedder.embed
        self.last_key: str | None = None

    def lookup(self, log: NormalizedLog) -> tuple[dict[str, Any] | None, np.ndarray | None, str, float | None, str]:
        key = SemanticCache._canonical_key(log)
        self.last_key = key
        exact = self.exact.get(key)
        if exact is not None:
            copied = exact.copy()
            copied.update(
                {
                    "cache_hit_type": "exact",
                    "cache_similarity": 1.0,
                    "cache_decision_reason": "exact_canonical_key",
                    "cache_policy_mode": "static",
                }
            )
            return copied, None, "exact", 1.0, "exact_canonical_key"

        emb = self._embed(key)
        if not self.entries:
            return None, emb, "miss", None, "empty_cache"

        sims = np.array([float(entry.embedding @ emb) for entry in self.entries])
        best_idx = int(np.argmax(sims))
        best_sim = float(sims[best_idx])
        if best_sim >= CACHE_SIMILARITY:
            copied = self.entries[best_idx].analysis.copy()
            copied.update(
                {
                    "cache_hit_type": "semantic",
                    "cache_similarity": best_sim,
                    "cache_decision_reason": f"similarity>={CACHE_SIMILARITY:.2f}",
                    "cache_policy_mode": "static",
                }
            )
            return copied, emb, "semantic", best_sim, f"similarity>={CACHE_SIMILARITY:.2f}"

        return None, emb, "miss", best_sim, f"similarity<{CACHE_SIMILARITY:.2f}"

    def store(self, emb: np.ndarray | None, analysis: dict[str, Any]) -> None:
        if self.last_key is not None:
            self.exact[self.last_key] = analysis.copy()
        if emb is not None:
            self.entries.append(StaticEntry(emb, analysis.copy()))


def parse_modes(raw: str) -> list[str]:
    allowed = {"no_cache", "static", "attack_aware"}
    modes = [m.strip() for m in raw.split(",") if m.strip()]
    invalid = [m for m in modes if m not in allowed]
    if invalid:
        raise ValueError(f"Invalid modes: {invalid}. Allowed: {sorted(allowed)}")
    return modes


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    return float(np.percentile(np.array(values, dtype=np.float64), pct))


def safe_round(value: float | None, ndigits: int = 2) -> float | None:
    if value is None:
        return None
    return round(float(value), ndigits)


def summarize_mode(mode: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(rows)
    hits = [r for r in rows if r["cache_hit"]]
    semantic_hits = [r for r in rows if r["cache_hit_type"] == "semantic"]
    exact_hits = [r for r in rows if r["cache_hit_type"] == "exact"]
    rejected = [r for r in rows if r["cache_hit_type"] == "rejected"]
    llm_rows = [r for r in rows if r["llm_called"]]

    stage_lat = [float(r["stage2_latency_ms"]) for r in rows]
    lookup_lat = [float(r["lookup_latency_ms"]) for r in rows if r["lookup_latency_ms"] is not None]
    llm_lat = [float(r["llm_latency_ms"]) for r in llm_rows if r["llm_latency_ms"] is not None]
    effective_ttft = [
        float(r["effective_ttft_ms"])
        for r in rows
        if r["effective_ttft_ms"] is not None
    ]
    llm_ttft = [
        float(r["llm_ttft_ms"])
        for r in llm_rows
        if r["llm_ttft_ms"] is not None
    ]
    input_tokens = [int(r["input_tokens"] or 0) for r in rows]
    output_tokens = [int(r["output_tokens"] or 0) for r in rows]

    mismatches = [r for r in hits if r["cache_reuse_mismatch"]]

    return {
        "mode": mode,
        "total": total,
        "cache_hits": len(hits),
        "exact_hits": len(exact_hits),
        "semantic_hits": len(semantic_hits),
        "policy_rejected": len(rejected),
        "cache_hit_rate": round(len(hits) / total, 4) if total else 0.0,
        "llm_calls": len(llm_rows),
        "llm_calls_saved": total - len(llm_rows),
        "llm_call_rate": round(len(llm_rows) / total, 4) if total else 0.0,
        "stage2_latency_ms": {
            "mean": safe_round(mean(stage_lat) if stage_lat else None),
            "p50": safe_round(percentile(stage_lat, 50)),
            "p95": safe_round(percentile(stage_lat, 95)),
            "max": safe_round(max(stage_lat) if stage_lat else None),
        },
        "lookup_latency_ms": {
            "p50": safe_round(percentile(lookup_lat, 50)),
            "p95": safe_round(percentile(lookup_lat, 95)),
        },
        "llm_latency_ms_calls_only": {
            "p50": safe_round(percentile(llm_lat, 50)),
            "p95": safe_round(percentile(llm_lat, 95)),
        },
        "effective_ttft_ms_cache_hits_zero": {
            "p50": safe_round(percentile(effective_ttft, 50)),
            "p95": safe_round(percentile(effective_ttft, 95)),
        },
        "llm_ttft_ms_calls_only": {
            "p50": safe_round(percentile(llm_ttft, 50)),
            "p95": safe_round(percentile(llm_ttft, 95)),
        },
        "tokens": {
            "input_total": int(sum(input_tokens)),
            "output_total": int(sum(output_tokens)),
            "total": int(sum(input_tokens) + sum(output_tokens)),
        },
        "cache_reuse_mismatch": {
            "count": len(mismatches),
            "rate_over_hits": round(len(mismatches) / len(hits), 4) if hits else 0.0,
        },
    }


def normalize_analysis(
    raw: dict[str, Any],
    record: dict[str, Any],
    elapsed_ms: float,
    cache_store_verdict: str,
) -> dict[str, Any]:
    analysis = raw.copy()
    if cache_store_verdict == "ground_truth":
        expected = expected_for(record)
        analysis["label"] = expected["label"]
        analysis["attack_type"] = expected["attack_type"]
        analysis["confidence"] = 0.95

    attack_type = str(analysis.get("attack_type") or "unknown").lower().strip()
    if attack_type in {"none", "benign", "clean"}:
        attack_type = "normal"
    analysis["attack_type"] = attack_type or "unknown"
    if "label" not in analysis:
        analysis["label"] = 0 if analysis["attack_type"] == "normal" else 1
    try:
        analysis["confidence"] = float(analysis.get("confidence", 0.0))
    except (TypeError, ValueError):
        analysis["confidence"] = 0.0
    analysis["llm_latency_ms"] = round(elapsed_ms, 2)
    analysis.setdefault("input_tokens", 0)
    analysis.setdefault("output_tokens", 0)
    return analysis


def run_mode(
    mode: str,
    records: list[dict[str, Any]],
    llm_client: Any,
    embedder: EmbedBackend,
    progress_every: int,
    cache_store_verdict: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if mode == "static":
        cache: Any = StaticSemanticCache(embedder)
    elif mode == "attack_aware":
        cache = new_policy_cache(embedder)
    elif mode == "no_cache":
        cache = None
    else:
        raise ValueError(mode)

    rows: list[dict[str, Any]] = []
    total = len(records)

    for i, record in enumerate(records, start=1):
        if progress_every and (i == 1 or i % progress_every == 0 or i == total):
            print(f"[{mode}] {i}/{total}")

        log = to_log(record)
        expected = expected_for(record)
        context = context_for(record)
        matched_rules = context.matched_rules

        cache_hit = False
        cache_hit_type = "disabled" if mode == "no_cache" else "miss"
        cache_similarity: float | None = None
        cache_reason = "cache_disabled" if mode == "no_cache" else "miss"
        cached_attack_type: str | None = None
        cached_analysis: dict[str, Any] | None = None
        emb: np.ndarray | None = None
        lookup_latency_ms: float | None = None
        llm_called = False
        llm_latency_ms: float | None = None
        llm_ttft_ms: float | None = None
        input_tokens = 0
        output_tokens = 0

        t_stage = time.perf_counter()

        if mode == "static":
            t_lookup = time.perf_counter()
            cached_analysis, emb, cache_hit_type, cache_similarity, cache_reason = cache.lookup(log)
            lookup_latency_ms = (time.perf_counter() - t_lookup) * 1000
            cache_hit = cached_analysis is not None
            cached_attack_type = str(cached_analysis.get("attack_type")) if cached_analysis else None
        elif mode == "attack_aware":
            t_lookup = time.perf_counter()
            result = cache.lookup(log, context)
            lookup_latency_ms = (time.perf_counter() - t_lookup) * 1000
            cached_analysis = result.analysis
            emb = result.embedding
            cache_hit = result.hit
            cache_hit_type = result.hit_type
            cache_similarity = result.similarity
            cache_reason = result.decision_reason
            cached_attack_type = result.cached_attack_type

        if cached_analysis is None:
            llm_called = True
            t_llm = time.perf_counter()
            raw_analysis = llm_client.analyze(
                event_summary_for(record, log),
                context_summary_for(record),
                matched_rules=matched_rules,
            )
            llm_latency_ms = (time.perf_counter() - t_llm) * 1000
            analysis = normalize_analysis(
                raw_analysis,
                record,
                llm_latency_ms,
                cache_store_verdict,
            )
            llm_ttft_ms = analysis.get("ttft_ms")
            input_tokens = int(analysis.get("input_tokens") or 0)
            output_tokens = int(analysis.get("output_tokens") or 0)

            if mode == "static":
                cache.store(emb, analysis)
            elif mode == "attack_aware":
                cache.store(emb, analysis, context)
        else:
            analysis = cached_analysis.copy()

        stage2_latency_ms = (time.perf_counter() - t_stage) * 1000
        effective_ttft_ms = 0.0 if cache_hit else llm_ttft_ms

        cached_label = int(analysis.get("label", 0)) if cache_hit else None
        cached_type = str(analysis.get("attack_type", "unknown")) if cache_hit else None
        cache_reuse_mismatch = bool(
            cache_hit
            and (
                cached_label != int(expected["label"])
                or cached_type != str(expected["attack_type"])
            )
        )

        rows.append(
            {
                "index": i - 1,
                "mode": mode,
                "expected_label": expected["label"],
                "expected_attack_type": expected["attack_type"],
                "case_group": record.get("case_group", ""),
                "cache_hit": cache_hit,
                "cache_hit_type": cache_hit_type,
                "cache_similarity": safe_round(cache_similarity, 4),
                "cache_decision_reason": cache_reason,
                "cached_attack_type": cached_attack_type,
                "llm_called": llm_called,
                "stage2_latency_ms": round(stage2_latency_ms, 2),
                "lookup_latency_ms": safe_round(lookup_latency_ms),
                "llm_latency_ms": safe_round(llm_latency_ms),
                "llm_ttft_ms": safe_round(float(llm_ttft_ms) if llm_ttft_ms is not None else None),
                "effective_ttft_ms": safe_round(
                    float(effective_ttft_ms) if effective_ttft_ms is not None else None
                ),
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "result_label": analysis.get("label"),
                "result_attack_type": analysis.get("attack_type"),
                "result_confidence": analysis.get("confidence"),
                "cache_reuse_mismatch": cache_reuse_mismatch,
            }
        )

    summary = summarize_mode(mode, rows)
    return rows, summary


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_markdown(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    summaries = report["summaries"]
    lines = [
        "# LLM Cache Latency Benchmark",
        "",
        f"- Input: `{report['input']}`",
        f"- Records: {report['records']}",
        f"- LLM provider: `{report['llm_provider']}`",
        f"- Embedding model: `{report['embedding_model']}`",
        "",
        "Note: `effective_ttft_ms_cache_hits_zero` treats cache hits as 0 ms because no LLM token is needed to return a usable result. `llm_ttft_ms_calls_only` is computed only for real LLM calls.",
        "",
        "## Summary",
        "",
        "| Mode | Hit rate | LLM calls | Saved calls | Stage P50 | Stage P95 | Effective TTFT P50 | Effective TTFT P95 | Input tokens | Output tokens | Mismatch over hits |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for mode, s in summaries.items():
        lines.append(
            "| {mode} | {hit:.2%} | {calls} | {saved} | {p50} | {p95} | {ttftp50} | {ttftp95} | {itok} | {otok} | {mismatch:.2%} |".format(
                mode=mode,
                hit=s["cache_hit_rate"],
                calls=s["llm_calls"],
                saved=s["llm_calls_saved"],
                p50=s["stage2_latency_ms"]["p50"],
                p95=s["stage2_latency_ms"]["p95"],
                ttftp50=s["effective_ttft_ms_cache_hits_zero"]["p50"],
                ttftp95=s["effective_ttft_ms_cache_hits_zero"]["p95"],
                itok=s["tokens"]["input_total"],
                otok=s["tokens"]["output_total"],
                mismatch=s["cache_reuse_mismatch"]["rate_over_hits"],
            )
        )
    lines.extend(
        [
            "",
            "## Interpretation Template",
            "",
            "- If static cache has higher hit rate but higher mismatch/false reuse, present it as faster but less safe.",
            "- If attack-aware cache has lower hit rate but lower mismatch/false reuse, present it as a safety-performance trade-off.",
            "- If no-cache is included, compare LLM calls and token totals against cache modes to estimate saved LLM workload.",
            "- Do not claim production latency unless the benchmark environment matches production deployment.",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_figures(out_dir: Path, report: dict[str, Any]) -> None:
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("[WARN] matplotlib not installed; skipping figures.")
        return

    out_dir.mkdir(parents=True, exist_ok=True)
    summaries = report["summaries"]
    modes = list(summaries.keys())

    def vals(path: list[str]) -> list[float]:
        result = []
        for mode in modes:
            cur: Any = summaries[mode]
            for key in path:
                cur = cur[key]
            result.append(0.0 if cur is None else float(cur))
        return result

    x = np.arange(len(modes))

    # Stage 2 latency P50/P95
    fig, ax = plt.subplots(figsize=(8, 4.5))
    width = 0.35
    ax.bar(x - width / 2, vals(["stage2_latency_ms", "p50"]), width, label="P50")
    ax.bar(x + width / 2, vals(["stage2_latency_ms", "p95"]), width, label="P95")
    ax.set_xticks(x, modes)
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Stage 2 latency with real LLM calls")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "stage2_latency_p50_p95.png", dpi=180)
    plt.close(fig)

    # Effective TTFT
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(x - width / 2, vals(["effective_ttft_ms_cache_hits_zero", "p50"]), width, label="P50")
    ax.bar(x + width / 2, vals(["effective_ttft_ms_cache_hits_zero", "p95"]), width, label="P95")
    ax.set_xticks(x, modes)
    ax.set_ylabel("Effective TTFT (ms)")
    ax.set_title("Effective TTFT (cache hits treated as immediate)")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "effective_ttft_p50_p95.png", dpi=180)
    plt.close(fig)

    # LLM calls and saved calls
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(x - width / 2, [summaries[m]["llm_calls"] for m in modes], width, label="LLM calls")
    ax.bar(x + width / 2, [summaries[m]["llm_calls_saved"] for m in modes], width, label="Saved calls")
    ax.set_xticks(x, modes)
    ax.set_ylabel("Count")
    ax.set_title("LLM calls saved by cache")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "llm_calls_saved.png", dpi=180)
    plt.close(fig)

    # Token totals
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(x - width / 2, vals(["tokens", "input_total"]), width, label="Input tokens")
    ax.bar(x + width / 2, vals(["tokens", "output_total"]), width, label="Output tokens")
    ax.set_xticks(x, modes)
    ax.set_ylabel("Tokens")
    ax.set_title("Token workload by mode")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "token_workload.png", dpi=180)
    plt.close(fig)

    # Hit rate vs mismatch
    fig, ax = plt.subplots(figsize=(7, 5))
    for mode in modes:
        s = summaries[mode]
        ax.scatter(
            s["cache_reuse_mismatch"]["rate_over_hits"],
            s["cache_hit_rate"],
            s=90,
            label=mode,
        )
        ax.annotate(mode, (s["cache_reuse_mismatch"]["rate_over_hits"], s["cache_hit_rate"]))
    ax.set_xlabel("Cache reuse mismatch rate over hits")
    ax.set_ylabel("Cache hit rate")
    ax.set_title("Cache safety/performance trade-off in runtime benchmark")
    ax.grid(alpha=0.25)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "hit_rate_vs_mismatch.png", dpi=180)
    plt.close(fig)

    print(f"[Figures] Saved PNG files to {out_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark real LLM latency for old and new semantic cache policies."
    )
    parser.add_argument("--input", default="data/webattack_cvss/cache_stress.jsonl")
    parser.add_argument("--out-dir", default="scripts/generated/llm_cache_latency")
    parser.add_argument(
        "--modes",
        default="static,attack_aware",
        help="Comma-separated: no_cache,static,attack_aware",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Record limit. Default 100 for safety. Use 0 for all records.",
    )
    parser.add_argument(
        "--llm-provider",
        choices=["gemini", "claude", "nvidia"],
        default="nvidia",
        help="Override LLM_PROVIDER for this run.",
    )
    parser.add_argument(
        "--embed-provider",
        choices=["nvidia"],
        default="nvidia",
        help="Embedding provider for cache lookup.",
    )
    parser.add_argument("--embed-model", default=None)
    parser.add_argument("--progress-every", type=int, default=10)
    parser.add_argument("--no-figures", action="store_true")
    parser.add_argument(
        "--cache-store-verdict",
        choices=["ground_truth", "llm"],
        default="ground_truth",
        help=(
            "Verdict stored in cache after a real LLM call. Default ground_truth "
            "keeps the latency benchmark controlled even if the LLM returns "
            "malformed JSON. Use llm to benchmark exact application behavior."
        ),
    )
    args = parser.parse_args()

    os.chdir(ROOT)
    if args.llm_provider:
        os.environ["LLM_PROVIDER"] = args.llm_provider

    modes = parse_modes(args.modes)
    records = read_jsonl(ROOT / args.input)
    if args.limit > 0:
        records = records[: args.limit]

    if not records:
        raise SystemExit("No records to benchmark.")

    # Import after chdir so LLMClient can load its prompt path.
    from src.llm.client import LLMClient

    out_dir = ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    embedder = make_embedder(args.embed_provider, args.embed_model)
    print(f"[Embed] Warmup: {embedder.model_name}")
    _ = embedder.embed("warmup GET /index.html")

    llm_provider = os.environ.get("LLM_PROVIDER", "nvidia").lower()
    print(f"[LLM] Provider: {llm_provider}")
    llm_client = LLMClient()

    all_rows: list[dict[str, Any]] = []
    summaries: dict[str, Any] = {}

    for mode in modes:
        print(f"\n=== Running mode: {mode} ({len(records)} records) ===")
        rows, summary = run_mode(
            mode=mode,
            records=records,
            llm_client=llm_client,
            embedder=embedder,
            progress_every=args.progress_every,
            cache_store_verdict=args.cache_store_verdict,
        )
        all_rows.extend(rows)
        summaries[mode] = summary
        print(
            "[Summary:{mode}] hit_rate={hit:.2%} llm_calls={calls} "
            "stage_p50={p50}ms stage_p95={p95}ms eff_ttft_p50={ttft}ms".format(
                mode=mode,
                hit=summary["cache_hit_rate"],
                calls=summary["llm_calls"],
                p50=summary["stage2_latency_ms"]["p50"],
                p95=summary["stage2_latency_ms"]["p95"],
                ttft=summary["effective_ttft_ms_cache_hits_zero"]["p50"],
            )
        )

    report = {
        "input": args.input,
        "records": len(records),
        "modes": modes,
        "llm_provider": llm_provider,
        "embedding_provider": args.embed_provider,
        "embedding_model": embedder.model_name,
        "embedding_dims": embedder.dims,
        "context_source": "dataset_ground_truth_for_controlled_cache_policy",
        "cache_store_verdict": args.cache_store_verdict,
        "note": (
            "This is a Stage-2 latency benchmark. It measures real LLM calls on "
            "cache miss/reject. It does not replace offline false-reuse evaluation."
        ),
        "summaries": summaries,
    }

    report_json = out_dir / "llm_cache_latency_report.json"
    report_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    write_csv(out_dir / "llm_cache_latency_records.csv", all_rows)
    write_markdown(out_dir / "llm_cache_latency_report.md", report)
    if not args.no_figures:
        make_figures(out_dir, report)

    print(f"\n[Done] Report: {report_json}")
    print(f"[Done] CSV:    {out_dir / 'llm_cache_latency_records.csv'}")
    print(f"[Done] MD:     {out_dir / 'llm_cache_latency_report.md'}")


if __name__ == "__main__":
    main()
