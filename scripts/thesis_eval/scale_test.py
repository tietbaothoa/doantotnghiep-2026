"""Scalability test of stage 1 (parse -> normalize -> rules -> LightGBM -> merged score).

Builds synthetic Nginx combined logs of N lines from real request lines
(benign traffic of an online store from WebAttack-CVSSMetrics + CSIC 2010
normal traffic, ~1% attacks drawn from both datasets; IP and timestamp are
randomized), then processes them with 1..W worker processes and reports
throughput, per-line latency percentiles, peak memory and the number of lines
that would be sent to the LLM (merged score >= 0.5, as in the pipeline), with and without the
exact-match cache layer.

Usage:
    python scripts/thesis_eval/scale_test.py --sizes 10000 100000 1000000 --workers 1 4 8
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time
from datetime import datetime, timedelta
from multiprocessing import Pool
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

OUT = ROOT / "scripts/generated/thesis_eval"
LOG_DIR = ROOT / "data/scale_logs"
ATTACK_RATIO = 0.01

_state = {}


def _pool_lines():
    benign, attack = [], []
    for ds in ("webattack_dedup", "csic2010"):
        for split in ("train", "validation", "test"):
            for line in (ROOT / f"data/{ds}/{split}.jsonl").read_text(encoding="utf-8").splitlines():
                r = json.loads(line)
                raw = (r.get("raw") or "").strip()
                if not raw or '"' not in raw:
                    continue
                (attack if int(r["label"]) else benign).append(raw)
    return benign, attack


def build_log(n: int, path: Path, seed: int = 42) -> dict:
    rng = random.Random(seed)
    benign, attack = _pool_lines()
    t = datetime(2026, 12, 1, 0, 0, 0)
    n_attack = 0
    with path.open("w", encoding="utf-8") as f:
        for _ in range(n):
            is_attack = rng.random() < ATTACK_RATIO
            raw = rng.choice(attack if is_attack else benign)
            n_attack += is_attack
            t += timedelta(milliseconds=rng.randint(1, 200))
            ip = f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            rest = raw.split(" - ", 1)[1] if " - " in raw else raw
            rest = rest.split("] ", 1)[1] if "] " in rest else rest
            f.write(f"{ip} - - [{t.strftime('%d/%b/%Y:%H:%M:%S')} +0700] {rest}\n")
    return {"lines": n, "attack_lines": n_attack, "bytes": path.stat().st_size}


def _init():
    from src.detection.ml.detector import MLDetector
    from src.detection.rule_based.detector import RuleDetector
    from src.ingestion.normalizer import Normalizer
    _state["norm"] = Normalizer()
    _state["rules"] = RuleDetector()
    _state["ml"] = MLDetector()
    # one thread per worker process: avoid LightGBM/OpenMP oversubscription
    _state["ml"]._content_model.set_params(n_jobs=1)


def _work(task):
    path, offset, n = task
    with open(path, "rb") as fh:
        fh.seek(offset)
        lines = [fh.readline().decode("utf-8").rstrip("\r\n") for _ in range(n)]
    from src.detection.merger import merge, should_flag
    from src.detection.ml.feature_extractor import build_content_text
    norm, rules, ml = _state["norm"], _state["rules"], _state["ml"]
    lat = np.empty(len(lines), dtype=np.float32)
    zones = {"flagged": 0, "not_flagged": 0, "unparsed": 0}
    unc_keys = []
    for i, raw in enumerate(lines):
        t0 = time.perf_counter()
        log = norm.parse_line(raw, source="nginx")
        if log is None:
            zones["unparsed"] += 1
            lat[i] = (time.perf_counter() - t0) * 1000
            continue
        rr = rules.detect(log)
        s = ml.score(log)
        z = "flagged" if should_flag(merge(rr.max_score, s)) else "not_flagged"
        lat[i] = (time.perf_counter() - t0) * 1000
        zones[z] += 1
        if z == "flagged":
            unc_keys.append(hashlib.md5(f"{log.method} {build_content_text(log)}".encode()).hexdigest()[:16])
    try:
        import psutil
        rss = psutil.Process().memory_info().rss
    except Exception:
        rss = 0
    return lat, zones, (len(unc_keys), set(unc_keys)), rss


def _chunk_offsets(path: Path, chunk: int) -> list[tuple[str, int, int]]:
    tasks, offset, count, start = [], 0, 0, 0
    with open(path, "rb") as fh:
        for line in fh:
            if count == 0:
                start = offset
            offset += len(line)
            count += 1
            if count == chunk:
                tasks.append((str(path), start, count))
                count = 0
    if count:
        tasks.append((str(path), start, count))
    return tasks


def _warm(_):
    return os.getpid()


def run_one(path: Path, workers: int, chunk: int = 5000) -> dict:
    tasks = _chunk_offsets(path, chunk)
    n_lines = sum(t[2] for t in tasks)
    t0 = time.perf_counter()
    with Pool(workers, initializer=_init) as pool:
        pool.map(_warm, range(workers * 4))  # make sure every worker finished _init
        init_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        results = list(pool.imap_unordered(_work, tasks, chunksize=1))
        proc_s = time.perf_counter() - t1
    lat = np.concatenate([r[0] for r in results])
    zones = {k: sum(r[1][k] for r in results) for k in results[0][1]}
    unc_total = sum(r[2][0] for r in results)
    unc_unique = len(set().union(*[r[2][1] for r in results]))
    peak_rss = max(r[3] for r in results)
    lines = range(n_lines)
    return {
        "lines": n_lines,
        "workers": workers,
        "init_s": round(init_s, 2),
        "processing_s": round(proc_s, 2),
        "throughput_lines_per_s": round(len(lines) / proc_s, 1),
        "latency_ms_p50": round(float(np.percentile(lat, 50)), 3),
        "latency_ms_p95": round(float(np.percentile(lat, 95)), 3),
        "latency_ms_p99": round(float(np.percentile(lat, 99)), 3),
        "peak_rss_mb_per_worker": round(peak_rss / 2**20, 1),
        "zones": zones,
        "llm_calls_no_cache": unc_total,
        "llm_calls_exact_cache": unc_unique,
        "llm_call_rate": round(unc_total / n_lines, 5),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[10000, 100000, 1000000])
    ap.add_argument("--workers", type=int, nargs="+", default=[1, 4, 8])
    ap.add_argument("--max-lines-single-worker", type=int, default=100000,
                    help="skip 1-worker runs above this size (too slow)")
    args = ap.parse_args()
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    report = {"attack_ratio": ATTACK_RATIO, "cpu_count": os.cpu_count(), "runs": [], "logs": {}}
    for n in args.sizes:
        path = LOG_DIR / f"scale_{n}.log"
        if not path.exists():
            report["logs"][n] = build_log(n, path)
        for w in args.workers:
            if w == 1 and n > args.max_lines_single_worker:
                continue
            r = run_one(path, w)
            report["runs"].append(r)
            print(json.dumps({k: r[k] for k in ("lines", "workers", "throughput_lines_per_s",
                                                "latency_ms_p50", "latency_ms_p95",
                                                "llm_calls_no_cache", "llm_calls_exact_cache")}), flush=True)
            (OUT / "scale_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
