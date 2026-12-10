"""LLM experiments on the unchanged pipeline.

The pipeline decides alerts in stage 1 (rules + LightGBM, merged score >= 0.5);
stage 2 (LLM, zero-shot) only labels the attack type, severity and explanation
of flagged lines. Two experiments, on the in-domain test split of each dataset:

  llm_only - LLM alone as a detector on a stratified sample (no stage-1 hints),
             compared with stage 1 on the same sample -> "LLM riêng lẻ"
  stage2   - the real stage-2 call (same prompt/context as src/pipeline.py) on a
             sample of flagged lines: attack-type accuracy (WebAttack has types),
             agreement of the LLM verdict with ground truth, latency, tokens

LLM answers are cached in scripts/generated/thesis_eval/llm_calls.jsonl
(resumable). Rate-limited / failed calls are retried.

Usage:
    python scripts/thesis_eval/run_llm_eval.py --omp-provider anhdm20-secagi \
        --llm-only-n 200 --stage2-n 150 --workers 4
"""
from __future__ import annotations

import argparse
import json
import os
import pickle
import random
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from scripts.thesis_eval.run_benchmark import DATASETS, metrics, read_jsonl, to_log  # noqa: E402
from src.config import ALERT_THRESHOLD  # noqa: E402
from src.detection.merger import merge  # noqa: E402
from src.detection.ml.feature_extractor import build_content_text_from_record  # noqa: E402
from src.detection.rule_based.detector import RuleDetector  # noqa: E402
from src.llm.client import LLMClient  # noqa: E402
from src.pipeline import Pipeline  # noqa: E402

OUT = ROOT / "scripts/generated/thesis_eval"
CACHE_FILE = OUT / "llm_calls.jsonl"
_lock = threading.Lock()


def load_omp_provider(name: str, model: str) -> None:
    """Read an OpenAI-compatible endpoint from ~/.omp/agent/models.yml into env
    vars at runtime (the key is never written to the project)."""
    import yaml
    cfg = yaml.safe_load((Path.home() / ".omp/agent/models.yml").read_text(encoding="utf-8"))
    prov = cfg["providers"][name]
    os.environ["OPENAI_COMPAT_BASE_URL"] = prov["baseUrl"]
    os.environ["OPENAI_COMPAT_API_KEY"] = prov["apiKey"]
    os.environ["OPENAI_COMPAT_MODEL"] = model
    os.environ["LLM_PROVIDER"] = "openai_compat"


def load_cache() -> dict:
    cache = {}
    if CACHE_FILE.exists():
        for line in CACHE_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                if not is_fallback(r["analysis"]):
                    cache[r["key"]] = r
    return cache


def append_cache(rec: dict) -> None:
    with _lock, CACHE_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def is_fallback(a: dict) -> bool:
    return "error" in a or (a.get("attack_type") == "unknown" and not a.get("confidence"))


def llm_label(a: dict) -> int | None:
    if is_fallback(a):
        return None
    lab = a.get("label")
    if lab in (0, 1, "0", "1"):
        return int(lab)
    return 0 if str(a.get("attack_type", "")).lower() == "normal" else 1


def stage1(ds: str, test: list[dict], det: RuleDetector):
    """Stage 1 exactly as the pipeline computes it, with the in-domain model."""
    with (ROOT / f"data/models/lgbm_content_{ds}.pkl").open("rb") as f:
        art = pickle.load(f)
    s = art["model"].predict_proba(
        art["vectorizer"].transform([build_content_text_from_record(r) for r in test])
    )[:, 1]
    rules = [det.detect(to_log(r)) for r in test]
    merged = np.array([merge(rr.max_score, float(m)) for rr, m in zip(rules, s)])
    return s, rules, merged


def build_prompt(pipe: Pipeline, rec: dict, rule, ml: float, mode: str):
    log = to_log(rec)
    log.rule_score, log.ml_score = rule.max_score, ml
    if mode == "stage2":  # identical to Pipeline.process_line
        merged = merge(rule.max_score, ml)
        return (pipe._event_summary(log, rule, merged), pipe._analysis_context(log, rule),
                rule.matched_rules)
    parts = [f"method={log.method}", f"path={pipe._decode(log.path)}", f"status={log.status_code}"]
    q = pipe._decode(log.query_string, limit=300)
    if q:
        parts.append(f"query={q}")
    ua = pipe._decode(log.user_agent, limit=120)
    if ua:
        parts.append(f"user_agent={ua}")
    return ("\n".join(parts), "pipeline_scope=single_request_content_only\nstage1_signals=hidden", None)


def call_llm(client: LLMClient, prompt: tuple, retries: int = 4) -> dict:
    for attempt in range(retries + 1):
        t0 = time.perf_counter()
        a = client.analyze(*prompt[:2], matched_rules=prompt[2])
        a["wall_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        if not is_fallback(a):
            a["attempts"] = attempt + 1
            return a
        time.sleep(20 * (attempt + 1))  # rate limit window
    return a


def pct(v, q):
    return round(float(np.percentile(v, q)), 1) if v else None


def run(args) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    if args.omp_provider:
        load_omp_provider(args.omp_provider, args.model)
    provider = os.environ.get("LLM_PROVIDER", "nvidia")
    det = RuleDetector()
    client = LLMClient()
    pipe = object.__new__(Pipeline)  # only the prompt-formatting helpers are used
    cache = load_cache()
    rng = random.Random(42)

    plans, jobs = {}, []
    for ds in DATASETS:
        test = read_jsonl(DATASETS[ds] / "test.jsonl")
        y = np.array([int(r["label"]) for r in test])
        s, rules, merged = stage1(ds, test, det)
        flagged = [i for i, m in enumerate(merged) if m >= ALERT_THRESHOLD]
        idx0 = [i for i, v in enumerate(y) if v == 0]
        idx1 = [i for i, v in enumerate(y) if v == 1]
        half = args.llm_only_n // 2
        llm_only = sorted(rng.sample(idx0, min(half, len(idx0))) + rng.sample(idx1, min(half, len(idx1))))
        stage2 = sorted(rng.sample(flagged, min(args.stage2_n, len(flagged))))
        plans[ds] = dict(test=test, y=y, s=s, rules=rules, merged=merged, flagged=flagged,
                         llm_only=llm_only, stage2=stage2)
        for mode, idxs in (("llm_only", llm_only), ("stage2", stage2)):
            for i in idxs:
                jobs.append((f"{provider}|{mode}|{ds}|{i}", ds, i, mode))
        print(f"{ds}: test={len(test)} flagged={len(flagged)} llm_only={len(llm_only)} stage2={len(stage2)}")

    todo = [j for j in jobs if j[0] not in cache]
    print(f"LLM jobs: {len(jobs)} total, {len(todo)} to run, provider={provider}, workers={args.workers}", flush=True)
    if args.dry_run:
        return
    t_start, done = time.time(), 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {}
        for key, ds, i, mode in todo:
            p = plans[ds]
            prompt = build_prompt(pipe, p["test"][i], p["rules"][i], float(p["s"][i]), mode)
            futs[ex.submit(call_llm, client, prompt)] = key
        for fut in as_completed(futs):
            key = futs[fut]
            try:
                a = fut.result()
            except Exception as exc:
                a = {"error": str(exc)}
            rec = {"key": key, "analysis": a}
            if not is_fallback(a):
                cache[key] = rec
            append_cache(rec)
            done += 1
            if done % 20 == 0 or done == len(todo):
                el = time.time() - t_start
                print(f"  {done}/{len(todo)}  {el/60:.1f} min  eta {el/done*(len(todo)-done)/60:.1f} min", flush=True)

    model_name = os.environ.get("OPENAI_COMPAT_MODEL") or os.environ.get("NVIDIA_LLM_MODEL") \
        or os.environ.get("OLLAMA_LLM_MODEL")
    report = {"provider": provider, "model": model_name, "datasets": {}}
    for ds, p in plans.items():
        y, merged = p["y"], p["merged"]
        # LLM alone vs stage 1 on the same sample
        ys, pl, ps, lat, tin, tout, miss = [], [], [], [], 0, 0, 0
        for i in p["llm_only"]:
            r = cache.get(f"{provider}|llm_only|{ds}|{i}")
            if r is None:
                miss += 1
                continue
            a = r["analysis"]
            ys.append(int(y[i]))
            pl.append(llm_label(a))
            ps.append(int(merged[i] >= ALERT_THRESHOLD))
            lat.append(a.get("ttft_ms") or a.get("wall_ms"))
            tin += int(a.get("input_tokens") or 0)
            tout += int(a.get("output_tokens") or 0)
        n = len(ys)
        llm_only = {
            "n": n, "missing": miss,
            "llm_only": metrics(np.array(ys), np.array(pl)) if n else None,
            "system_stage1_same_sample": metrics(np.array(ys), np.array(ps)) if n else None,
            "latency_ms_p50": pct(lat, 50), "latency_ms_p95": pct(lat, 95),
            "tokens_in_per_call": round(tin / max(n, 1), 1), "tokens_out_per_call": round(tout / max(n, 1), 1),
        }
        # real stage-2 calls on flagged lines
        type_hits, type_total, conf = 0, 0, Counter()
        agree, fp_seen, fp_llm_normal, lat2, tin2, tout2, sev, n2 = 0, 0, 0, [], 0, 0, Counter(), 0
        for i in p["stage2"]:
            r = cache.get(f"{provider}|stage2|{ds}|{i}")
            if r is None:
                continue
            a, n2 = r["analysis"], n2 + 1
            rec = p["test"][i]
            lab = llm_label(a)
            agree += int(lab == y[i])
            if y[i] == 0:
                fp_seen += 1
                fp_llm_normal += int(lab == 0)
            true_t = rec.get("attack_type")
            if y[i] == 1 and true_t not in (None, "attack", "normal"):
                type_total += 1
                pred_t = str(a.get("attack_type", "")).lower()
                hit = pred_t == true_t or (true_t == "lfi" and pred_t == "path_traversal")
                type_hits += int(hit)
                conf[f"{true_t}->{pred_t}"] += 1
            sev[str(a.get("severity"))] += 1
            lat2.append(a.get("ttft_ms") or a.get("wall_ms"))
            tin2 += int(a.get("input_tokens") or 0)
            tout2 += int(a.get("output_tokens") or 0)
        report["datasets"][ds] = {
            "n_test": int(len(y)),
            "flagged_by_stage1": len(p["flagged"]),
            "llm_call_rate_system": round(len(p["flagged"]) / len(y), 4),
            "llm_call_rate_llm_only": 1.0,
            "llm_only_vs_system": llm_only,
            "stage2": {
                "n": n2,
                "verdict_agrees_with_ground_truth": round(agree / max(n2, 1), 4),
                "stage1_false_positives_in_sample": fp_seen,
                "of_which_llm_said_normal": fp_llm_normal,
                "attack_type_accuracy": round(type_hits / type_total, 4) if type_total else None,
                "attack_type_n": type_total,
                "attack_type_pairs": dict(conf.most_common()),
                "severity": dict(sev),
                "latency_ms_p50": pct(lat2, 50), "latency_ms_p95": pct(lat2, 95),
                "tokens_in_per_call": round(tin2 / max(n2, 1), 1),
                "tokens_out_per_call": round(tout2 / max(n2, 1), 1),
            },
        }
    out = OUT / f"llm_eval_report_{provider}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    for ds, r in report["datasets"].items():
        lo = r["llm_only_vs_system"]
        if lo["llm_only"]:
            print(f"== {ds}: LLM-only F1={lo['llm_only']['f1']:.4f} FPR={lo['llm_only']['fpr']:.4f} | "
                  f"system F1={lo['system_stage1_same_sample']['f1']:.4f} (n={lo['n']})")
        s2 = r["stage2"]
        print(f"   stage2 n={s2['n']} type_acc={s2['attack_type_accuracy']} agree={s2['verdict_agrees_with_ground_truth']} "
              f"FP->normal {s2['of_which_llm_said_normal']}/{s2['stage1_false_positives_in_sample']} p50={s2['latency_ms_p50']} ms")
    print("saved", out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm-only-n", type=int, default=200)
    ap.add_argument("--stage2-n", type=int, default=150)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--omp-provider", default="", help="provider name in ~/.omp/agent/models.yml")
    ap.add_argument("--model", default="deepseek-v4-flash")
    run(ap.parse_args())
