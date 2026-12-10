"""Collect thesis_eval JSON reports into one Markdown file of tables (Vietnamese
headers, ready for Chapter 4): scripts/generated/thesis_eval/results_summary.md"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "scripts/generated/thesis_eval"

NAMES = {
    "rules": "Chỉ luật",
    "logreg": "Logistic Regression",
    "linear_svm": "Linear SVM",
    "random_forest": "Random Forest",
    "lightgbm": "LightGBM",
    "rules+lightgbm": "Luật + LightGBM (điểm kết hợp)",
}
DS = {"webattack": "WebAttack-CVSSMetrics", "csic2010": "CSIC 2010"}


def f(x, n=4):
    return "–" if x is None else (f"{x:.{n}f}".replace(".", ",") if isinstance(x, float) else str(x))


def load(name):
    p = OUT / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def benchmark_tables(rep) -> list[str]:
    md = []
    for ds in ("webattack", "csic2010"):
        r = rep[ds]
        md += [f"### Kết quả phát hiện trên tập kiểm tra {DS[ds]} "
               f"(huấn luyện {r['n']['train']}, kiểm định {r['n']['val']}, kiểm tra {r['n']['test']})", "",
               "| Phương pháp | Precision | Recall | F1 | FPR | PR-AUC | ms/dòng |",
               "|---|---:|---:|---:|---:|---:|---:|"]
        for k, label in NAMES.items():
            m = r[k]
            md.append(f"| {label} | {f(m['precision'])} | {f(m['recall'])} | {f(m['f1'])} | {f(m['fpr'])} | "
                      f"{f(m.get('pr_auc'))} | {f(m.get('ms_per_line'), 3)} |")
        md.append("")
        if ds == "webattack":
            types = sorted({t for k in NAMES for t in r[k].get("per_type_recall", {})})
            md += ["Recall theo loại tấn công (WebAttack):", "",
                   "| Phương pháp | " + " | ".join(types) + " |",
                   "|---|" + "---:|" * len(types)]
            for k, label in NAMES.items():
                pt = r[k].get("per_type_recall", {})
                md.append(f"| {label} | " + " | ".join(f(pt.get(t)) for t in types) + " |")
            md.append("")
    md += ["### Đánh giá chéo bộ dữ liệu (F1)", "",
           "| Huấn luyện → Kiểm tra | Chỉ luật | LightGBM | Luật + LightGBM |", "|---|---:|---:|---:|"]
    for c in rep["cross_dataset"]:
        md.append(f"| {DS[c['train_on']]} → {DS[c['test_on']]} | {f(c['rules']['f1'])} | "
                  f"{f(c['lightgbm']['f1'])} | {f(c['rules+lightgbm']['f1'])} |")
    md.append("")
    return md


def llm_tables(rep) -> list[str]:
    if "datasets" not in rep:  # report from an older script version
        return []
    md = [f"### LLM zero-shot đơn lẻ so với tầng một của hệ thống (mẫu phân tầng, mô hình {rep['model']})", "",
          "| Bộ dữ liệu | n | Cấu hình | Precision | Recall | F1 | FPR | Tỷ lệ dòng gọi LLM |",
          "|---|---:|---|---:|---:|---:|---:|---:|"]
    for ds, r in rep["datasets"].items():
        lo = r["llm_only_vs_system"]
        if not lo["llm_only"]:
            continue
        for key, label, rate in (("llm_only", "Chỉ LLM (gửi mọi dòng)", r["llm_call_rate_llm_only"]),
                                 ("system_stage1_same_sample", "Hệ thống: luật + LightGBM, LLM chỉ cho dòng bị gắn cờ",
                                  r["llm_call_rate_system"])):
            m = lo[key]
            md.append(f"| {DS[ds]} | {lo['n']} | {label} | {f(m['precision'])} | {f(m['recall'])} | {f(m['f1'])} | "
                      f"{f(m['fpr'])} | {f(float(rate))} |")
    md += ["", "### Tầng hai: LLM phân tích các dòng bị tầng một gắn cờ (luồng xử lý hiện tại)", "",
           "| Bộ dữ liệu | Dòng gắn cờ / tập kiểm tra | Mẫu gửi LLM | LLM đồng ý nhãn thật | Cảnh báo giả trong mẫu | "
           "LLM nhận là bình thường | Đúng loại tấn công | Trễ P50 (ms) | P95 (ms) | Token vào/lần | Token ra/lần |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for ds, r in rep["datasets"].items():
        s2 = r["stage2"]
        md.append(f"| {DS[ds]} | {r['flagged_by_stage1']}/{r['n_test']} | {s2['n']} | "
                  f"{f(s2['verdict_agrees_with_ground_truth'])} | {s2['stage1_false_positives_in_sample']} | "
                  f"{s2['of_which_llm_said_normal']} | "
                  f"{f(s2['attack_type_accuracy'])} (n={s2['attack_type_n']}) | {f(s2['latency_ms_p50'], 0)} | "
                  f"{f(s2['latency_ms_p95'], 0)} | {s2['tokens_in_per_call']} | {s2['tokens_out_per_call']} |")
    md.append("")
    return md


def modsec_tables(rep) -> list[str]:
    md = ["### So sánh với ModSecurity v3 + OWASP CRS (phát lại tập kiểm tra qua WAF)", "",
          "| Bộ dữ liệu | Cấu hình | Precision | Recall | F1 | FPR | Yêu cầu/s |",
          "|---|---|---:|---:|---:|---:|---:|"]
    for key, m in rep.items():
        cfg, ds = key.split("|")
        pl = cfg.rsplit("_pl", 1)[1]
        bad = m.get("status_codes", {}).get("-1", 0)
        note = f" (lỗi kết nối {bad})" if bad else ""
        md.append(f"| {DS[ds]} | CRS paranoia level {pl}{note} | {f(m['precision'])} | {f(m['recall'])} | "
                  f"{f(m['f1'])} | {f(m['fpr'])} | {f(m.get('requests_per_s'), 1)} |")
    md.append("")
    return md


def scale_tables(rep) -> list[str]:
    md = [f"### Kiểm thử quy mô tầng một (tỷ lệ tấn công {rep['attack_ratio']:.0%}, CPU {rep['cpu_count']} luồng)", "",
          "| Số dòng | Tiến trình | Thông lượng (dòng/s) | Trễ P50 (ms) | P95 (ms) | P99 (ms) | RAM/tiến trình (MB) |",
          "|---:|---:|---:|---:|---:|---:|---:|"]
    for r in rep["runs"]:
        md.append(f"| {r['lines']:,} | {r['workers']} | {f(r['throughput_lines_per_s'], 1)} | {f(r['latency_ms_p50'], 2)} | "
                  f"{f(r['latency_ms_p95'], 2)} | {f(r['latency_ms_p99'], 2)} | {f(r['peak_rss_mb_per_worker'], 0)} |")
    md += ["", "| Số dòng | Dòng gắn cờ (gọi LLM, không đệm) | Sau lớp đệm khớp chính xác | Tỷ lệ gọi LLM | Dòng không phân tích được |",
           "|---:|---:|---:|---:|---:|"]
    seen = set()
    for r in rep["runs"]:
        if r["lines"] in seen:
            continue
        seen.add(r["lines"])
        md.append(f"| {r['lines']:,} | {r['llm_calls_no_cache']:,} | {r['llm_calls_exact_cache']:,} | {f(r['llm_call_rate'])} | {r['zones'].get('unparsed', 0):,} |")
    md.append("")
    return md


def main() -> None:
    md = ["# Kết quả thực nghiệm (tự sinh bởi scripts/thesis_eval/make_results.py)", ""]
    for fname in ("../../../data/webattack_dedup/prepare_report.json", "../../../data/csic2010/prepare_report.json"):
        r = load(fname)
        if r:
            md += [f"- {r['dataset']}: {json.dumps(r['dedup'], ensure_ascii=False)}"]
    md.append("")
    if (b := load("benchmark_report.json")):
        md += benchmark_tables(b)
    if (m := load("modsecurity_report.json")):
        md += modsec_tables(m)
    for p in sorted(OUT.glob("llm_eval_report_*.json")):
        md += llm_tables(json.loads(p.read_text(encoding="utf-8")))
    if (s := load("scale_report.json")):
        md += scale_tables(s)
    (OUT / "results_summary.md").write_text("\n".join(md), encoding="utf-8")
    print(f"saved {OUT / 'results_summary.md'} ({len(md)} lines)")


if __name__ == "__main__":
    main()
