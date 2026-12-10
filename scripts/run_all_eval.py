#!/usr/bin/env python3
"""Chạy lại TOÀN BỘ pipeline đánh giá của đồ án theo một thứ tự thống nhất.

Mục tiêu: mọi bảng/hình trong quyển báo cáo được sinh ra từ MỘT lần chạy nhất
quán (cùng dataset, cùng tập cache-stress, cùng seed), tránh tình trạng số liệu
bị trộn từ nhiều lần chạy khác nhau.

Pipeline gồm 8 bước, chia làm 2 nhóm:

  Nhóm CỤC BỘ (không tốn phí, không cần API key):
    1. import_webattack_cvss     -> data/webattack_cvss/*.jsonl, stats.json
    2. train_content_webattack   -> data/models/lgbm_content.pkl, content_val_report.json
    3. eval_webattack_detection  -> detection_report.json
    4. build_cache_stress        -> cache_stress.jsonl
    5. eval_attack_type_cache    -> cache_comparison.json (embedding giả lập)
    8. generate_thesis_figures   -> scripts/generated/figures/*.png

  Nhóm CẦN API NVIDIA (tốn phí / tốn thời gian, phải bật tường minh):
    6. eval_cache_real_embeddings  (--with-embeddings)  -> cache_real_embedding_comparison.json
    7. benchmark_llm_cache_latency (--with-llm)         -> llm_cache_latency_report.json

Ví dụ:
    # Chỉ chạy phần cục bộ (mặc định, an toàn, không tốn phí):
    python scripts/run_all_eval.py

    # Chạy đầy đủ, dùng dataset đã có sẵn (không tải lại từ Hugging Face):
    python scripts/run_all_eval.py --skip-import --with-embeddings --with-llm

    # Chạy đầy đủ rồi đồng bộ hình sang quyển LaTeX:
    python scripts/run_all_eval.py --with-embeddings --with-llm --sync-figures
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

# Trên Windows, console mặc định là cp1252 không in được tiếng Việt -> ép UTF-8.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable

# Hình sinh ra <-> tên hình trong quyển LaTeX (Latex_DoAn/Hinhve/).
THESIS_FIGURES = [
    "dataset_distribution.png",
    "dataset_splits.png",
    "detection_mode_comparison.png",
    "confusion_matrices_comparison.png",
    "per_type_recall.png",
    "threshold_sweep.png",
    "cache_decision_breakdown.png",
    "cache_per_type_false_reuse.png",
]


def run(label: str, args: list[str]) -> tuple[str, bool, float]:
    """Chạy một bước, trả về (nhãn, thành công?, thời gian giây)."""
    print(f"\n{'=' * 70}\n[run_all_eval] BƯỚC: {label}\n  $ {' '.join(args)}\n{'=' * 70}")
    start = time.time()
    proc = subprocess.run(args, cwd=str(ROOT))
    elapsed = time.time() - start
    ok = proc.returncode == 0
    status = "OK" if ok else f"LỖI (exit={proc.returncode})"
    print(f"[run_all_eval] {label}: {status} ({elapsed:.1f}s)")
    return label, ok, elapsed


def sync_figures() -> None:
    src_dir = ROOT / "scripts" / "generated" / "figures"
    dst_dir = ROOT.parent / "Latex_DoAn" / "Hinhve"
    if not dst_dir.exists():
        print(f"[run_all_eval] Bỏ qua sync-figures: không thấy {dst_dir}")
        return
    copied = 0
    for name in THESIS_FIGURES:
        src = src_dir / name
        if src.exists():
            shutil.copy2(src, dst_dir / name)
            copied += 1
        else:
            print(f"[run_all_eval]   (thiếu) {src}")
    print(f"[run_all_eval] Đã đồng bộ {copied}/{len(THESIS_FIGURES)} hình sang {dst_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--skip-import", action="store_true",
                        help="Dùng dataset đã có trong data/, không tải lại từ Hugging Face.")
    parser.add_argument("--with-embeddings", action="store_true",
                        help="Chạy bước 6 (đánh giá an toàn cache với embedding NVIDIA thật). Cần NVIDIA_API_KEY.")
    parser.add_argument("--with-llm", action="store_true",
                        help="Chạy bước 7 (benchmark latency với LLM thật). TỐN PHÍ. Cần NVIDIA_API_KEY.")
    parser.add_argument("--sync-figures", action="store_true",
                        help="Sau khi sinh hình, copy các hình dùng trong quyển sang Latex_DoAn/Hinhve/.")
    parser.add_argument("--stop-on-error", action="store_true",
                        help="Dừng ngay khi một bước thất bại (mặc định: chạy hết rồi tổng kết).")
    args = parser.parse_args()

    steps: list[tuple[str, list[str]]] = []
    if not args.skip_import:
        steps.append(("1. import_webattack_cvss", [PY, "scripts/import_webattack_cvss.py"]))
    steps.append(("2. train_content_webattack", [PY, "scripts/train_content_webattack.py"]))
    steps.append(("3. eval_webattack_detection", [PY, "scripts/eval_webattack_detection.py"]))
    steps.append(("4. build_cache_stress", [PY, "scripts/build_cache_stress.py"]))
    steps.append(("5. eval_attack_type_cache (mock embedding)", [PY, "scripts/eval_attack_type_cache.py"]))
    if args.with_embeddings:
        steps.append(("6. eval_cache_real_embeddings (NVIDIA)", [PY, "scripts/eval_cache_real_embeddings.py"]))
    if args.with_llm:
        steps.append(("7. benchmark_llm_cache_latency (NVIDIA LLM)", [PY, "scripts/benchmark_llm_cache_latency.py"]))
    steps.append(("8. generate_thesis_figures", [PY, "scripts/generate_thesis_figures.py"]))

    if not args.with_embeddings or not args.with_llm:
        print("[run_all_eval] LƯU Ý: đang BỎ QUA bước cần API NVIDIA. "
              "Bảng latency/cache-real trong quyển sẽ KHÔNG được làm mới. "
              "Bật --with-embeddings và --with-llm để chạy đầy đủ.")

    results = []
    for label, cmd in steps:
        label, ok, elapsed = run(label, cmd)
        results.append((label, ok, elapsed))
        if not ok and args.stop_on_error:
            print("[run_all_eval] Dừng do --stop-on-error.")
            break

    if args.sync_figures:
        sync_figures()

    print(f"\n{'=' * 70}\nTỔNG KẾT\n{'=' * 70}")
    for label, ok, elapsed in results:
        print(f"  [{'OK ' if ok else 'LỖI'}] {label}  ({elapsed:.1f}s)")
    failed = [l for l, ok, _ in results if not ok]
    if failed:
        print(f"\n{len(failed)} bước thất bại. Kiểm tra log phía trên.")
        sys.exit(1)
    print("\nTất cả các bước đã chạy xong.")


if __name__ == "__main__":
    main()
