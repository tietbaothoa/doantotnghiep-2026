"""Generate all thesis evaluation figures from JSON reports.

Reads evaluation reports from scripts/generated/ and data/webattack_cvss/
and produces publication-quality figures for the thesis.

Usage:
  python scripts/generate_thesis_figures.py
  python scripts/generate_thesis_figures.py --out-dir Latex_DoAn/Hinhve/eval
  python scripts/generate_thesis_figures.py --dpi 300 --format pdf
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # non-interactive backend
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# ── Style ────────────────────────────────────────────────────────────
plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Segoe UI", "DejaVu Sans", "Arial"],
    "font.size": 11,
    "axes.titlesize": 13,
    "axes.labelsize": 11,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "figure.dpi": 150,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.15,
    "axes.grid": True,
    "grid.alpha": 0.3,
    "axes.spines.top": False,
    "axes.spines.right": False,
})

# Color palette — consistent across all figures
COLORS = {
    "normal":      "#4CAF50",
    "sqli":        "#E53935",
    "xss":         "#FF9800",
    "lfi":         "#7B1FA2",
    "ssti":        "#00BCD4",
    "ssrf":        "#3F51B5",
    "file_upload": "#795548",

    # Cache modes
    "static":      "#EF5350",
    "aware":       "#42A5F5",
    # Detection modes
    "rule":        "#FF7043",
    "ML":     "#66BB6A",
    "merged":      "#42A5F5",
    # General
    "primary":     "#1976D2",
    "secondary":   "#E53935",
    "accent":      "#FFC107",
}

ATTACK_ORDER = ["sqli", "xss", "lfi", "ssti", "ssrf", "file_upload"]
ATTACK_LABELS = {
    "sqli": "SQLi", "xss": "XSS", "lfi": "LFI/Path Trav.",
    "ssti": "SSTI", "ssrf": "SSRF", "file_upload": "File Upload",
    "normal": "Normal",
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def save(fig, name: str, out_dir: Path, fmt: str, dpi: int) -> None:
    path = out_dir / f"{name}.{fmt}"
    fig.savefig(path, format=fmt, dpi=dpi)
    plt.close(fig)
    print(f"  [OK] {path.name}")


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 1: Dataset Attack-Type Distribution
# ═══════════════════════════════════════════════════════════════════

def fig_dataset_distribution(stats: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    dist = stats["attack_type_distribution"]
    types = ["normal"] + ATTACK_ORDER
    counts = [dist.get(t, 0) for t in types]
    labels = [ATTACK_LABELS.get(t, t) for t in types]
    colors = [COLORS.get(t, "#9E9E9E") for t in types]

    fig, ax = plt.subplots(figsize=(10, 5))
    bars = ax.bar(labels, counts, color=colors, edgecolor="white", linewidth=0.5)

    for bar, count in zip(bars, counts):
        ax.text(
            bar.get_x() + bar.get_width() / 2, bar.get_height() + 80,
            f"{count:,}", ha="center", va="bottom", fontsize=9, fontweight="bold",
        )

    ax.set_ylabel("Number of samples")
    ax.set_title("Distribution of Attack types in WebAttack-CVSSMetrics")
    ax.set_ylim(0, max(counts) * 1.15)

    # Annotate total
    total = stats["total"]
    normal = dist.get("normal", 0)
    attack = total - normal
    ax.text(
        0.98, 0.95,
        f"Total: {total:,}\nNormal: {normal:,} | Attack: {attack:,}",
        transform=ax.transAxes, ha="right", va="top",
        fontsize=9, bbox=dict(boxstyle="round,pad=0.4", fc="#f5f5f5", ec="#ccc"),
    )
    save(fig, "dataset_distribution", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 2: Dataset Splits (Train / Validation / Test)
# ═══════════════════════════════════════════════════════════════════

def fig_dataset_splits(stats: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    splits = stats["splits"]
    labels = ["Train (70%)", "Validation (15%)", "Test (15%)"]
    sizes = [splits["train"], splits["validation"], splits["test"]]
    colors_pie = ["#42A5F5", "#66BB6A", "#FFA726"]
    explode = (0.03, 0.03, 0.03)

    fig, ax = plt.subplots(figsize=(6, 6))
    wedges, texts, autotexts = ax.pie(
        sizes, labels=labels, colors=colors_pie, explode=explode,
        autopct=lambda p: f"{int(p * sum(sizes) / 100):,}",
        startangle=90, textprops={"fontsize": 11},
    )
    for at in autotexts:
        at.set_fontweight("bold")
    ax.set_title("Dataset Splits", fontsize=13, fontweight="bold")
    save(fig, "dataset_splits", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 3: Confusion Matrices (Rule / ML / Rule+ML)
# ═══════════════════════════════════════════════════════════════════

def _plot_confusion_matrix(ax, cm, title: str, color: str) -> None:
    im = ax.imshow(cm, cmap="Blues", aspect="auto")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Normal", "Attack"])
    ax.set_yticklabels(["Normal", "Attack"])
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title, fontweight="bold", color=color)

    for i in range(2):
        for j in range(2):
            val = cm[i][j]
            text_color = "white" if val > cm.max() * 0.6 else "black"
            ax.text(j, i, f"{val:,}", ha="center", va="center",
                    fontsize=14, fontweight="bold", color=text_color)


def fig_confusion_matrices(detection: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.5))

    configs = [
        ("rule_only", "Rule-only", COLORS["rule"]),
        ("content_only", "ML-only", COLORS["ML"]),
        ("rule_content", "Rule + ML", COLORS["merged"]),
    ]
    for ax, (key, title, color) in zip(axes, configs):
        cm = np.array(detection[key]["confusion_matrix"])
        _plot_confusion_matrix(ax, cm, title, color)

    fig.suptitle("Confusion Matrices", fontsize=14, y=1.02)
    fig.tight_layout()
    save(fig, "confusion_matrices_comparison", out_dir, fmt, dpi)

    # Also save individual confusion matrices
    for key, title, color in configs:
        fig_single, ax_single = plt.subplots(figsize=(5, 4.5))
        cm = np.array(detection[key]["confusion_matrix"])
        _plot_confusion_matrix(ax_single, cm, title, color)
        fig_single.tight_layout()
        save(fig_single, f"confusion_matrix_{key}", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 4: Detection Mode Comparison (Precision / Recall / F1)
# ═══════════════════════════════════════════════════════════════════

def fig_detection_comparison(detection: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    modes = ["rule_only", "content_only", "rule_content"]
    mode_labels = ["Rule-only", "ML-only", "Rule + ML"]
    mode_colors = [COLORS["rule"], COLORS["ML"], COLORS["merged"]]

    metrics_names = ["precision", "recall", "f1-score"]
    metric_labels = ["Precision", "Recall", "F1-score"]

    x = np.arange(len(metrics_names))
    width = 0.25

    fig, ax = plt.subplots(figsize=(9, 5.5))
    for i, (mode, label, color) in enumerate(zip(modes, mode_labels, mode_colors)):
        cr = detection[mode]["classification_report"]["weighted avg"]
        values = [cr[m] for m in metrics_names]
        bars = ax.bar(x + i * width, values, width, label=label, color=color,
                      edgecolor="white", linewidth=0.5)
        for bar, v in zip(bars, values):
            ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.002,
                    f"{v:.4f}", ha="center", va="bottom", fontsize=8, fontweight="bold")

    ax.set_ylabel("Score")
    ax.set_title("Comparison of Detection Performance")
    ax.set_xticks(x + width)
    ax.set_xticklabels(metric_labels)
    ax.set_ylim(0.93, 1.005)
    ax.legend(loc="lower right")
    ax.yaxis.set_major_formatter(mticker.FormatStrFormatter("%.3f"))
    save(fig, "detection_mode_comparison", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 5: Per-Attack-Type Recall (Rule+ML)
# ═══════════════════════════════════════════════════════════════════

def fig_per_type_recall(detection: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    per_type = detection["per_attack_type_recall"]
    types = [t for t in ATTACK_ORDER if t in per_type]
    recalls = [per_type[t] for t in types]
    labels = [ATTACK_LABELS.get(t, t) for t in types]
    colors = [COLORS.get(t, "#9E9E9E") for t in types]

    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(labels, recalls, color=colors, edgecolor="white", linewidth=0.5)

    for bar, r in zip(bars, recalls):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.005,
                f"{r:.2%}", ha="center", va="bottom", fontsize=9, fontweight="bold")

    ax.set_ylabel("Recall")
    ax.set_title("Recall by Attack type (Rule + ML)")
    ax.set_ylim(0.85, 1.05)
    ax.axhline(y=1.0, color="#ccc", linestyle="--", linewidth=0.8)
    save(fig, "per_type_recall", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 6: Cache Hit Rate — Static vs Attack-Aware
# ═══════════════════════════════════════════════════════════════════

def fig_cache_hit_rate(cache: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    static = cache["static"]
    aware = cache["attack_type_aware"]
    embed_info = cache.get("embedding_model", "")

    fig, ax = plt.subplots(figsize=(7, 5))
    x = [0, 1]
    hit_rates = [static["hit_rate"], aware["hit_rate"]]
    bar_colors = [COLORS["static"], COLORS["aware"]]
    bar_labels = ["Static Semantic\nCache", "Attack-Type-Aware\nSemantic Cache"]

    bars = ax.bar(x, hit_rates, color=bar_colors, width=0.5,
                  edgecolor="white", linewidth=0.5)
    for bar, hr in zip(bars, hit_rates):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.01,
                f"{hr:.2%}", ha="center", va="bottom", fontsize=13, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(bar_labels, fontsize=11)
    ax.set_ylabel("Cache Hit Rate")
    title = "Comparison of Cache Hit Rates"
    ax.set_title(title, fontweight="bold")
    ax.set_ylim(0, 1.1)
    if embed_info:
        ax.text(0.98, 0.02, f"Embed: {embed_info}", transform=ax.transAxes,
                ha="right", va="bottom", fontsize=7, color="#888", style="italic")
    save(fig, "cache_hit_rate_comparison", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 7: False Reuse Rate — Static vs Attack-Aware
# ═══════════════════════════════════════════════════════════════════

def fig_cache_false_reuse(cache: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    static = cache["static"]
    aware = cache["attack_type_aware"]
    embed_info = cache.get("embedding_model", "")

    fig, ax = plt.subplots(figsize=(7, 5))
    x = [0, 1]
    rates = [static["false_reuse_rate"], aware["false_reuse_rate"]]
    counts = [static["false_reuse"], aware["false_reuse"]]
    bar_colors = [COLORS["static"], COLORS["aware"]]
    bar_labels = ["Static Semantic\nCache", "Attack-Type-Aware\nSemantic Cache"]

    bars = ax.bar(x, rates, color=bar_colors, width=0.5,
                  edgecolor="white", linewidth=0.5)
    for bar, rate, count in zip(bars, rates, counts):
        y = max(rate, 0.005)
        ax.text(bar.get_x() + bar.get_width() / 2, y + 0.008,
                f"{rate:.2%}\n({count} cases)", ha="center", va="bottom",
                fontsize=11, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(bar_labels, fontsize=11)
    ax.set_ylabel("False Reuse Rate")
    ax.set_title("Comparison of False Reuse Rates", fontweight="bold")
    ax.set_ylim(0, max(rates) * 1.5 + 0.02)

    # Highlight zero
    if aware["false_reuse"] == 0:
        ax.annotate(
            "No false reuses detected!",
            xy=(1, 0.001), xytext=(1.3, max(rates) * 0.5),
            fontsize=10, fontweight="bold", color=COLORS["aware"],
            arrowprops=dict(arrowstyle="->", color=COLORS["aware"], lw=1.5),
            ha="center",
        )
    if embed_info:
        ax.text(0.98, 0.02, f"Embed: {embed_info}", transform=ax.transAxes,
                ha="right", va="bottom", fontsize=7, color="#888", style="italic")
    save(fig, "cache_false_reuse_comparison", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 8: Per-Type Cache Hit Rate & False Reuse (grouped)
# ═══════════════════════════════════════════════════════════════════

def fig_cache_per_type(cache: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    static_pt = cache["static"]["per_type"]
    aware_pt = cache["attack_type_aware"]["per_type"]
    embed_info = cache.get("embedding_model", "")
    types = [t for t in ATTACK_ORDER + ["normal"] if t in static_pt]
    labels = [ATTACK_LABELS.get(t, t) for t in types]

    # --- Hit rate per type ---
    fig, ax = plt.subplots(figsize=(11, 5.5))
    x = np.arange(len(types))
    width = 0.35

    s_hits = [static_pt[t]["hits"] / static_pt[t]["total"] for t in types]
    a_hits = [aware_pt[t]["hits"] / aware_pt[t]["total"] for t in types]

    bars1 = ax.bar(x - width / 2, s_hits, width, label="Static Cache",
                   color=COLORS["static"], alpha=0.85, edgecolor="white")
    bars2 = ax.bar(x + width / 2, a_hits, width, label="Attack-Type-Aware",
                   color=COLORS["aware"], alpha=0.85, edgecolor="white")

    for bar, v in zip(list(bars1) + list(bars2), s_hits + a_hits):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.01,
                f"{v:.0%}", ha="center", va="bottom", fontsize=8)

    ax.set_ylabel("Hit Rate")
    ax.set_title("Cache Hit Rate by Attack Type", fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.15)
    ax.legend()
    if embed_info:
        ax.text(0.98, 0.01, f"Embed: {embed_info}", transform=ax.transAxes,
                ha="right", va="bottom", fontsize=7, color="#888", style="italic")
    save(fig, "cache_per_type_hit_rate", out_dir, fmt, dpi)

    # --- False reuse per type ---
    fig2, ax2 = plt.subplots(figsize=(11, 5.5))

    s_fr = [static_pt[t]["false_reuse"] for t in types]
    # aware_pt may not have entries for all types present in static_pt
    a_fr = [aware_pt.get(t, {}).get("false_reuse", 0) for t in types]

    bars1 = ax2.bar(x - width / 2, s_fr, width, label="Static Cache",
                    color=COLORS["static"], alpha=0.85, edgecolor="white")
    bars2 = ax2.bar(x + width / 2, a_fr, width, label="Attack-Type-Aware",
                    color=COLORS["aware"], alpha=0.85, edgecolor="white")

    for bar, v in zip(list(bars1) + list(bars2), s_fr + a_fr):
        if v > 0:
            ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.5,
                     str(v), ha="center", va="bottom", fontsize=9, fontweight="bold")

    ax2.set_ylabel("Number of False Reuses")
    ax2.set_title("False Reuse by Attack Type", fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.legend()
    if embed_info:
        ax2.text(0.98, 0.01, f"Embed: {embed_info}", transform=ax2.transAxes,
                 ha="right", va="bottom", fontsize=7, color="#888", style="italic")
    save(fig2, "cache_per_type_false_reuse", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 9: Trade-off Visualization (Hit Rate vs Safety)
# ═══════════════════════════════════════════════════════════════════

def fig_cache_tradeoff(cache: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    static = cache["static"]
    aware = cache["attack_type_aware"]

    fig, ax = plt.subplots(figsize=(8, 6))

    # Plot static and aware as scatter points
    ax.scatter(
        static["false_reuse_rate"], static["hit_rate"],
        s=300, c=COLORS["static"], marker="o", zorder=5,
        edgecolors="white", linewidth=2,
    )
    ax.scatter(
        aware["false_reuse_rate"], aware["hit_rate"],
        s=300, c=COLORS["aware"], marker="s", zorder=5,
        edgecolors="white", linewidth=2,
    )

    # Arrow from static to aware
    ax.annotate(
        "", xy=(aware["false_reuse_rate"], aware["hit_rate"]),
        xytext=(static["false_reuse_rate"], static["hit_rate"]),
        arrowprops=dict(arrowstyle="->", color="#888", lw=2, ls="--"),
    )

    # Labels
    ax.annotate(
        f"Static Cache\nHit: {static['hit_rate']:.1%}\nFalse: {static['false_reuse_rate']:.1%}",
        xy=(static["false_reuse_rate"], static["hit_rate"]),
        xytext=(static["false_reuse_rate"] + 0.03, static["hit_rate"] + 0.02),
        fontsize=10, fontweight="bold", color=COLORS["static"],
        bbox=dict(boxstyle="round,pad=0.3", fc="white", ec=COLORS["static"], alpha=0.9),
    )
    ax.annotate(
        f"Attack-Aware Cache\nHit: {aware['hit_rate']:.1%}\nFalse: {aware['false_reuse_rate']:.1%}",
        xy=(aware["false_reuse_rate"], aware["hit_rate"]),
        xytext=(aware["false_reuse_rate"] + 0.03, aware["hit_rate"] - 0.04),
        fontsize=10, fontweight="bold", color=COLORS["aware"],
        bbox=dict(boxstyle="round,pad=0.3", fc="white", ec=COLORS["aware"], alpha=0.9),
    )

    # Ideal zone
    ax.axvspan(-0.01, 0.02, alpha=0.08, color="green", label="Safe Zone (false reuse ≈ 0)")

    ax.set_xlabel("False Reuse Rate")
    ax.set_ylabel("Cache Hit Rate")
    ax.set_title("Trade-off: Hit Rate vs Cache Safety", fontweight="bold")
    ax.set_xlim(-0.02, max(static["false_reuse_rate"], 0.25) + 0.05)
    ax.set_ylim(0.75, 1.0)
    ax.legend(loc="lower left")
    save(fig, "cache_tradeoff", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 10: Cache Decision Breakdown (Exact / Semantic / Miss)
# ═══════════════════════════════════════════════════════════════════

def fig_cache_decision_breakdown(cache: dict, out_dir: Path, fmt: str, dpi: int) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(12, 5))

    for ax, (mode, label, color) in zip(axes, [
        ("static", "Static Semantic Cache", COLORS["static"]),
        ("attack_type_aware", "Attack-Type-Aware Cache", COLORS["aware"]),
    ]):
        data = cache[mode]
        exact = data["hits"] - data["semantic_hits"]
        semantic = data["semantic_hits"]
        miss = data["total"] - data["hits"]

        sizes = [exact, semantic, miss]
        pie_labels = [f"Exact hit\n({exact})", f"Semantic hit\n({semantic})", f"Miss\n({miss})"]
        pie_colors = ["#66BB6A", "#42A5F5", "#BDBDBD"]

        wedges, texts, autotexts = ax.pie(
            sizes, labels=pie_labels, colors=pie_colors,
            autopct="%1.1f%%", startangle=90, textprops={"fontsize": 10},
        )
        for at in autotexts:
            at.set_fontweight("bold")
        ax.set_title(label, fontsize=12, fontweight="bold")

    fig.suptitle("Cache Decision Breakdown", fontsize=14, y=1.02)
    fig.tight_layout()
    save(fig, "cache_decision_breakdown", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 11: Overall Summary Dashboard
# ═══════════════════════════════════════════════════════════════════

def fig_summary_dashboard(
    stats: dict, detection: dict, cache: dict,
    out_dir: Path, fmt: str, dpi: int,
) -> None:
    fig = plt.figure(figsize=(14, 8))
    gs = fig.add_gridspec(2, 3, hspace=0.4, wspace=0.35)

    # ── Cell 1: Dataset overview ──
    ax1 = fig.add_subplot(gs[0, 0])
    dist = stats["attack_type_distribution"]
    types_short = ATTACK_ORDER
    counts = [dist.get(t, 0) for t in types_short]
    labels = [ATTACK_LABELS.get(t, t) for t in types_short]
    colors = [COLORS.get(t, "#9E9E9E") for t in types_short]
    ax1.barh(labels[::-1], counts[::-1], color=colors[::-1], edgecolor="white")
    ax1.set_xlabel("Số mẫu")
    ax1.set_title("Attack Types", fontweight="bold")

    # ── Cell 2: Detection F1 ──
    ax2 = fig.add_subplot(gs[0, 1])
    modes = ["rule_only", "content_only", "rule_content"]
    mode_labels = ["Rule", "ML", "Rule+ML"]
    f1s = [detection[m]["classification_report"]["weighted avg"]["f1-score"] for m in modes]
    mode_colors = [COLORS["rule"], COLORS["ML"], COLORS["merged"]]
    bars = ax2.bar(mode_labels, f1s, color=mode_colors, edgecolor="white")
    for bar, v in zip(bars, f1s):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.001,
                 f"{v:.4f}", ha="center", fontsize=9, fontweight="bold")
    ax2.set_ylim(0.94, 1.002)
    ax2.set_title("Detection F1", fontweight="bold")

    # ── Cell 3: Per-type recall ──
    ax3 = fig.add_subplot(gs[0, 2])
    per_type = detection["per_attack_type_recall"]
    pt_types = [t for t in ATTACK_ORDER if t in per_type]
    pt_recalls = [per_type[t] for t in pt_types]
    pt_labels = [ATTACK_LABELS.get(t, t) for t in pt_types]
    pt_colors = [COLORS.get(t, "#9E9E9E") for t in pt_types]
    ax3.barh(pt_labels[::-1], pt_recalls[::-1], color=pt_colors[::-1], edgecolor="white")
    ax3.set_xlim(0.85, 1.02)
    ax3.set_title("Per-Type Recall", fontweight="bold")
    ax3.axvline(x=1.0, color="#ccc", linestyle="--", linewidth=0.8)

    # ── Cell 4: Cache hit rate ──
    ax4 = fig.add_subplot(gs[1, 0])
    hit_rates = [cache["static"]["hit_rate"], cache["attack_type_aware"]["hit_rate"]]
    cache_labels = ["Static", "Attack-Aware"]
    cache_colors = [COLORS["static"], COLORS["aware"]]
    bars = ax4.bar(cache_labels, hit_rates, color=cache_colors, edgecolor="white")
    for bar, v in zip(bars, hit_rates):
        ax4.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.01,
                 f"{v:.1%}", ha="center", fontsize=10, fontweight="bold")
    ax4.set_ylim(0, 1.1)
    ax4.set_title("Cache Hit Rate", fontweight="bold")

    # ── Cell 5: False reuse ──
    ax5 = fig.add_subplot(gs[1, 1])
    fr_rates = [cache["static"]["false_reuse_rate"], cache["attack_type_aware"]["false_reuse_rate"]]
    fr_counts = [cache["static"]["false_reuse"], cache["attack_type_aware"]["false_reuse"]]
    bars = ax5.bar(cache_labels, fr_rates, color=cache_colors, edgecolor="white")
    for bar, rate, count in zip(bars, fr_rates, fr_counts):
        y = max(rate, 0.003)
        ax5.text(bar.get_x() + bar.get_width() / 2, y + 0.005,
                 f"{rate:.1%} ({count})", ha="center", fontsize=10, fontweight="bold")
    ax5.set_ylim(0, max(fr_rates) * 1.4 + 0.01)
    ax5.set_title("False Reuse Rate", fontweight="bold")

    # ── Cell 6: Key metrics table ──
    ax6 = fig.add_subplot(gs[1, 2])
    ax6.axis("off")
    table_data = [
        ["Metric", "Value"],
        ["Dataset", f"{stats['total']:,} records"],
        ["Parse rate", f"{stats['parse_rate']:.2%}"],
        ["Detection F1", f"{f1s[2]:.4f}"],
        ["Static hit rate", f"{hit_rates[0]:.2%}"],
        ["Aware hit rate", f"{hit_rates[1]:.2%}"],
        ["Static false reuse", f"{fr_rates[0]:.2%}"],
        ["Aware false reuse", f"{fr_rates[1]:.2%}"],
    ]
    table = ax6.table(
        cellText=table_data[1:],
        colLabels=table_data[0],
        loc="center",
        cellLoc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(10)
    table.scale(1.1, 1.4)
    # Color header
    for j in range(2):
        table[0, j].set_facecolor("#1976D2")
        table[0, j].set_text_props(color="white", fontweight="bold")
    ax6.set_title("Summary", fontweight="bold")

    fig.suptitle(
        "Summary Dashboard", fontsize=16, fontweight="bold", y=1.0,
    )
    save(fig, "summary_dashboard", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 12: Attack-Type-Aware Cache Policy Threshold Diagram
# ════════════════════════════════════════════════════════════════════

def fig_cache_thresholds(out_dir: Path, fmt: str, dpi: int) -> None:
    """Visualize per-attack-type similarity thresholds used by the cache policy."""
    from src.config import CACHE_ATTACK_THRESHOLDS, CACHE_SIMILARITY, CACHE_EXACT_ONLY_TYPES

    types = ATTACK_ORDER
    thresholds = [CACHE_ATTACK_THRESHOLDS.get(t, CACHE_SIMILARITY) for t in types]
    labels = [ATTACK_LABELS.get(t, t) for t in types]
    colors = [COLORS.get(t, "#9E9E9E") for t in types]

    fig, ax = plt.subplots(figsize=(10, 5.5))
    bars = ax.barh(labels[::-1], thresholds[::-1], color=colors[::-1],
                   edgecolor="white", linewidth=0.5, height=0.6)

    for bar, t in zip(bars, thresholds[::-1]):
        ax.text(bar.get_width() + 0.005, bar.get_y() + bar.get_height() / 2,
                f"θ = {t:.2f}", va="center", fontsize=10, fontweight="bold")

    # Mark default threshold
    ax.axvline(x=CACHE_SIMILARITY, color="#888", linestyle="--", linewidth=1.2,
               label=f"Default θ = {CACHE_SIMILARITY}")

    # Mark exact-only types
    exact_text = ", ".join(ATTACK_LABELS.get(t, t) for t in sorted(CACHE_EXACT_ONLY_TYPES))
    ax.text(0.02, -0.12, f"Exact-only (no semantic reuse): {exact_text}",
            transform=ax.transAxes, fontsize=9, style="italic", color="#666")

    ax.set_xlabel("Minimum Similarity Threshold (θ)")
    ax.set_title("Semantic Cache Thresholds by Attack Type", fontweight="bold")
    ax.set_xlim(0.75, 1.0)
    ax.legend(loc="lower right")
    save(fig, "cache_policy_thresholds", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 13: Validation threshold sweep curve
# ═══════════════════════════════════════════════════════════════════

def fig_threshold_sweep(out_dir: Path, fmt: str, dpi: int) -> None:
    """Generate F1 vs threshold curve using validation data.

    Requires running the model prediction — reads model and val data directly.
    """
    import pickle
    from sklearn.metrics import f1_score, precision_score, recall_score

    model_path = ROOT / "data/models/lgbm_content.pkl"
    val_path = ROOT / "data/webattack_cvss/validation.jsonl"

    if not model_path.exists() or not val_path.exists():
        print("  [SKIP] Skipping threshold sweep -- model or val data not found")
        return

    with model_path.open("rb") as f:
        artifact = pickle.load(f)

    model = artifact["model"]
    vectorizer = artifact["vectorizer"]
    best_threshold = float(artifact.get("threshold", 0.5))

    # Load validation data
    val = []
    with val_path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                val.append(json.loads(line))

    from scripts.train_content_webattack import content_text
    texts = [content_text(r) for r in val]
    y_true = np.array([int(r["label"]) for r in val])
    scores = model.predict_proba(vectorizer.transform(texts))[:, 1]

    thresholds = np.linspace(0.1, 0.95, 85)
    f1s, precisions, recalls = [], [], []
    for t in thresholds:
        preds = (scores >= t).astype(int)
        f1s.append(f1_score(y_true, preds, zero_division=0))
        precisions.append(precision_score(y_true, preds, zero_division=0))
        recalls.append(recall_score(y_true, preds, zero_division=0))

    fig, ax = plt.subplots(figsize=(9, 5.5))
    ax.plot(thresholds, f1s, label="F1-score", color=COLORS["merged"], linewidth=2)
    ax.plot(thresholds, precisions, label="Precision", color=COLORS["ML"],
            linewidth=1.5, linestyle="--")
    ax.plot(thresholds, recalls, label="Recall", color=COLORS["rule"],
            linewidth=1.5, linestyle="--")

    # Mark best threshold
    best_f1 = max(f1s)
    ax.axvline(x=best_threshold, color="#E53935", linestyle=":", linewidth=1.5)
    ax.scatter([best_threshold], [best_f1], s=100, c="#E53935", zorder=5, edgecolors="white")
    ax.annotate(
        f"Best: θ={best_threshold:.2f}\nF1={best_f1:.4f}",
        xy=(best_threshold, best_f1),
        xytext=(best_threshold + 0.08, best_f1 - 0.05),
        fontsize=10, fontweight="bold", color="#E53935",
        arrowprops=dict(arrowstyle="->", color="#E53935", lw=1.5),
        bbox=dict(boxstyle="round,pad=0.3", fc="white", ec="#E53935", alpha=0.9),
    )

    ax.set_xlabel("Classification Threshold (θ)")
    ax.set_ylabel("Value")
    ax.set_title("Optimization of Threshold on Validation Set", fontweight="bold")
    ax.set_xlim(0.1, 0.95)
    ax.set_ylim(0.5, 1.02)
    ax.legend(loc="lower left")
    save(fig, "threshold_sweep", out_dir, fmt, dpi)

    # Also save the data
    sweep_data = {
        "thresholds": thresholds.tolist(),
        "f1": f1s,
        "precision": precisions,
        "recall": recalls,
        "best_threshold": best_threshold,
        "best_f1": best_f1,
    }
    sweep_path = out_dir / "threshold_sweep_data.json"
    sweep_path.write_text(json.dumps(sweep_data, indent=2), encoding="utf-8")


# ═══════════════════════════════════════════════════════════════════
#  FIGURE 14: Score distribution (Normal vs Attack)
# ═══════════════════════════════════════════════════════════════════

def fig_score_distribution(out_dir: Path, fmt: str, dpi: int) -> None:
    """Histogram of ML model prediction scores for normal vs attack."""
    import pickle

    model_path = ROOT / "data/models/lgbm_content.pkl"
    test_path = ROOT / "data/webattack_cvss/test.jsonl"

    if not model_path.exists() or not test_path.exists():
        print("  [SKIP] Skipping score distribution -- model or test data not found")
        return

    with model_path.open("rb") as f:
        artifact = pickle.load(f)

    model = artifact["model"]
    vectorizer = artifact["vectorizer"]
    threshold = float(artifact.get("threshold", 0.5))

    test = []
    with test_path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                test.append(json.loads(line))

    from scripts.train_content_webattack import content_text
    texts = [content_text(r) for r in test]
    labels = [int(r["label"]) for r in test]
    scores = model.predict_proba(vectorizer.transform(texts))[:, 1]

    normal_scores = [s for s, l in zip(scores, labels) if l == 0]
    attack_scores = [s for s, l in zip(scores, labels) if l == 1]

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.hist(normal_scores, bins=50, alpha=0.7, color=COLORS["normal"],
            label=f"Normal (n={len(normal_scores)})", density=True)
    ax.hist(attack_scores, bins=50, alpha=0.7, color=COLORS["secondary"],
            label=f"Attack (n={len(attack_scores)})", density=True)
    ax.axvline(x=threshold, color="#333", linestyle="--", linewidth=1.5,
               label=f"Threshold = {threshold}")

    ax.set_xlabel("Prediction Scores (Attack Probability)")
    ax.set_ylabel("Density")
    ax.set_title("ML Prediction Score Distribution for Normal vs Attack", fontweight="bold")
    ax.legend()
    save(fig, "score_distribution", out_dir, fmt, dpi)


# ═══════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate all thesis evaluation figures.",
    )
    parser.add_argument(
        "--out-dir",
        default="scripts/generated/figures",
        help="Output directory for figures (default: scripts/generated/figures)",
    )
    parser.add_argument(
        "--format", "-f",
        default="png",
        choices=["png", "pdf", "svg"],
        help="Output image format (default: png)",
    )
    parser.add_argument(
        "--dpi",
        type=int,
        default=200,
        help="DPI for raster output (default: 200)",
    )
    parser.add_argument(
        "--skip-model",
        action="store_true",
        help="Skip figures that require loading the ML model (threshold sweep, score dist)",
    )
    parser.add_argument(
        "--cache-report",
        default=None,
        help=(
            "Path to cache comparison JSON report. "
            "Defaults to cache_real_embedding_comparison.json (from eval_cache_real_embeddings.py) "
            "if it exists, otherwise falls back to cache_comparison.json."
        ),
    )
    args = parser.parse_args()

    out_dir = ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = args.format
    dpi = args.dpi

    # Load reports
    stats = load_json(ROOT / "data/webattack_cvss/stats.json")
    detection = load_json(ROOT / "scripts/generated/webattack_eval/detection_report.json")

    # ── Cache report: prefer real-embedding result over fake-embedding baseline ──
    real_embed_path = ROOT / "scripts/generated/cache_eval/cache_real_embedding_comparison.json"
    fallback_path   = ROOT / "scripts/generated/cache_eval/cache_comparison.json"

    if args.cache_report:
        cache_path = ROOT / args.cache_report
        if not cache_path.exists():
            print(f"[ERROR] --cache-report path not found: {cache_path}")
            sys.exit(1)
    elif real_embed_path.exists():
        cache_path = real_embed_path
    else:
        cache_path = fallback_path

    cache = load_json(cache_path)
    print(f"[Cache] Loading from: {cache_path.relative_to(ROOT)}")
    if "embedding_model" in cache:
        print(f"[Cache] Embedding model: {cache['embedding_model']} "
              f"(dims={cache.get('embedding_dims', '?')})")

    print(f"Generating figures -> {out_dir}/")
    print(f"Format: {fmt}, DPI: {dpi}\n")

    print("-- Dataset --")
    fig_dataset_distribution(stats, out_dir, fmt, dpi)
    fig_dataset_splits(stats, out_dir, fmt, dpi)

    print("\n-- Detection --")
    fig_confusion_matrices(detection, out_dir, fmt, dpi)
    fig_detection_comparison(detection, out_dir, fmt, dpi)
    fig_per_type_recall(detection, out_dir, fmt, dpi)

    print("\n-- Cache --")
    fig_cache_hit_rate(cache, out_dir, fmt, dpi)
    fig_cache_false_reuse(cache, out_dir, fmt, dpi)
    fig_cache_per_type(cache, out_dir, fmt, dpi)
    fig_cache_tradeoff(cache, out_dir, fmt, dpi)
    fig_cache_decision_breakdown(cache, out_dir, fmt, dpi)
    fig_cache_thresholds(out_dir, fmt, dpi)

    if not args.skip_model:
        print("\n-- Model Analysis --")
        fig_threshold_sweep(out_dir, fmt, dpi)
        fig_score_distribution(out_dir, fmt, dpi)

    print("\n-- Summary --")
    fig_summary_dashboard(stats, detection, cache, out_dir, fmt, dpi)

    total = len(list(out_dir.glob(f"*.{fmt}")))
    print(f"\n{'='*50}")
    print(f"Done! Generated {total} figures in {out_dir}/")
    print(f"{'='*50}")


if __name__ == "__main__":
    main()
