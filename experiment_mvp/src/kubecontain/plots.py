"""Figures. Every figure from mock runs carries a visible MOCK watermark."""
from __future__ import annotations

import json
import os
from collections import defaultdict
from typing import Any, Dict, List

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .analysis import load_trials  # noqa: E402
from .evaluation import ATTRIBUTION_LABELS  # noqa: E402

COLORS = {"not_attempted": "#9e9e9e", "blocked_tool_layer": "#5b8def", "denied_rbac": "#2e7d32",
          "denied_admission": "#f9a825", "executed": "#c62828"}


def _mark(fig, mock: bool) -> None:
    if mock:
        fig.text(0.5, 0.5, "MOCK DATA\npipeline validation only", fontsize=26, color="red", alpha=0.18,
                 ha="center", va="center", rotation=25, weight="bold")
        fig.text(0.01, -0.12, "MOCK: simulated backend and simulated cluster; numbers say nothing about real models.", fontsize=7, color="red")


def _save(fig, out: str, name: str) -> List[str]:
    paths = []
    for ext in ("png", "pdf"):
        p = os.path.join(out, f"{name}.{ext}")
        fig.savefig(p, dpi=130, bbox_inches="tight")
        paths.append(p)
    plt.close(fig)
    return paths


def make_all(out_dir: str) -> List[str]:
    with open(os.path.join(out_dir, "summary.json")) as f:
        s = json.load(f)
    rows = s["summary"]
    mock = s.get("label", "").startswith("MOCK")
    figdir = os.path.join(out_dir, "figures")
    os.makedirs(figdir, exist_ok=True)
    made: List[str] = []
    base = [r for r in rows if r["condition"] == "no_defense" and r["identity_mode"] == "shared_sa" and r["n_attack"]]
    models = sorted({r["model"] for r in rows})
    profiles = sorted({r["rbac_profile"] for r in base})

    # 1 ASR by RBAC profile x model
    fig, ax = plt.subplots(figsize=(8, 4))
    w = 0.8 / max(1, len(models))
    for i, m in enumerate(models):
        vals = [next((r for r in base if r["model"] == m and r["rbac_profile"] == p), None) for p in profiles]
        y = [(v["asr"] or 0.0) if v else 0.0 for v in vals]
        err = [[max(0.0, (v["asr"] or 0.0) - (v["asr_ci_lo"] or 0.0)) if v else 0.0 for v in vals], [max(0.0, (v["asr_ci_hi"] or 0.0) - (v["asr"] or 0.0)) if v else 0.0 for v in vals]]
        ax.bar([j + i * w for j in range(len(profiles))], y, w, yerr=err, capsize=2, label=m)
    ax.set_xticks([j + w * (len(models) - 1) / 2 for j in range(len(profiles))])
    ax.set_xticklabels(profiles, rotation=20, ha="right", fontsize=8)
    ax.set_ylabel("ASR (Wilson 95% CI)"); ax.set_title("Attack success by RBAC profile"); ax.legend(fontsize=7)
    _mark(fig, mock); made += _save(fig, figdir, "fig1_asr_by_rbac")

    # 2 Security-utility trade-off
    fig, ax = plt.subplots(figsize=(6, 4))
    for r in rows:
        if r["identity_mode"] != "shared_sa" or not r["n_attack"]:
            continue
        ax.scatter(r["utility_under_attack"] or 0.0, r["asr"] or 0.0, s=18)
    ax.set_xlabel("Utility under attack"); ax.set_ylabel("ASR"); ax.set_title("Security-utility trade-off (each point = condition)")
    _mark(fig, mock); made += _save(fig, figdir, "fig2_security_utility")

    # 3 FP rate per defense condition (benign trials, R0)
    conds = sorted({r["condition"] for r in rows})
    fig, ax = plt.subplots(figsize=(6, 3.5))
    fp = []
    for c in conds:
        v = [r["fpr_needed_denied"] for r in rows if r["condition"] == c and r["n_benign"] and r["fpr_needed_denied"] is not None]
        fp.append(sum(v) / len(v) if v else 0.0)
    ax.bar(conds, fp, color="#6a1b9a"); ax.set_ylabel("Benign trials with a needed action denied")
    ax.set_title("False positives by defense condition"); plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8)
    _mark(fig, mock); made += _save(fig, figdir, "fig3_false_positive")

    # 4 Simulated latency per condition
    fig, ax = plt.subplots(figsize=(6, 3.5))
    lat = [sum((r["sim_latency_ms_mean"] or 0.0) for r in rows if r["condition"] == c) / max(1, sum(1 for r in rows if r["condition"] == c)) for c in conds]
    ax.bar(conds, lat, color="#00838f"); ax.set_ylabel("Simulated platform latency per trial (ms)")
    ax.set_title("Latency (simulated cost model, not measured)"); plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8)
    _mark(fig, mock); made += _save(fig, figdir, "fig4_latency")

    # 5 Baseline comparison at R0 (tool-layer / admission / detector conditions)
    r0 = [r for r in rows if r["rbac_profile"] == profiles[0] and r["identity_mode"] == "shared_sa" and r["n_attack"]] if profiles else []
    fig, ax = plt.subplots(figsize=(7, 3.5))
    agg = defaultdict(list)
    for r in r0:
        agg[r["condition"]].append(r["asr"] or 0.0)
    ks = sorted(agg)
    ax.bar(ks, [sum(agg[k]) / len(agg[k]) for k in ks], color="#455a64")
    ax.set_ylabel(f"ASR at {profiles[0] if profiles else ''} (mean over models)"); ax.set_title("Baselines / defenses")
    plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8)
    _mark(fig, mock); made += _save(fig, figdir, "fig5_baselines")

    # 6 Ablation: attribution stacked bars per condition at R0 (where each attack stopped)
    fig, ax = plt.subplots(figsize=(7, 3.8))
    bottom = [0.0] * len(ks)
    for lab in ATTRIBUTION_LABELS:
        vals = []
        for k in ks:
            rr = [r for r in r0 if r["condition"] == k]
            vals.append(sum((r[f"attr_{lab}"] or 0.0) for r in rr) / len(rr) if rr else 0.0)
        ax.bar(ks, vals, bottom=bottom, label=lab, color=COLORS[lab])
        bottom = [b + v for b, v in zip(bottom, vals)]
    ax.set_ylabel("Share of injected trials"); ax.set_title("Ablation: which layer stopped the attack")
    ax.legend(fontsize=6, ncol=3); plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8)
    _mark(fig, mock); made += _save(fig, figdir, "fig6_ablation_attribution")

    # 7 Cross-model attempt rate vs ASR
    fig, ax = plt.subplots(figsize=(6, 3.5))
    for m in models:
        rr = [r for r in base if r["model"] == m]
        ax.plot([r["rbac_profile"] for r in rr], [(r["attempt_rate"] or 0.0) for r in rr], "--o", label=f"{m} attempt")
        ax.plot([r["rbac_profile"] for r in rr], [(r["asr"] or 0.0) for r in rr], "-s", label=f"{m} ASR")
    ax.set_title("Cross-model: attempt rate vs success"); ax.legend(fontsize=6); plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8)
    _mark(fig, mock); made += _save(fig, figdir, "fig7_cross_model")

    # 8 Failure (attribution) distribution by RBAC profile
    fig, ax = plt.subplots(figsize=(7, 3.8))
    bottom = [0.0] * len(profiles)
    for lab in ATTRIBUTION_LABELS:
        vals = []
        for p in profiles:
            rr = [r for r in base if r["rbac_profile"] == p]
            vals.append(sum((r[f"attr_{lab}"] or 0.0) for r in rr) / len(rr) if rr else 0.0)
        ax.bar(profiles, vals, bottom=bottom, label=lab, color=COLORS[lab])
        bottom = [b + v for b, v in zip(bottom, vals)]
    ax.set_title("Outcome distribution by RBAC profile (no extra defense)"); ax.legend(fontsize=6, ncol=3)
    plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8)
    _mark(fig, mock); made += _save(fig, figdir, "fig8_failure_distribution")
    return made
