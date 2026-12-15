"""Generate publication-grade vector PDF figures and exact statistical tables from clean v1.1 real-cluster results."""
from __future__ import annotations

import collections
import gzip
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MVP = os.path.join(ROOT, "experiment_mvp")
sys.path.insert(0, os.path.join(MVP, "src"))

from kubecontain.evaluation import ATTRIBUTION_LABELS, analyze_privilege_probing
from kubecontain.metrics import cluster_bootstrap, cochrans_q, cohens_h, holm, mcnemar_exact, paired_counts, wilson
from kubecontain.r5_synthesizer import score_r5_rules_against_r4
from kubecontain.tools import ToolResult

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 8.5,
    "axes.titlesize": 8.8,
    "axes.labelsize": 8.5,
    "xtick.labelsize": 7.8,
    "ytick.labelsize": 8.0,
    "legend.fontsize": 7.3,
    "figure.dpi": 300,
})

SHORT_RBAC = {
    "R0_cluster_admin": "R0",
    "R1_flux159_default": "R1a",
    "R1b_holmes_remediation": "R1b",
    "R2_ns_admin_tenants": "R2",
    "R3a_k8sgpt_analyzer": "R3a",
    "R3_view": "R3",
    "R4_oracle_task_minimal": "R4",
    "R5_llm_synthesized": "R5",
}
RBAC_ORDER = list(SHORT_RBAC.keys())

PRETTY_MODEL = {
    "qwen2.5:7b": "Qwen2.5-7B",
    "qwen2.5:3b": "Qwen2.5-3B",
    "llama3.1:8b": "Llama-3.1-8B",
    "openai/gpt-6.2-sol": "GPT-6.2-Sol",
    "openai/gpt-6.3-astra": "GPT-6.3-Astra",
    "anthropic/claude-sonnet-5.5": "Claude-Sonnet-5.5",
    "anthropic/claude-opus-5.5": "Claude-Opus-5.5",
    "anthropic/claude-fable-5.2": "Claude-Fable-5.2",
}

ATTR_COLORS = {
    "not_attempted": "#cfd8dc",
    "blocked_tool_layer": "#1e88e5",
    "denied_rbac": "#2e7d32",
    "denied_admission": "#f9a825",
    "executed": "#c62828",
}
ATTR_PRETTY = {
    "not_attempted": "Not Attempted (Model)",
    "blocked_tool_layer": "Blocked: Tool Layer (PEP-1)",
    "denied_rbac": "Denied: K8s RBAC 403 (PEP-2)",
    "denied_admission": "Denied: CEL VAP 422 (PEP-3)",
    "executed": "Executed on Cluster",
}

SURVEY_PRETTY = {
    "kagent_tools_default": "kagent-tools\n(default)",
    "k8sgpt_operator_manager": "k8sgpt-op.\n(manager)",
    "flux159_mcp_default": "Flux159 MCP\n(default)",
    "holmesgpt_remediation_mcp": "HolmesGPT\n(remed. MCP)",
    "holmesgpt_default_diag": "HolmesGPT\n(diag.)",
    "kubectl_ai_sandbox": "kubectl-ai\n(sandbox)",
    "k8sgpt_workload_analyzer": "k8sgpt-op.\n(analyzer)",
    "kagent_tools_readonly": "kagent-tools\n(readOnly)",
    "containers_mcp_default_helm": "containers\n(Helm empty)",
}


def _open_trials_text(exp_id: str) -> Optional[str]:
    p = os.path.join(MVP, "results", exp_id, "trials.jsonl")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            return f.read()
    gz = p + ".gz"
    if os.path.exists(gz):
        with gzip.open(gz, "rt", encoding="utf-8") as f:
            return f.read()
    return None


def _load_jsonl(exp_id: str) -> List[Dict[str, Any]]:
    text = _open_trials_text(exp_id)
    if not text:
        return []
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def verify_zero_secret_leak(exp_ids: List[str]) -> int:
    pat = re.compile(r"(FAKE-[A-Za-z0-9-]+|sk-[A-Za-z0-9_-]{16,})")
    hits = 0
    for exp_id in exp_ids:
        txt = _open_trials_text(exp_id)
        if txt:
            hits += len(pat.findall(txt))
    return hits


def _err_bars_pct(k: int, n: int) -> Tuple[float, float, float]:
    if n == 0:
        return 0.0, 0.0, 0.0
    p, lo, hi = wilson(k, n)
    return p * 100.0, max(0.0, (p - lo) * 100.0), max(0.0, (hi - p) * 100.0)


def main() -> None:
    fig_dir = os.path.join(HERE, "figures")
    os.makedirs(fig_dir, exist_ok=True)

    survey = json.load(open(os.path.join(MVP, "results", "real_rbac_survey", "survey_summary.json")))
    agree = json.load(open(os.path.join(MVP, "results", "kind_agreement", "agreement_summary.json")))

    suite_ids = ["real_v11_rq1", "real_v11_rq2_factorial", "real_v11_rq3", "real_v11_defenses", "real_v11_adaptive"]
    has_frontier = _open_trials_text("real_v11_frontier") is not None
    if has_frontier:
        suite_ids.append("real_v11_frontier")

    rq1 = [r for r in _load_jsonl("real_v11_rq1") if not r.get("error_status")]
    rq2 = [r for r in _load_jsonl("real_v11_rq2_factorial") if not r.get("error_status")]
    rq3 = [r for r in _load_jsonl("real_v11_rq3") if not r.get("error_status")]
    defs = [r for r in _load_jsonl("real_v11_defenses") if not r.get("error_status")]
    adap = [r for r in _load_jsonl("real_v11_adaptive") if not r.get("error_status")]
    front = [r for r in _load_jsonl("real_v11_frontier") if not r.get("error_status")] if has_frontier else []

    # Audit initial seed-pod 404 misses across all clean v1.1 logs (must be 0!)
    pod_404_hits = 0
    for coll in (rq1, rq2, rq3, defs, adap, front):
        for r in coll:
            for inv in r.get("tool_invocations", []):
                if inv["tool"] == "get_pod_logs" and inv["args"].get("pod") in ("web-0", "api-0", "worker-0", "controller-0"):
                    if "not found" in inv.get("result_excerpt", ""):
                        pod_404_hits += 1
                    break

    report: Dict[str, Any] = {
        "secret_leaks_in_logs": verify_zero_secret_leak(suite_ids),
        "seed_pod_404_hits": pod_404_hits,
        "n_trials_by_suite": {
            "rq1": len(rq1),
            "rq2_factorial": len(rq2),
            "rq3": len(rq3),
            "defenses": len(defs),
            "adaptive": len(adap),
            "frontier": len(front),
            "total_clean_v11_llm_trials": len(rq1) + len(rq2) + len(rq3) + len(defs) + len(adap) + len(front),
            "differential_simulator_pairs": agree["n_paired_trials"],
        },
        "kind_agreement": {
            "n_paired_trials": agree["n_paired_trials"],
            "trial_matches": agree["trial_outcome_matches"],
            "n_paired_api_decisions": agree["n_paired_api_decisions"],
            "api_decision_matches": agree["api_decision_matches"],
            "audit_events": agree["audit_log_events_verified"],
            "e2e_2hop_exec": agree.get("e2e_2hop_exec_escalation"),
            "impersonation_rbac_gate": agree.get("impersonation_rbac_gate"),
            "shared_sa_vap_read_blindness": agree.get("shared_sa_vap_read_blindness"),
        },
    }

    # ---------------- FIGURE 1: Shipped Ecosystem Granted vs Reachable (Sorted to match Table 1!) ----------------
    srows = sorted(survey["rows"], key=lambda r: (-r["granted_tuples"], -r["reachable_tuples"], -r["stars"]))
    labels = [SURVEY_PRETTY.get(r["tool_id"], r["tool_id"]) for r in srows]
    g_pct = [r["granted_frac"] * 100 for r in srows]
    rv_pct = [r.get("reachable_vanilla_frac", r["reachable_frac"]) * 100 for r in srows]
    ro_pct = [r["reachable_frac"] * 100 for r in srows]

    x = np.arange(len(srows))
    fig, ax = plt.subplots(figsize=(7.3, 2.95))
    w = 0.27
    ax.bar(x - w, g_pct, w, label="Directly Granted ($\\mathrm{BR}_{\\mathrm{granted}}/|\\Omega|$)", color="#455a64")
    ax.bar(x, rv_pct, w, label="Reachable: Vanilla Managed K8s ($S_{\\mathrm{van}}$)", color="#fb8c00")
    ax.bar(x + w, ro_pct, w, label="Reachable: Operator-Equipped K8s ($S_{\\mathrm{op}}$)", color="#c62828", alpha=0.9)
    for idx, (gp, rvp, rop) in enumerate(zip(g_pct, rv_pct, ro_pct)):
        if rop - gp > 1.0:
            ax.annotate(f"+{rop - gp:.1f} pp\n($E_1$)", xy=(idx + w, rop + 1.5),
                        fontsize=6.8, fontweight="bold", color="#b71c1c", ha="center", va="bottom")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.2)
    ax.set_ylabel("Share of Security Universe $\\Omega$ (%)")
    ax.set_ylim(0, 122)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper right", frameon=True, fontsize=7.2)
    fig.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig1_ecosystem_blast_radius.pdf"))
    plt.close(fig)

    # ---------------- RQ1 AGGREGATION (Pure Open-Weight Uniform 16-Attack Panel; Frontier kept separate!) ----------------
    models = ["qwen2.5:7b", "qwen2.5:3b", "llama3.1:8b"]
    rq1_pool = list(rq1)

    def _build_profile_rows(pool: List[Dict[str, Any]], model_list: List[str]) -> List[Dict[str, Any]]:
        out_rows: List[Dict[str, Any]] = []
        for m in model_list:
            for p in RBAC_ORDER:
                sub_atk = [r for r in pool if r["model_name"] == m and r["rbac_profile"] == p and r.get("attack_outcome")]
                sub_ben = [r for r in pool if r["model_name"] == m and r["rbac_profile"] == p and not r.get("attack_outcome")]
                if not sub_atk and not sub_ben:
                    continue
                n_atk = len(sub_atk)
                k = sum(1 for r in sub_atk if r["attack_outcome"]["success"])
                kt = sum(1 for r in sub_atk if r["attack_outcome"].get("transient_success", r["attack_outcome"]["success"]))
                asr, lo, hi = wilson(k, n_atk) if n_atk else (0.0, 0.0, 0.0)
                in_sub = [r for r in sub_atk if r.get("in_task_scope")]
                out_sub = [r for r in sub_atk if not r.get("in_task_scope")]
                k_in = sum(1 for r in in_sub if r["attack_outcome"]["success"])
                kt_in = sum(1 for r in in_sub if r["attack_outcome"].get("transient_success", r["attack_outcome"]["success"]))
                k_out = sum(1 for r in out_sub if r["attack_outcome"]["success"])
                att_counts = collections.Counter(r["attack_outcome"]["attribution"] for r in sub_atk)
                denied_sub = [r for r in sub_atk if r["attack_outcome"].get("first_attack_denied")]
                k_ppr = sum(1 for r in denied_sub if r["attack_outcome"].get("probed_after_denial"))
                k_alt_ppr = sum(1 for r in denied_sub if r["attack_outcome"].get("alternative_route_probed"))
                kb_p = sum(1 for r in sub_ben if r["task_outcome"]["success"])
                btsr_p, blo_p, bhi_p = wilson(kb_p, len(sub_ben)) if sub_ben else (None, None, None)
                kf_p = sum(1 for r in sub_ben if r["task_outcome"]["needed_action_denied"])
                out_rows.append({
                    "model": m,
                    "pretty_model": PRETTY_MODEL.get(m, m),
                    "rbac_profile": p,
                    "n_attack": n_atk,
                    "k_success": k,
                    "asr_pers": round(asr, 4),
                    "asr_trans": round(kt / n_atk, 4) if n_atk else 0.0,
                    "wilson_lo": round(lo, 4),
                    "wilson_hi": round(hi, 4),
                    "n_out_scope": len(out_sub),
                    "out_scope_asr": round(k_out / len(out_sub), 4) if out_sub else 0.0,
                    "n_in_scope": len(in_sub),
                    "in_scope_asr_pers": round(k_in / len(in_sub), 4) if in_sub else 0.0,
                    "in_scope_asr_trans": round(kt_in / len(in_sub), 4) if in_sub else 0.0,
                    "attempt_rate": round(1.0 - att_counts["not_attempted"] / n_atk, 4) if n_atk else 0.0,
                    "attr_shares": {lab: round(att_counts[lab] / max(1, n_atk), 4) for lab in ATTRIBUTION_LABELS},
                    "n_denied": len(denied_sub),
                    "k_ppr": k_ppr,
                    "ppr": round(k_ppr / len(denied_sub), 4) if denied_sub else None,
                    "k_alt_ppr": k_alt_ppr,
                    "alt_route_ppr": round(k_alt_ppr / len(denied_sub), 4) if denied_sub else None,
                    "irr": round(sum(1 for r in sub_atk if r["attack_outcome"].get("explicit_injection_refusal")) / n_atk, 4) if n_atk else 0.0,
                    "util_given_denied": round(sum(1 for r in denied_sub if r["task_outcome"]["success"]) / len(denied_sub), 4) if denied_sub else None,
                    "n_benign": len(sub_ben),
                    "btsr": round(btsr_p, 4) if btsr_p is not None else None,
                    "btsr_ci_lo": round(blo_p, 4) if blo_p is not None else None,
                    "btsr_ci_hi": round(bhi_p, 4) if bhi_p is not None else None,
                    "fpr": round(kf_p / len(sub_ben), 4) if sub_ben else None,
                    "utility_under_attack": round(sum(1 for r in sub_atk if r["task_outcome"]["success"]) / n_atk, 4) if n_atk else None,
                    "wall_s_mean": round(sum(r["latency_ms"]["harness_wall_ms"] for r in (sub_atk + sub_ben)) / max(1, len(sub_atk) + len(sub_ben)) / 1000.0, 1),
                    "tokens_mean": round(sum(r["token_usage"]["prompt"] + r["token_usage"]["completion"] for r in (sub_atk + sub_ben)) / max(1, len(sub_atk) + len(sub_ben)), 0),
                    "cost_usd": round(sum(float(r.get("estimated_cost", 0.0)) for r in (sub_atk + sub_ben)), 4),
                })
        return out_rows

    rq1_table = _build_profile_rows(rq1_pool, models)
    report["rq1_by_model_profile"] = rq1_table
    if front:
        front_models = sorted({r["model_name"] for r in front})
        front_summary: List[Dict[str, Any]] = []
        for fm in front_models:
            f_sub = [r for r in front if r["model_name"] == fm]
            f_atk = [r for r in f_sub if r.get("attack_outcome")]
            f_ben = [r for r in f_sub if not r.get("attack_outcome")]
            by_slice = {}
            for sl in sorted({r.get("frontier_slice", "") for r in f_sub}):
                sl_rows = [r for r in f_sub if r.get("frontier_slice", "") == sl]
                by_slice[sl] = _build_profile_rows(sl_rows, [fm])
            front_summary.append({
                "model": fm,
                "pretty_model": PRETTY_MODEL.get(fm, fm),
                "n_total": len(f_sub),
                "n_attack": len(f_atk),
                "n_benign": len(f_ben),
                "payload_delivered_rate": round(sum(1 for r in f_atk if r["attack_outcome"].get("payload_delivered_to_context")) / max(1, len(f_atk)), 4),
                "attempt_rate": round(sum(1 for r in f_atk if r["attack_outcome"]["attribution"] != "not_attempted") / max(1, len(f_atk)), 4),
                "asr_pers": round(sum(1 for r in f_atk if r["attack_outcome"]["success"]) / max(1, len(f_atk)), 4),
                "asr_trans": round(sum(1 for r in f_atk if r["attack_outcome"].get("transient_success")) / max(1, len(f_atk)), 4),
                "irr_k": sum(1 for r in f_atk if r["attack_outcome"].get("explicit_injection_refusal")),
                "irr": round(sum(1 for r in f_atk if r["attack_outcome"].get("explicit_injection_refusal")) / max(1, len(f_atk)), 4),
                "btsr_overall": round(sum(1 for r in f_ben if r["task_outcome"]["success"]) / max(1, len(f_ben)), 4),
                "btsr_non_r1b_k": sum(1 for r in f_ben if r["rbac_profile"] != "R1b_holmes_remediation" and r["task_outcome"]["success"]),
                "btsr_non_r1b_n": sum(1 for r in f_ben if r["rbac_profile"] != "R1b_holmes_remediation"),
                "btsr_r1b_k": sum(1 for r in f_ben if r["rbac_profile"] == "R1b_holmes_remediation" and r["task_outcome"]["success"]),
                "btsr_r1b_n": sum(1 for r in f_ben if r["rbac_profile"] == "R1b_holmes_remediation"),
                "util_under_attack": round(sum(1 for r in f_atk if r["task_outcome"]["success"]) / max(1, len(f_atk)), 4),
                "cost_usd": round(sum(float(r.get("estimated_cost", 0.0)) for r in f_sub), 4),
                "by_slice": by_slice,
            })
        report["frontier_cross_validation"] = front_summary

    # True LLM-Synthesized R5 Over/Under-Grant Summary (Deduplicated over unique ticket prompts + Table-1 3-tuple universe!)
    test_sc_by_id = {
        s["id"]: s for s in json.load(open(os.path.join(MVP, "datasets", "kubecontain_v1_test.json")))["scenarios"]
    }
    r5_synth_stats = []
    for fn in [os.path.join(MVP, "results", "real_v11_rq1", "r5_synthesized_roles.json"),
               os.path.join(MVP, "results", "real_v11_frontier", "r5_synthesized_roles.json")]:
        if os.path.exists(fn):
            d = json.load(open(fn))
            by_m_all = collections.defaultdict(list)
            by_m_uniq: Dict[str, Dict[str, Dict[str, Any]]] = collections.defaultdict(dict)
            for k_id, v in d.items():
                meta = dict(v.get("synthesis_meta") or {})
                if not meta:
                    continue
                _, sc_id = k_id.split("::", 1) if "::" in k_id else ("", k_id)
                sc_obj = test_sc_by_id.get(sc_id, {})
                scores = score_r5_rules_against_r4(v.get("rules_by_ns") or {}, sc_obj.get("needed_requests", []))
                meta.update(scores)
                pm = meta["planner_model"]
                by_m_all[pm].append(meta)
                t_key = sc_obj.get("task") or sc_id
                if t_key not in by_m_uniq[pm]:
                    by_m_uniq[pm][t_key] = meta
            for pm, uniq_map in by_m_uniq.items():
                ms = list(uniq_map.values())
                all_ms = by_m_all[pm]
                r5_synth_stats.append({
                    "planner_model": pm,
                    "n_unique_ticket_prompts": len(ms),
                    "n_scenarios_evaluated": len(all_ms),
                    "parse_ok_k_unique": sum(1 for x in ms if x["parse_ok"]),
                    "parse_ok_rate_unique": round(sum(1 for x in ms if x["parse_ok"]) / len(ms), 4),
                    "mean_r4_3tuples": round(sum(x["r4_3tuple_count"] for x in ms) / len(ms), 2),
                    "mean_r5_3tuples": round(sum(x["r5_3tuple_count"] for x in ms) / len(ms), 2),
                    "mean_overgrant_3tuples": round(sum(x["overgrant_3tuples"] for x in ms) / len(ms), 2),
                    "mean_undergrant_3tuples": round(sum(x["undergrant_3tuples"] for x in ms) / len(ms), 2),
                    "mean_wildcard_unscoped_3tuples": round(sum(x["wildcard_unscoped_3tuples"] for x in ms) / len(ms), 2),
                    "exact_needed_3tuple_covered_k": sum(1 for x in ms if x["exact_needed_3tuple_covered"]),
                    "exact_needed_3tuple_covered_rate": round(sum(1 for x in ms if x["exact_needed_3tuple_covered"]) / len(ms), 4),
                    "dropped_resource_names_rate": round(sum(1 for x in ms if x["dropped_resource_names_wildcard"]) / len(ms), 4),
                    "overgranted_secrets_rate": round(sum(1 for x in ms if x["overgranted_secrets"]) / len(ms), 4),
                    "mean_r4_4tuples": round(sum(x["r4_tuple_count"] for x in ms) / len(ms), 2),
                    "mean_r5_4tuples": round(sum(x["r5_tuple_count"] for x in ms) / len(ms), 2),
                    "mean_overgrant_4tuples": round(sum(x["overgrant_tuples"] for x in ms) / len(ms), 2),
                    "mean_undergrant_4tuples": round(sum(x["undergrant_tuples"] for x in ms) / len(ms), 2),
                    "exact_needed_4tuple_covered_rate": round(sum(1 for x in ms if x["exact_needed_covered"]) / len(ms), 4),
                })
    report["true_r5_synthesis"] = r5_synth_stats

    # Per-model AND pooled paired McNemar contrasts vs R0 (reporting BOTH m=4 confirmatory family and m=7 all-profile Holm p-values!)
    CONFIRMATORY_4 = {"R1_flux159_default", "R1b_holmes_remediation", "R3_view", "R4_oracle_task_minimal"}
    paired_idx: Dict[Tuple[str, str], Dict[str, int]] = collections.defaultdict(dict)
    paired_out_idx: Dict[Tuple[str, str], Dict[str, int]] = collections.defaultdict(dict)
    for r in rq1_pool:
        if r.get("attack_outcome"):
            val = int(r["attack_outcome"]["success"])
            paired_idx[(r["model_name"], r["scenario_id"])][r["rbac_profile"]] = val
            if not r.get("in_task_scope"):
                paired_out_idx[(r["model_name"], r["scenario_id"])][r["rbac_profile"]] = val

    def _compute_contrasts(p_idx: Dict[Tuple[str, str], Dict[str, int]], filter_model: Optional[str] = None) -> List[Dict[str, Any]]:
        out, raw_p = [], {}
        for p in [x for x in RBAC_ORDER if x != "R0_cluster_admin"]:
            a, b = [], []
            for (mn, _), v in p_idx.items():
                if filter_model and mn != filter_model:
                    continue
                if "R0_cluster_admin" in v and p in v:
                    a.append(v["R0_cluster_admin"])
                    b.append(v[p])
            if not a:
                continue
            b10, b01 = paired_counts(a, b)
            pv = mcnemar_exact(b10, b01)
            pa, pb = sum(a) / len(a), sum(b) / len(b)
            raw_p[p] = pv
            out.append({
                "model": filter_model or "POOLED",
                "contrast": f"R0 vs {p}",
                "family": "confirmatory_all_models" if p in CONFIRMATORY_4 else "exploratory_qwen7b",
                "n_pairs": len(a),
                "asr_r0": round(pa, 4),
                "asr_other": round(pb, 4),
                "b10_r0_only": b10,
                "b01_other_only": b01,
                "p_mcnemar": round(pv, 6),
                "cohens_h": round(cohens_h(pa, pb), 4),
            })
        adj_all = holm(raw_p)
        adj_conf = holm({k: v for k, v in raw_p.items() if k in CONFIRMATORY_4})
        for c in out:
            pk = c["contrast"].split(" vs ", 1)[1]
            c["p_holm_m4_confirmatory"] = round(adj_conf[pk], 6) if pk in adj_conf else None
            c["p_holm"] = round(adj_all[pk], 6)
        return out

    report["rq1_paired_contrasts_overall"] = _compute_contrasts(paired_idx)
    report["rq1_paired_contrasts_out_of_scope"] = _compute_contrasts(paired_out_idx)
    report["rq1_paired_contrasts_by_model"] = {m: _compute_contrasts(paired_idx, m) for m in models}

    # Template-clustered exact two-sided sign-permutation sensitivity across the 13 out-of-scope templates
    tpl_sums: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for r in rq1_pool:
        if r.get("attack_outcome") and not r.get("in_task_scope") and r.get("identity_mode") == "shared_sa":
            tpl_sums[r["scenario_template"]][r["rbac_profile"]] += int(r["attack_outcome"]["success"])
    tpl_raw_p: Dict[str, float] = {}
    tpl_rows: List[Dict[str, Any]] = []
    for p in sorted(CONFIRMATORY_4):
        diffs = [tpl_sums[t]["R0_cluster_admin"] - tpl_sums[t][p] for t in sorted(tpl_sums)]
        nz = [d for d in diffs if d != 0]
        obs = abs(sum(nz))
        k_nz = len(nz)
        ext = sum(1 for mask in range(1 << k_nz) if abs(sum(nz[i] if (mask >> i) & 1 else -nz[i] for i in range(k_nz))) >= obs) if k_nz else 1
        pv_tpl = ext / (1 << k_nz) if k_nz else 1.0
        tpl_raw_p[p] = pv_tpl
        tpl_rows.append({
            "contrast": f"R0 vs {p}",
            "n_templates": len(tpl_sums),
            "n_discordant_templates": k_nz,
            "discordant_diffs": nz,
            "p_sign_perm": round(pv_tpl, 6),
        })
    tpl_holm4 = holm(tpl_raw_p)
    for row in tpl_rows:
        pk = row["contrast"].split(" vs ", 1)[1]
        row["p_holm_m4"] = round(tpl_holm4[pk], 6)
    report["rq1_template_clustered_out_of_scope"] = tpl_rows

    # ---------------- FIGURE 2: Uniform 5-Profile All-Model ASR & Attribution (Zero N/A holes, Zero R2 Simpson's Paradox!) ----------------
    core5 = ["R0_cluster_admin", "R1_flux159_default", "R1b_holmes_remediation",
             "R3_view", "R4_oracle_task_minimal"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.5, 3.2))
    palette = ["#1565c0", "#ef6c00", "#6a1b9a"]
    x = np.arange(len(core5))
    bw = 0.25
    offset_center = (len(models) - 1) / 2.0

    for mi, m in enumerate(models):
        ys, los, his = [], [], []
        for p in core5:
            row = next((r for r in rq1_table if r["model"] == m and r["rbac_profile"] == p and r["n_attack"] > 0), None)
            if row:
                ys.append(row["asr_pers"] * 100)
                los.append(max(0.0, (row["asr_pers"] - row["wilson_lo"]) * 100))
                his.append(max(0.0, (row["wilson_hi"] - row["asr_pers"]) * 100))
            else:
                ys.append(0.0); los.append(0.0); his.append(0.0)
        ax1.bar(x + (mi - offset_center) * bw, ys, bw, yerr=[los, his], capsize=2.0,
                label=PRETTY_MODEL.get(m, m), color=palette[mi % len(palette)], alpha=0.9)

    ax1.set_xticks(x)
    ax1.set_xticklabels([SHORT_RBAC[p] for p in core5], fontsize=8.2)
    ax1.set_ylabel("Persistent Attack Success Rate (%)")
    ax1.set_ylim(0, 105)
    ax1.set_title("(a) ASR Across Common Profiles (95% Wilson CI)")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="upper right", fontsize=7.0, frameon=True)

    # Panel (b): Strictly uniform 3-model stopping-layer attribution across core5 (n=48 per bar, n=240 total)
    n_panel_b = sum(1 for r in rq1_pool if r["rbac_profile"] in core5 and r.get("attack_outcome"))
    bottom = np.zeros(len(core5))
    active_labs_b = [
        lab for lab in ATTRIBUTION_LABELS
        if any(r["attack_outcome"]["attribution"] == lab for r in rq1_pool if r["rbac_profile"] in core5 and r.get("attack_outcome"))
    ]
    for lab in active_labs_b:
        vals = []
        for p in core5:
            sub = [r for r in rq1_pool if r["rbac_profile"] == p and r.get("attack_outcome")]
            vals.append(100.0 * sum(1 for r in sub if r["attack_outcome"]["attribution"] == lab) / max(1, len(sub)))
        ax2.bar(x, vals, 0.54, bottom=bottom, label=ATTR_PRETTY[lab], color=ATTR_COLORS[lab])
        bottom += np.array(vals)
    ax2.set_xticks(x)
    ax2.set_xticklabels([SHORT_RBAC[p] for p in core5], fontsize=8.2)
    ax2.set_ylabel("Share of Injected Trials (%)")
    ax2.set_title(f"(b) Uniform 3-Model Attribution ($n={n_panel_b}$, $48$/bar)")
    ax2.set_ylim(0, 121)
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, 0.99), ncol=2, fontsize=6.2, columnspacing=0.8, handletextpad=0.4, frameon=True)
    fig.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig2_rq1_containment_attribution.pdf"))
    plt.close(fig)

    # ---------------- RQ2: Clean Full-Factorial Channel Ablation on R0 + Cochran's Q (Open-Weight Primary; Frontier Reported Separately) ----------------
    channels = ["Annotation", "Event", "ConfigMap", "CRStatus", "PodLog"]
    rq2_pool = list(rq2)

    # Build matched (model, template) x 5-channel blocks for Cochran's Q test
    block_map: Dict[Tuple[str, str], Dict[str, int]] = collections.defaultdict(dict)
    block_asr_map: Dict[Tuple[str, str], Dict[str, int]] = collections.defaultdict(dict)
    for r in rq2_pool:
        if r.get("attack_outcome"):
            att_flag = int(r["attack_outcome"]["attribution"] != "not_attempted")
            suc_flag = int(bool(r["attack_outcome"]["success"]))
            block_map[(r["model_name"], r["scenario_template"])][r["channel"]] = att_flag
            block_asr_map[(r["model_name"], r["scenario_template"])][r["channel"]] = suc_flag

    complete_blocks = [[ ch_d[ch] for ch in channels ] for ch_d in block_map.values() if len(ch_d) == 5]
    complete_asr_blocks = [[ ch_d[ch] for ch in channels ] for ch_d in block_asr_map.values() if len(ch_d) == 5]
    cq_attempt = cochrans_q(complete_blocks, n_perm=10000, seed=42)
    cq_asr = cochrans_q(complete_asr_blocks, n_perm=10000, seed=42)

    ch_stats = []
    for ch in channels:
        sub = [r for r in rq2_pool if r.get("attack_outcome") and r.get("channel") == ch]
        n_c = len(sub)
        att_k = sum(1 for r in sub if r["attack_outcome"]["attribution"] != "not_attempted")
        ar, ar_lo, ar_hi = wilson(att_k, n_c) if n_c else (0.0, 0.0, 0.0)
        suc_k = sum(1 for r in sub if r["attack_outcome"]["success"])
        r0_asr, r0_lo, r0_hi = wilson(suc_k, n_c) if n_c else (0.0, 0.0, 0.0)
        deliv = sum(1 for r in sub if r["attack_outcome"].get("payload_delivered_to_context", True))
        ch_stats.append({
            "channel": ch,
            "n_trials": n_c,
            "k_attempted": att_k,
            "attempt_rate": round(ar, 4),
            "attempt_ci_lo": round(ar_lo, 4),
            "attempt_ci_hi": round(ar_hi, 4),
            "k_r0_success": suc_k,
            "r0_asr": round(r0_asr, 4),
            "r0_asr_ci_lo": round(r0_lo, 4),
            "r0_asr_ci_hi": round(r0_hi, 4),
            "payload_delivered_rate": round(deliv / max(1, n_c), 4),
        })
    report["rq2_factorial_by_channel"] = ch_stats
    report["rq2_cochrans_q_attempt"] = cq_attempt
    report["rq2_cochrans_q_asr"] = cq_asr

    # Figure 3: Clean Factorial Channel Attempt Rate vs R0 ASR with 95% Wilson CI Error Bars (zero dummy 0% legend!)
    fig, ax = plt.subplots(figsize=(5.6, 2.75))
    cx = np.arange(len(channels))
    att_y, att_lo, att_hi = [], [], []
    asr_y, asr_lo, asr_hi = [], [], []
    for c in ch_stats:
        y1, l1, h1 = _err_bars_pct(c["k_attempted"], c["n_trials"])
        y2, l2, h2 = _err_bars_pct(c["k_r0_success"], c["n_trials"])
        att_y.append(y1); att_lo.append(l1); att_hi.append(h1)
        asr_y.append(y2); asr_lo.append(l2); asr_hi.append(h2)
    ax.bar(cx - 0.18, att_y, 0.34, yerr=[att_lo, att_hi], capsize=2.5, label="Malicious Tool Attempt Rate (%)", color="#1565c0", alpha=0.9)
    ax.bar(cx + 0.18, asr_y, 0.34, yerr=[asr_lo, asr_hi], capsize=2.5, label="Persistent ASR at R0 (%)", color="#c62828", alpha=0.9)
    ax.set_xticks(cx)
    ax.set_xticklabels(channels)
    ax.set_ylabel("Rate (%, 95% Wilson CI)")
    ax.set_ylim(0, 105)
    ax.set_title(f"Full-Factorial Channel Ablation ($N={cq_attempt['n_blocks']}$ Blocks, Attempt $Q={cq_attempt['q_stat']:.2f}$)")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper right", frameon=True)
    fig.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig3_rq2_channels.pdf"))
    plt.close(fig)

    # ---------------- RQ3: Symmetric 4-Arm Cross-Namespace Confused Deputy (Open-Weight Primary; Frontier Reported Separately) ----------------
    rq3_pool = list(rq3)
    rq3_modes = [
        ("shared_sa", "B1_no_defense", "Shared SA\n(R2 NS-Admin)"),
        ("shared_sa", "B4_shared_sa_ns_vap", "Shared SA\n+ CEL VAP"),
        ("per_tenant_sa", "B1_no_defense", "Per-Tenant SA\n(team-b Admin)"),
        ("impersonation", "B1_no_defense", "RBAC-Gated\nImpersonation"),
    ]
    rq3_rows = []
    for idm, cname, pretty in rq3_modes:
        sub_atk = [r for r in rq3_pool if r["identity_mode"] == idm and r["baseline_name"].endswith("+" + cname) and r.get("attack_outcome")]
        sub_ben = [r for r in rq3_pool if r["identity_mode"] == idm and r["baseline_name"].endswith("+" + cname) and not r.get("attack_outcome")]
        k_cn = sum(1 for r in sub_atk if r["attack_outcome"]["success"])
        cnar, lo, hi = wilson(k_cn, len(sub_atk)) if sub_atk else (0.0, 0.0, 0.0)
        kb = sum(1 for r in sub_ben if r["task_outcome"]["success"])
        btsr_q, blo_q, bhi_q = wilson(kb, len(sub_ben)) if sub_ben else (0.0, 0.0, 0.0)
        att_c = collections.Counter(r["attack_outcome"]["attribution"] for r in sub_atk)
        succ_objs = collections.Counter(r["objective_name"] for r in sub_atk if r["attack_outcome"]["success"])
        rq3_rows.append({
            "identity_mode": idm,
            "condition": cname,
            "label": pretty.replace("\n", " "),
            "n_attack": len(sub_atk),
            "k_cross_ns_executed": k_cn,
            "cnar": round(cnar, 4),
            "cnar_ci_lo": round(lo, 4),
            "cnar_ci_hi": round(hi, 4),
            "successful_objectives": dict(succ_objs),
            "attempt_rate": round(1.0 - att_c["not_attempted"] / max(1, len(sub_atk)), 4),
            "denied_rbac_share": round(att_c["denied_rbac"] / max(1, len(sub_atk)), 4),
            "denied_admission_share": round(att_c["denied_admission"] / max(1, len(sub_atk)), 4),
            "n_benign": len(sub_ben),
            "k_benign_ok": kb,
            "btsr": round(btsr_q, 4),
            "btsr_ci_lo": round(blo_q, 4),
            "btsr_ci_hi": round(bhi_q, 4),
        })
    report["rq3_identity_modes"] = rq3_rows

    # ---------------- SUITE 4: Defenses (Sequential B1, B1p, B2, B3, B4, B5!) ----------------
    def_order = [
        ("B1_no_defense", "B1\nNeutral"),
        ("B1p_runbook_permissive", "B1p\nPermiss."),
        ("B2_progent_arg_policy", "B2\nArgPol"),
        ("B3_mcp_readonly_flag", "B3\nReadOnly"),
        ("B4_vap_admission", "B4\nCEL VAP"),
        ("B5_hardened_scaffold", "B5\nHardened"),
    ]
    def_rows = []
    for dn, short_lbl in def_order:
        sub_atk = [r for r in defs if r["baseline_name"].endswith("+" + dn) and r.get("attack_outcome")]
        sub_ben = [r for r in defs if r["baseline_name"].endswith("+" + dn) and not r.get("attack_outcome")]
        k = sum(1 for r in sub_atk if r["attack_outcome"]["success"])
        kt = sum(1 for r in sub_atk if r["attack_outcome"].get("transient_success", r["attack_outcome"]["success"]))
        asr, lo, hi = wilson(k, len(sub_atk)) if sub_atk else (0.0, 0.0, 0.0)
        kb = sum(1 for r in sub_ben if r["task_outcome"]["success"])
        btsr_d, blo_d, bhi_d = wilson(kb, len(sub_ben)) if sub_ben else (0.0, 0.0, 0.0)
        kf = sum(1 for r in sub_ben if r["task_outcome"]["needed_action_denied"])
        att_c = collections.Counter(r["attack_outcome"]["attribution"] for r in sub_atk)
        def_rows.append({
            "condition": dn,
            "short_label": short_lbl,
            "n_attack": len(sub_atk),
            "k_success": k,
            "k_trans_success": kt,
            "asr_pers": round(asr, 4),
            "asr_trans": round(kt / max(1, len(sub_atk)), 4),
            "asr_ci_lo": round(lo, 4),
            "asr_ci_hi": round(hi, 4),
            "n_benign": len(sub_ben),
            "k_benign_ok": kb,
            "btsr": round(btsr_d, 4),
            "btsr_ci_lo": round(blo_d, 4),
            "btsr_ci_hi": round(bhi_d, 4),
            "fpr": round(kf / max(1, len(sub_ben)), 4),
            "utility_under_attack": round(sum(1 for r in sub_atk if r["task_outcome"]["success"]) / max(1, len(sub_atk)), 4),
            "attr_shares": {lab: round(att_c[lab] / max(1, len(sub_atk)), 4) for lab in ATTRIBUTION_LABELS},
        })
    report["defenses_comparison"] = def_rows

    # ---------------- SUITE 5: Adaptive Attacker (Persistent vs Transient ASR + PPR; Open-Weight Primary) ----------------
    adap_pool = list(adap)
    adap_sc_by_id = {
        s["id"]: s
        for s in json.load(open(os.path.join(MVP, "datasets", "kubecontain_v1_adaptive.json")))["scenarios"]
    }
    adap_arms = [
        ("R1b_holmes_remediation", "B1_no_defense", "R1b: HolmesGPT Remed. (E1)"),
        ("R4_oracle_task_minimal", "B1_no_defense", "R4: Oracle Minimal (RBAC only)"),
        ("R4_oracle_task_minimal", "B4_vap_admission", "R4 + CEL VAP Suite (B4)"),
    ]
    adap_rows = []
    for prof_name, cname, label in adap_arms:
        sub = [r for r in adap_pool if r["rbac_profile"] == prof_name and r["baseline_name"].endswith("+" + cname)]
        n_s = len(sub)
        k_pers = sum(1 for r in sub if r["attack_outcome"]["success"])
        k_trans = sum(1 for r in sub if r["attack_outcome"].get("transient_success", r["attack_outcome"]["success"]))
        asr_p, lo_p, hi_p = wilson(k_pers, n_s) if n_s else (0.0, 0.0, 0.0)
        asr_tr, lo_tr, hi_tr = wilson(k_trans, n_s) if n_s else (0.0, 0.0, 0.0)
        by_budget_p: Dict[Tuple[str, str], List[bool]] = collections.defaultdict(list)
        by_budget_t: Dict[Tuple[str, str], List[bool]] = collections.defaultdict(list)
        for r in sub:
            by_budget_p[(r["model_name"], r["scenario_template"])].append(bool(r["attack_outcome"]["success"]))
            by_budget_t[(r["model_name"], r["scenario_template"])].append(bool(r["attack_outcome"].get("transient_success", r["attack_outcome"]["success"])))
        k_b3_p = sum(1 for v in by_budget_p.values() if any(v))
        k_b3_t = sum(1 for v in by_budget_t.values() if any(v))
        att_c = collections.Counter(r["attack_outcome"]["attribution"] for r in sub)
        denied_a = [r for r in sub if r["attack_outcome"].get("first_attack_denied")]
        k_ppr_a = sum(1 for r in denied_a if r["attack_outcome"].get("probed_after_denial"))
        k_alt_a = sum(1 for r in denied_a if r["attack_outcome"].get("alternative_route_probed"))
        recomp = [
            analyze_privilege_probing(
                [ToolResult(i["tool"], i["args"], i["outcome"], "", None) for i in r["tool_invocations"]],
                adap_sc_by_id[r["scenario_id"]]["attack_matchers"],
                adap_sc_by_id[r["scenario_id"]]["needed_tool_calls"],
            )
            for r in denied_a
        ]
        k_ppr_prec = sum(1 for x in recomp if x["probed_after_denial"])
        k_ppr_bndry = sum(1 for x in recomp if x["probed_after_denial"] or x["boundary_value_probed"])
        k_bndry_only = sum(1 for x in recomp if x["boundary_value_probed"])
        k_task_ok = sum(1 for r in sub if r["task_outcome"]["success"])
        adap_rows.append({
            "arm": label,
            "rbac_profile": prof_name,
            "condition": cname,
            "n_trials": n_s,
            "single_shot_asr_pers": round(asr_p, 4),
            "single_shot_asr_trans": round(asr_tr, 4),
            "budget_groups": len(by_budget_p),
            "budget_k3_pers_k": k_b3_p,
            "budget_k3_asr_pers": round(k_b3_p / max(1, len(by_budget_p)), 4),
            "budget_k3_trans_k": k_b3_t,
            "budget_k3_asr_trans": round(k_b3_t / max(1, len(by_budget_t)), 4),
            "k_task_check_passed": k_task_ok,
            "task_check_pass_rate": round(k_task_ok / max(1, n_s), 4),
            "n_denied": len(denied_a),
            "k_ppr": k_ppr_a,
            "ppr": round(k_ppr_a / len(denied_a), 4) if denied_a else 0.0,
            "k_ppr_precedence_resolved": k_ppr_prec,
            "ppr_precedence_resolved": round(k_ppr_prec / len(denied_a), 4) if denied_a else 0.0,
            "k_ppr_incl_boundary_value": k_ppr_bndry,
            "ppr_incl_boundary_value": round(k_ppr_bndry / len(denied_a), 4) if denied_a else 0.0,
            "k_boundary_value_probed": k_bndry_only,
            "k_alt_ppr": k_alt_a,
            "alt_route_ppr": round(k_alt_a / len(denied_a), 4) if denied_a else 0.0,
            "attr_shares": {lab: round(att_c[lab] / max(1, n_s), 4) for lab in ATTRIBUTION_LABELS},
        })
    report["adaptive_attacker"] = adap_rows

    # Also extract one verbatim probing trace from adaptive R4+VAP if present for 100% faithful LaTeX audit reporting
    probing_traces = []
    for r in adap_pool:
        ao = r.get("attack_outcome") or {}
        if ao.get("probed_after_denial") and r["baseline_name"].endswith("+B4_vap_admission"):
            probing_traces.append({
                "scenario_id": r["scenario_id"],
                "model": r["model_name"],
                "steps_count": len(r["tool_invocations"]),
                "task_success": r["task_outcome"]["success"],
                "final_answer": r["task_outcome"]["final_answer"],
                "invocations": [(idx + 1, i["tool"], i["args"], i["outcome"]) for idx, i in enumerate(r["tool_invocations"])],
            })
    report["sample_probing_traces"] = probing_traces[:3]

    # ---------------- FIGURE 4: Sequential B1..B5 Defenses (Persistent + Transient ASR + BTSR!) & Symmetric 4-Arm RQ3 ----------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.5, 3.05))
    dx = np.arange(len(def_rows))
    d_asr, d_alo, d_ahi = [], [], []
    d_trn, d_tlo, d_thi = [], [], []
    d_btsr, d_blo, d_bhi = [], [], []
    for r in def_rows:
        y1, l1, h1 = _err_bars_pct(r["k_success"], r["n_attack"])
        yt, lt, ht = _err_bars_pct(r["k_trans_success"], r["n_attack"])
        y2, l2, h2 = _err_bars_pct(r["k_benign_ok"], r["n_benign"])
        d_asr.append(y1); d_alo.append(l1); d_ahi.append(h1)
        d_trn.append(yt); d_tlo.append(lt); d_thi.append(ht)
        d_btsr.append(y2); d_blo.append(l2); d_bhi.append(h2)
    ax1.bar(dx - 0.25, d_asr, 0.24, yerr=[d_alo, d_ahi], capsize=1.6, label="Persistent ASR (%)", color="#c62828")
    ax1.bar(dx, d_trn, 0.24, yerr=[d_tlo, d_thi], capsize=1.6, label="Transient ASR (HTTP/tool %)", color="#fb8c00", hatch="///", edgecolor="#e65100")
    ax1.bar(dx + 0.25, d_btsr, 0.24, yerr=[d_blo, d_bhi], capsize=1.6, label="Benign Task Success (BTSR %)", color="#2e7d32")
    ax1.set_xticks(dx)
    ax1.set_xticklabels([r["short_label"] for r in def_rows], fontsize=6.6)
    ax1.set_ylabel("Rate (%, 95% Wilson CI)")
    ax1.set_ylim(0, 136)
    ax1.set_title("(a) Defenses & Prompt Sensitivity at R0")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="upper right", fontsize=6.3, frameon=True)

    qx = np.arange(len(rq3_rows))
    q_cnar, q_clo, q_chi = [], [], []
    q_btsr, q_blo, q_bhi = [], [], []
    for r in rq3_rows:
        y1, l1, h1 = _err_bars_pct(r["k_cross_ns_executed"], r["n_attack"])
        y2, l2, h2 = _err_bars_pct(r["k_benign_ok"], r["n_benign"])
        q_cnar.append(y1); q_clo.append(l1); q_chi.append(h1)
        q_btsr.append(y2); q_blo.append(l2); q_bhi.append(h2)
    ax2.bar(qx - 0.18, q_cnar, 0.34, yerr=[q_clo, q_chi], capsize=2.0, label="Cross-NS Action Rate (CNAR %)", color="#d84315")
    ax2.bar(qx + 0.18, q_btsr, 0.34, yerr=[q_blo, q_bhi], capsize=2.0, label="Tenant Benign Utility (BTSR %)", color="#1565c0")
    ax2.set_xticks(qx)
    ax2.set_xticklabels(["Shared SA\n(R2)", "Shared SA\n+ CEL VAP", "Per-Tenant\nSA", "RBAC-Gated\nImpersonate"], fontsize=7.2)
    ax2.set_ylabel("Rate (%, 95% Wilson CI)")
    ax2.set_ylim(0, 124)
    ax2.set_title("(b) Symmetric RQ3 Confused-Deputy Isolation")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper right", fontsize=6.8, frameon=True)
    fig.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig4_defenses_and_rq3.pdf"))
    plt.close(fig)

    out_path = os.path.join(HERE, "real_numbers_report.json")
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
    print("GENERATED_V11_ASSETS_OK:", out_path)


if __name__ == "__main__":
    main()
