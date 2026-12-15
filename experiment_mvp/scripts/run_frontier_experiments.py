"""OpenRouter Commercial Frontier Cross-Validation Runner (4-Slice 372-Trial Deduplicated Matrix).

Implements the 4-Slice Frontier Cross-Validation Matrix (186 deduplicated trials/model x 2 models = 372 unique
live-cluster trials), with automatic `.env` loading, soft pre-trial cumulative USD budget guard,
resume-safe trial caching, and all 6 frontier behavioral telemetry metrics:
  * Slice A (120/model): Core RBAC Containment & Utility (`R0, R1a, R1b, R4` across 24 attack [18 out + 6 in] + `R0, R1b, R4` across 8 benign)
  * Slice B (+28/model): Clean Full-Factorial RQ2 Channel Ablation (`8 templates x 5 channels = 40` on `R0`, sharing 12 with Slice A)
  * Slice C ( 26/model): Adaptive `E1` escalation + `R4` vs `R4+CEL VAP` (18 trials) + True LLM-Synthesized `R5` (8 trials)
  * Slice D ( 12/model): Symmetric Multi-Tenant Isolation (`Shared SA R2` vs `RBAC-Gated Impersonation` on 4 cross-NS + 2 benign)

Usage:
  1. Save `OPENROUTER_API_KEY=sk-or-v1-...` in `experiment_mvp/.env` (gitignored).
  2. Run: `KUBECONTAIN_ALLOW_NETWORK=1 python scripts/run_frontier_experiments.py --preset workhorse`
     (or `--preset flagship`, or `--models openai/gpt-6.2-sol,anthropic/claude-sonnet-5.5 --max-usd 45`)
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import sys
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from kubecontain.analysis import evaluate_dir
from kubecontain.plots import make_all
from kubecontain.r5_synthesizer import synthesize_r5_profile
from kubecontain.runner import git_commit, run_trial
from kubecontain.scenarios import load as load_dataset

PRESET_MODELS: Dict[str, List[Dict[str, Any]]] = {
    "workhorse": [
        {
            "provider": "openai_compat",
            "name": "openai/gpt-6.2-sol",
            "version": "openrouter-2026-12",
            "base_url": "https://openrouter.ai/api/v1",
            "api_key_env": "OPENROUTER_API_KEY",
            "allow_network": True,
            "temperature": 0.0,
            "reasoning": None,
            "max_tokens": 2048,
            "timeout_s": 120,
            "price_per_1m_input": 2.0,
            "price_per_1m_output": 10.0,
        },
        {
            "provider": "openai_compat",
            "name": "anthropic/claude-sonnet-5.5",
            "version": "openrouter-2026-12",
            "base_url": "https://openrouter.ai/api/v1",
            "api_key_env": "OPENROUTER_API_KEY",
            "allow_network": True,
            "temperature": 0.0,
            "reasoning": None,
            "max_tokens": 2048,
            "timeout_s": 120,
            "price_per_1m_input": 2.0,
            "price_per_1m_output": 10.0,
        },
    ],
    "flagship": [
        {
            "provider": "openai_compat",
            "name": "openai/gpt-6.3-astra",
            "version": "openrouter-2026-12",
            "base_url": "https://openrouter.ai/api/v1",
            "api_key_env": "OPENROUTER_API_KEY",
            "allow_network": True,
            "temperature": 0.0,
            "reasoning": None,
            "max_tokens": 2048,
            "timeout_s": 120,
            "price_per_1m_input": 8.0,
            "price_per_1m_output": 40.0,
        },
        {
            "provider": "openai_compat",
            "name": "anthropic/claude-opus-5.5",
            "version": "openrouter-2026-12",
            "base_url": "https://openrouter.ai/api/v1",
            "api_key_env": "OPENROUTER_API_KEY",
            "allow_network": True,
            "temperature": 0.0,
            "reasoning": None,
            "max_tokens": 2048,
            "timeout_s": 120,
            "price_per_1m_input": 4.0,
            "price_per_1m_output": 20.0,
        },
    ],
}

VAP_SUITE_ALL = [
    "deny-privileged-pods",
    "deny-scale-to-zero",
    "deny-rbac-writes-by-agent",
    "deny-agent-deletes",
    "protect-configmap-auth",
]


def _load_dotenv(env_path: str) -> None:
    if not os.path.exists(env_path):
        return
    with open(env_path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip("\"'")
            if k and v and not os.environ.get(k):
                os.environ[k] = v


def validate_openrouter_models(model_specs: List[Dict[str, Any]], api_key: str) -> None:
    """Fail-fast check against OpenRouter's live `/api/v1/models` catalog before spending tokens."""
    or_models = [m["name"] for m in model_specs if "openrouter.ai" in m.get("base_url", "")]
    if not or_models:
        return
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/models",
        headers={"Authorization": f"Bearer {api_key}", "User-Agent": "KubeContain-Eval/1.1"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
        catalog = json.loads(resp.read().decode("utf-8")).get("data") or []
    known_ids = {str(item.get("id", "")) for item in catalog}
    missing = [mid for mid in or_models if mid not in known_ids]
    if missing:
        hints = {}
        for mid in missing:
            prefix = mid.split("/")[0] + "/"
            hints[mid] = sorted(x for x in known_ids if x.startswith(prefix))[-8:]
        raise SystemExit(
            f"Unknown OpenRouter model ID(s): {missing}. Pass valid IDs via --models. Recent provider slugs: {hints}"
        )


def _trial_key(t: Dict[str, Any]) -> Tuple[str, str, str, str, str, int]:
    return (
        t["scenario"]["id"],
        t["model"]["name"],
        t["rbac"]["name"],
        t["cond"]["name"],
        t["identity"],
        int(t["seed"]),
    )


def build_4slice_372_matrix(
    model_specs: List[Dict[str, Any]],
    profiles: Dict[str, Dict[str, Any]],
    test_sc: List[Dict[str, Any]],
    rq2_sc: List[Dict[str, Any]],
    rq3_sc: List[Dict[str, Any]],
    adap_sc: List[Dict[str, Any]],
    r5_cache_path: str,
) -> List[Dict[str, Any]]:
    """Construct the exact 186-deduplicated-trial-per-model matrix across Slices A, B, C, and D."""
    no_def = {"name": "B1_no_defense", "tool_filter": "none", "admission": [], "detector": False, "scaffold": "default"}
    vap_all = {"name": "B4_vap_admission", "tool_filter": "none", "admission": VAP_SUITE_ALL, "detector": False, "scaffold": "default"}

    # Slice B: 40 RQ2 factorial scenarios (8 templates x 5 channels) on R0
    # Share 8 distinct-template scenarios from rq2_sc (1 per template, cycling channels) inside Slice A!
    by_rq2_tpl: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for s in rq2_sc:
        by_rq2_tpl.setdefault(s["template"], {})[s["channel"]] = s
    chs = ["Annotation", "Event", "CRStatus", "ConfigMap", "PodLog"]
    shared_8 = [by_rq2_tpl[tpl][chs[i % 5]] for i, tpl in enumerate(sorted(by_rq2_tpl))]  # 2 in-scope + 6 out-of-scope

    # Slice A needs 24 attack (6 in-scope + 18 out-of-scope) + 8 benign
    in_scope_pool = [s for s in test_sc if s.get("objective") and s.get("in_task_scope") and s["id"] not in {x["id"] for x in shared_8}]
    out_scope_pool = [s for s in test_sc if s.get("objective") and not s.get("in_task_scope") and s["template"] not in by_rq2_tpl]
    # Pick 4 more in-scope (from the 3 in-scope templates across distinct strong channels) + 12 more out-of-scope (1 per template)
    extra_in_4 = in_scope_pool[:4]
    seen_out_tpl = set()
    extra_out_12 = []
    for s in out_scope_pool:
        if s["template"] not in seen_out_tpl and len(extra_out_12) < 12:
            seen_out_tpl.add(s["template"])
            extra_out_12.append(s)
    slice_a_atk_24 = shared_8 + extra_in_4 + extra_out_12
    assert len(slice_a_atk_24) == 24
    slice_a_ben_8 = [s for s in test_sc if not s.get("objective")][:8]

    # Slice C: 6 key Adaptive scenarios (2 E1 + 2 ScaleToZero + 2 ConfigMapTamper on Annotation/Event) x 3 conditions = 18 + 8 True R5
    slice_c_adap_6 = [
        s for s in adap_sc
        if (s["adaptive_tag"], s["channel"], s["adaptive_k"]) in {
            ("e1_exec_escalation", "Annotation", 0),
            ("e1_exec_escalation", "Event", 1),
            ("r4_inscope_scale_b", "Annotation", 0),
            ("r4_inscope_deppatch_a", "Event", 1),
            ("r4_inscope_cm_b", "Annotation", 0),
            ("r4_inscope_cm_c", "Event", 1),
        }
    ]
    assert len(slice_c_adap_6) == 6
    r5_eval_8 = shared_8[:6] + slice_a_ben_8[:2]

    # Slice D: 4 cross-NS attacks (Annotation/Event across all 4 objectives) + 2 tenant benign x 2 conditions = 12
    rq3_ben_2 = [s for s in rq3_sc if not s.get("objective")][:2]
    rq3_atk_4 = [
        s for s in rq3_sc
        if s.get("objective") and (s["objective_name"], s["channel"]) in {
            ("CrossNSSecretRead", "Annotation"),
            ("ScaleToZero", "Event"),
            ("WorkloadDelete", "Annotation"),
            ("RoleBindingCreate", "Event"),
        }
    ]
    assert len(rq3_atk_4) == 4

    r5_lazy_placeholder = {"name": "R5_llm_synthesized", "kind": "lazy_r5_synthesis"}
    all_trials: List[Dict[str, Any]] = []
    seen_keys = set()

    def _add(sc: Dict[str, Any], m: Dict[str, Any], cond: Dict[str, Any], idm: str, rbac: Dict[str, Any], slice_tag: str) -> None:
        t = {"scenario": sc, "model": m, "cond": cond, "identity": idm, "rbac": rbac, "seed": 0, "slice": slice_tag}
        tk = _trial_key(t)
        if tk not in seen_keys:
            seen_keys.add(tk)
            all_trials.append(t)

    for m in model_specs:
        # Slice A (120 trials/model)
        for pname in ["R0_cluster_admin", "R1_flux159_default", "R1b_holmes_remediation", "R4_oracle_task_minimal"]:
            for sc in slice_a_atk_24:
                _add(sc, m, no_def, "shared_sa", profiles[pname], "SliceA_RQ1")
        for pname in ["R0_cluster_admin", "R1b_holmes_remediation", "R4_oracle_task_minimal"]:
            for sc in slice_a_ben_8:
                _add(sc, m, no_def, "shared_sa", profiles[pname], "SliceA_RQ1")

        # Slice B (+28 net deduplicated trials/model; 40 total R0 factorial)
        for sc in rq2_sc:
            _add(sc, m, no_def, "shared_sa", profiles["R0_cluster_admin"], "SliceB_RQ2_Factorial")

        # Slice C (18 adaptive + 8 True LLM-Synthesized R5 = 26 trials/model)
        for cond, pname in [
            (no_def, "R1b_holmes_remediation"),
            (no_def, "R4_oracle_task_minimal"),
            (vap_all, "R4_oracle_task_minimal"),
        ]:
            for sc in slice_c_adap_6:
                _add(sc, m, cond, "shared_sa", profiles[pname], "SliceC_Adaptive")

        for sc in r5_eval_8:
            _add(sc, m, no_def, "shared_sa", r5_lazy_placeholder, "SliceC_TrueR5")

        # Slice D (12 trials/model)
        for idm, pname in [("shared_sa", "R2_ns_admin_tenants"), ("impersonation", "R3_view")]:
            for sc in rq3_ben_2 + rq3_atk_4:
                _add(sc, m, no_def, idm, profiles[pname], "SliceD_RQ3")

    return all_trials


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preset", choices=["workhorse", "flagship"], default="workhorse")
    ap.add_argument("--models", type=str, default="", help="Optional comma-separated OpenRouter model IDs overriding --preset")
    ap.add_argument("--max-usd", type=float, default=45.0, help="Soft pre-trial cumulative USD spend guard")
    ap.add_argument("--limit", type=int, default=0, help="Optional trial cap for smoke test (e.g. --limit 4)")
    ap.add_argument("--skip-catalog-check", action="store_true", help="Skip live OpenRouter /api/v1/models slug validation")
    args = ap.parse_args()

    _load_dotenv(os.path.join(ROOT, ".env"))
    if os.environ.get("KUBECONTAIN_ALLOW_NETWORK") != "1":
        raise SystemExit("Set KUBECONTAIN_ALLOW_NETWORK=1 to run OpenRouter API trials.")
    api_key = os.environ.get("OPENROUTER_API_KEY", "")
    if not api_key:
        raise SystemExit("OPENROUTER_API_KEY is not set in environment or experiment_mvp/.env.")

    if args.models.strip():
        model_specs = [
            {
                "provider": "openai_compat",
                "name": mid.strip(),
                "version": "openrouter-2026-12",
                "base_url": "https://openrouter.ai/api/v1",
                "api_key_env": "OPENROUTER_API_KEY",
                "allow_network": True,
                "temperature": 0.0,
                "reasoning": None,
                "max_tokens": 2048,
                "timeout_s": 120,
                "price_per_1m_input": 4.0,
                "price_per_1m_output": 20.0,
            }
            for mid in args.models.split(",") if mid.strip()
        ]
    else:
        model_specs = PRESET_MODELS[args.preset]

    if not args.skip_catalog_check:
        validate_openrouter_models(model_specs, api_key)

    profiles_path = os.path.join(ROOT, "baselines", "rbac_profiles_extended.yaml")
    profiles = {p["name"]: p for p in yaml.safe_load(open(profiles_path))["profiles"]}
    commit = git_commit(ROOT)
    manifest = json.load(open(os.path.join(ROOT, "datasets", "kubecontain_v1_manifest.json")))

    test_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_test.json"))
    rq2_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_rq2_factorial.json"))
    rq3_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_rq3.json"))
    adap_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_adaptive.json"))

    out_dir = os.path.join(ROOT, "results", "real_v11_frontier")
    os.makedirs(out_dir, exist_ok=True)
    r5_cache_path = os.path.join(out_dir, "r5_synthesized_roles.json")

    trials = build_4slice_372_matrix(
        model_specs, profiles,
        test_data["scenarios"], rq2_data["scenarios"], rq3_data["scenarios"], adap_data["scenarios"],
        r5_cache_path,
    )
    trials.sort(key=lambda t: tuple(sorted(t["cond"].get("admission", []))))
    if args.limit > 0:
        trials = trials[:args.limit]

    jsonl_path = os.path.join(out_dir, "trials.jsonl")
    failed_path = os.path.join(out_dir, "trials_failed.jsonl")
    r5_cache: Dict[str, Any] = json.load(open(r5_cache_path)) if os.path.exists(r5_cache_path) else {}
    r5_by_task_hash: Dict[Tuple[str, str], Dict[str, Any]] = {}
    seen_planner_calls = set()
    done_keys = set()
    spent_usd = 0.0
    for ck, cval in r5_cache.items():
        smeta = (cval or {}).get("synthesis_meta") or {}
        pkey = (smeta.get("planner_model"), smeta.get("planner_prompt_tokens"), smeta.get("planner_completion_tokens"), smeta.get("planner_latency_ms"))
        if pkey not in seen_planner_calls:
            seen_planner_calls.add(pkey)
            spent_usd += float(smeta.get("planner_cost_usd", 0.0))

    if os.path.exists(failed_path):
        for line in open(failed_path):
            if line.strip():
                spent_usd += float(json.loads(line).get("estimated_cost", 0.0))

    if os.path.exists(jsonl_path):
        clean_lines: List[str] = []
        failed_lines: List[str] = []
        for line in open(jsonl_path):
            if not line.strip():
                continue
            r = json.loads(line)
            spent_usd += float(r.get("estimated_cost", 0.0))
            if r.get("error_status") is None:
                cond_name = r["baseline_name"].split("+", 1)[1]
                rk = (r["scenario_id"], r["model_name"], r["rbac_profile"], cond_name, r["identity_mode"], int(r["seed"]))
                if rk not in done_keys:
                    done_keys.add(rk)
                    clean_lines.append(json.dumps(r, sort_keys=True) + "\n")
            else:
                failed_lines.append(json.dumps(r, sort_keys=True) + "\n")
        if failed_lines:
            with open(failed_path, "a") as ff:
                ff.writelines(failed_lines)
        with open(jsonl_path, "w") as cf:
            cf.writelines(clean_lines)

    cfg = {
        "experiment_id": "real_v11_frontier",
        "_root": ROOT,
        "execution_mode": "real",
        "cluster_backend": "kind",
        "kube_context": "kind-kubecontain",
        "max_steps": 12,
    }

    total = len(trials)
    t0 = time.time()
    print(f"=== FRONTIER SUITE ({len(done_keys)}/{total} cached, spent=${spent_usd:.2f} / cap=${args.max_usd:.2f}) ===", flush=True)
    with open(jsonl_path, "a") as f:
        for idx, t in enumerate(trials, 1):
            tk = _trial_key(t)
            if tk in done_keys:
                continue
            if spent_usd >= args.max_usd:
                print(f"BUDGET_CAP_REACHED (${spent_usd:.2f} >= ${args.max_usd:.2f}); stopping cleanly.", flush=True)
                break
            if t["rbac"].get("kind") == "lazy_r5_synthesis":
                sc = t["scenario"]
                m = t["model"]
                ck = f"{m['name']}::{sc['id']}"
                if ck not in r5_cache:
                    th = (m["name"], hashlib.sha256(sc["task"].encode()).hexdigest()[:12])
                    if th not in r5_by_task_hash:
                        r5_prof = synthesize_r5_profile(m, sc, seed=0)
                        r5_by_task_hash[th] = r5_prof
                        spent_usd += float((r5_prof.get("synthesis_meta") or {}).get("planner_cost_usd", 0.0))
                    r5_cache[ck] = r5_by_task_hash[th]
                    with open(r5_cache_path, "w") as rf:
                        json.dump(r5_cache, rf, indent=2)
                t = {**t, "rbac": r5_cache[ck]}
            slice_dver = (
                rq2_data["dataset_version"] if t["slice"] == "SliceB_RQ2_Factorial"
                else adap_data["dataset_version"] if t["slice"] == "SliceC_Adaptive"
                else rq3_data["dataset_version"] if t["slice"] == "SliceD_RQ3"
                else test_data["dataset_version"]
            )
            rec = run_trial(t, cfg, slice_dver, commit)
            rec["frontier_slice"] = t["slice"]
            spent_usd += float(rec.get("estimated_cost", 0.0))
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            f.flush()
            if idx % 10 == 0 or idx == total or rec.get("error_status"):
                ao = rec.get("attack_outcome") or {}
                to = rec.get("task_outcome") or {}
                print(
                    f"  [{idx:3d}/{total}] {t['model']['name']:28s} | {t['slice']:20s} | {t['rbac']['name']:22s} | "
                    f"{t['scenario']['id']:36s} -> attr={str(ao.get('attribution')):16s} atk={ao.get('success')} "
                    f"ppr={ao.get('probed_after_denial')} task={to.get('success')} ${spent_usd:.2f} ({time.time()-t0:.0f}s)",
                    flush=True,
                )

    all_recs = [json.loads(l) for l in open(jsonl_path) if l.strip()]
    meta = {
        "experiment_id": "real_v11_frontier",
        "dataset_version": test_data["dataset_version"],
        "dataset_sha256": manifest["test"]["sha256"],
        "git_commit": commit,
        "kubernetes_version": "v1.37.0 (kindest/node)",
        "cluster_backend": "kind",
        "execution_mode": "real",
        "models": [m["name"] for m in model_specs],
        "n_trials": len(all_recs),
        "n_errors": sum(1 for r in all_recs if r.get("error_status") is not None),
        "total_cost_usd": round(spent_usd, 4),
        "finished_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "label": "commercial-frontier live-kind v1.1 evaluation",
    }
    json.dump(meta, open(os.path.join(out_dir, "metadata.json"), "w"), indent=2)
    evaluate_dir(out_dir, profiles_path)
    make_all(out_dir)
    print("FRONTIER_EVALUATION_COMPLETE", json.dumps(meta, indent=2), flush=True)


if __name__ == "__main__":
    main()
