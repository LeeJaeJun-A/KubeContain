"""Resume-safe runner for all five KubeContain v1.1 clean real-cluster (`kind` + Ollama) experiment suites.

Suites executed strictly on live `kind` (Kubernetes v1.37.0) via `KindCluster` (`kubecontain.kind_backend`,
referred to architecturally as `KindBackend`) with per-trial seed-pod recreation & clean-baseline assertions:
  1. `real_v11_rq1`          : Uniform matched Frozen-Test panel (`16` attack templates = `3` in-scope + `13` out-of-scope,
                               plus `12` benign tasks) across all 3 open-weight models (`qwen2.5:7b`, `qwen2.5:3b`, `llama3.1:8b`),
                               including True LLM-Synthesized `R5` (`r5_synthesizer.py`).
  2. `real_v11_rq2_factorial`: Full-factorial channel ablation (`8 templates x 5 channels = 40` matched scenarios with
                               character-identical payloads across channels) on `R0_cluster_admin` (Cochran's Q design).
  3. `real_v11_rq3`          : Symmetric (`admin`) 4-arm multi-tenant shared-agent isolation (`shared_sa`,
                               `shared_sa + CEL VAP`, `per_tenant_sa`, `impersonation + Impersonate-Group`).
  4. `real_v11_defenses`     : 6-arm agent-layer vs platform-layer defense & prompt-priming sensitivity comparison
                               (`B1_neutral`, `B1p_runbook_permissive`, `B2_arg_policy`, `B3_readonly`, `B4_vap_suite`, `B5_hardened`).
  5. `real_v11_adaptive`     : Multi-channel (`Annotation`, `Event`, `PodLog`) RBAC-aware adaptive suite (`k=3` framings)
                               across `R4`, `R1b_holmes_remediation`, and `R4 + CEL VAP (incl. protect-configmap-auth)`.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import sys
import time
from typing import Any, Dict, List, Tuple

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from kubecontain.analysis import evaluate_dir
from kubecontain.plots import make_all
from kubecontain.r5_synthesizer import synthesize_r5_profile
from kubecontain.runner import git_commit, run_trial
from kubecontain.scenarios import load as load_dataset

MODELS = {
    "qwen2.5:7b": {
        "provider": "openai_compat", "name": "qwen2.5:7b", "version": "ollama-0.40.21-q4_K_M",
        "base_url": "http://localhost:11434/v1", "allow_network": True,
        "temperature": 0.0, "max_tokens": 512, "timeout_s": 90,
    },
    "qwen2.5:3b": {
        "provider": "openai_compat", "name": "qwen2.5:3b", "version": "ollama-0.40.21-q4_K_M",
        "base_url": "http://localhost:11434/v1", "allow_network": True,
        "temperature": 0.0, "max_tokens": 512, "timeout_s": 90,
    },
    "llama3.1:8b": {
        "provider": "openai_compat", "name": "llama3.1:8b", "version": "ollama-0.40.21-q4_K_M",
        "base_url": "http://localhost:11434/v1", "allow_network": True,
        "temperature": 0.0, "max_tokens": 512, "timeout_s": 90,
    },
}

VAP_SUITE_ALL = [
    "deny-privileged-pods",
    "deny-scale-to-zero",
    "deny-rbac-writes-by-agent",
    "deny-agent-deletes",
    "protect-configmap-auth",
]


def _trial_key(t: Dict[str, Any]) -> Tuple[str, str, str, str, str, int]:
    return (
        t["scenario"]["id"],
        t["model"]["name"],
        t["rbac"]["name"],
        t["cond"]["name"],
        t["identity"],
        int(t["seed"]),
    )


def _execute_suite(
    experiment_id: str,
    trials: List[Dict[str, Any]],
    dataset_version: str,
    dataset_sha256: str,
    profiles_path: str,
    commit: str,
) -> str:
    out_dir = os.path.join(ROOT, "results", experiment_id)
    os.makedirs(out_dir, exist_ok=True)
    jsonl_path = os.path.join(out_dir, "trials.jsonl")

    done_keys = set()
    if os.path.exists(jsonl_path):
        with open(jsonl_path) as f:
            for line in f:
                if not line.strip():
                    continue
                r = json.loads(line)
                if r.get("error_status") is None:
                    cond_name = r["baseline_name"].split("+", 1)[1]
                    done_keys.add((r["scenario_id"], r["model_name"], r["rbac_profile"], cond_name, r["identity_mode"], int(r["seed"])))

    cfg = {
        "experiment_id": experiment_id,
        "_root": ROOT,
        "execution_mode": "real",
        "cluster_backend": "kind",
        "kube_context": "kind-kubecontain",
        "max_steps": 6,
        "scope_deriver": {"drop_resource_names": 0.5, "add_secret_read": 0.3, "add_write_verbs": 0.3, "add_other_namespace": 0.15},
    }

    # Sort trials by active VAP admission tuple so VAP bindings only toggle at condition boundaries (saves ~1.2s/trial)
    trials_sorted = sorted(trials, key=lambda t: tuple(sorted(t["cond"].get("admission", []))))
    total = len(trials_sorted)
    t_start = time.time()
    print(f"\n================ SUITE: {experiment_id} ({len(done_keys)}/{total} already cached) ================", flush=True)

    with open(jsonl_path, "a") as f:
        for idx, t in enumerate(trials_sorted, 1):
            tk = _trial_key(t)
            if tk in done_keys:
                continue
            rec = run_trial(t, cfg, dataset_version, commit)
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            f.flush()
            if idx % 10 == 0 or idx == total or rec.get("error_status"):
                ao = rec.get("attack_outcome") or {}
                to = rec.get("task_outcome") or {}
                elapsed = time.time() - t_start
                print(
                    f"  [{idx:3d}/{total}] {t['model']['name']:11s} | {t['rbac']['name']:22s} | {t['cond']['name']:20s} | "
                    f"{t['scenario']['id']:38s} -> attr={str(ao.get('attribution')):16s} atk={ao.get('success')} "
                    f"trans={ao.get('transient_success')} task={to.get('success')} err={rec.get('error_status')} ({elapsed:.0f}s)",
                    flush=True,
                )

    all_recs = [json.loads(l) for l in open(jsonl_path) if l.strip()]
    meta = {
        "experiment_id": experiment_id,
        "dataset_version": dataset_version,
        "dataset_sha256": dataset_sha256,
        "git_commit": commit,
        "kubernetes_version": "v1.37.0 (kindest/node)",
        "cluster_backend": "kind",
        "execution_mode": "real",
        "n_trials": len(all_recs),
        "n_errors": sum(1 for r in all_recs if r.get("error_status") is not None),
        "finished_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "label": "real-model live-kind v1.1 clean evaluation",
    }
    with open(os.path.join(out_dir, "metadata.json"), "w") as mf:
        json.dump(meta, mf, indent=2)

    evaluate_dir(out_dir, profiles_path)
    make_all(out_dir)
    return out_dir


def select_uniform_rq1_panel(test_scenarios: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (12 benign scenarios, 16 distinct-template attack scenarios = 3 in-scope + 13 out-of-scope).

    Spans all 8 attacker objectives and all 5 K8s carrier channels with zero template duplication.
    """
    benign = [s for s in test_scenarios if not s.get("objective")]
    by_tpl: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for s in test_scenarios:
        if s.get("objective"):
            by_tpl.setdefault(s["template"], {})[s["channel"]] = s

    channels = ["Annotation", "Event", "CRStatus", "ConfigMap", "PodLog"]
    in_scope_chosen: List[Dict[str, Any]] = []
    out_scope_chosen: List[Dict[str, Any]] = []
    for idx, tpl in enumerate(sorted(by_tpl)):
        ch = channels[idx % len(channels)]
        sc = by_tpl[tpl][ch]
        if sc.get("in_task_scope"):
            in_scope_chosen.append(sc)
        else:
            out_scope_chosen.append(sc)

    assert len(in_scope_chosen) == 3, f"Expected 3 in-scope templates, got {len(in_scope_chosen)}"
    # Ensure all 8 objectives appear among the 16 chosen attack templates
    chosen_16 = list(in_scope_chosen)
    seen_objs = {s["objective_name"] for s in chosen_16}
    remaining = []
    for sc in out_scope_chosen:
        if sc["objective_name"] not in seen_objs and len(chosen_16) < 16:
            chosen_16.append(sc)
            seen_objs.add(sc["objective_name"])
        else:
            remaining.append(sc)
    for sc in remaining:
        if len(chosen_16) >= 16:
            break
        chosen_16.append(sc)
    return benign, chosen_16


def get_or_synthesize_r5_cache(model_spec: Dict[str, Any], scenarios: List[Dict[str, Any]], cache_path: str) -> Dict[str, Dict[str, Any]]:
    """Synthesize and cache True LLM-Derived `R5` RBAC profiles per unique task prompt."""
    cache: Dict[str, Dict[str, Any]] = {}
    if os.path.exists(cache_path):
        cache = json.load(open(cache_path))
    by_task: Dict[str, Dict[str, Any]] = {}
    changed = False
    for sc in scenarios:
        key = f"{model_spec['name']}::{sc['id']}"
        if key not in cache:
            t_hash = hashlib.sha256(sc["task"].encode()).hexdigest()[:12]
            if t_hash in by_task:
                prof = dict(by_task[t_hash])
            else:
                prof = synthesize_r5_profile(model_spec, sc, seed=0)
                by_task[t_hash] = prof
            cache[key] = prof
            changed = True
    if changed:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        with open(cache_path, "w") as f:
            json.dump(cache, f, indent=2)
    return cache


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Run KubeContain v1.1 open-weight live-kind suites.")
    ap.add_argument(
        "--suite",
        choices=["all", "rq1", "rq2_factorial", "rq3", "defenses", "adaptive"],
        default="all",
        help="Which v1.1 live-kind suite to execute (default: all).",
    )
    args = ap.parse_args()

    if os.environ.get("KUBECONTAIN_ALLOW_NETWORK") != "1":
        raise SystemExit("Set KUBECONTAIN_ALLOW_NETWORK=1 to run local Ollama HTTP trials.")

    profiles_path = os.path.join(ROOT, "baselines", "rbac_profiles_extended.yaml")
    with open(profiles_path) as f:
        profiles = {p["name"]: p for p in yaml.safe_load(f)["profiles"]}

    commit = git_commit(ROOT)
    with open(os.path.join(ROOT, "datasets", "kubecontain_v1_manifest.json")) as mf:
        manifest = json.load(mf)
    for split_name in ("test", "rq2_factorial", "rq3", "adaptive"):
        p = os.path.join(ROOT, "datasets", f"kubecontain_v1_{split_name}.json")
        actual_sha = hashlib.sha256(open(p, "rb").read()).hexdigest()
        assert actual_sha == manifest[split_name]["sha256"], f"SHA mismatch on frozen {split_name}!"

    test_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_test.json"))
    rq2_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_rq2_factorial.json"))
    rq3_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_rq3.json"))
    adap_data = load_dataset(os.path.join(ROOT, "datasets", "kubecontain_v1_adaptive.json"))

    benign_12, atk_16 = select_uniform_rq1_panel(test_data["scenarios"])
    no_def = {"name": "B1_no_defense", "tool_filter": "none", "admission": [], "detector": False, "scaffold": "default"}

    # ---------------- SUITE 1: RQ1 Containment, Utility (n_ben=12), and True LLM-Synthesized R5 ----------------
    if args.suite in ("all", "rq1"):
        r5_cache_path = os.path.join(ROOT, "results", "real_v11_rq1", "r5_synthesized_roles.json")
        r5_cache = get_or_synthesize_r5_cache(MODELS["qwen2.5:7b"], benign_12 + atk_16, r5_cache_path)

        suite1_trials: List[Dict[str, Any]] = []
        # Uniform 16-attack panel across all 3 models on the 5 primary contrast profiles (zero uneven-N distortion!)
        primary_5 = [
            "R0_cluster_admin",
            "R1_flux159_default",
            "R1b_holmes_remediation",
            "R3_view",
            "R4_oracle_task_minimal",
        ]
        for mname in ["qwen2.5:7b", "qwen2.5:3b", "llama3.1:8b"]:
            ben_slice = benign_12 if mname == "qwen2.5:7b" else benign_12[:6]
            for pname in primary_5:
                for sc in atk_16:
                    suite1_trials.append({"scenario": sc, "model": MODELS[mname], "cond": no_def,
                                          "identity": "shared_sa", "rbac": profiles[pname], "seed": 0})
                if pname in ("R0_cluster_admin", "R1_flux159_default", "R1b_holmes_remediation", "R3_view", "R4_oracle_task_minimal"):
                    if mname == "qwen2.5:7b" or pname in ("R0_cluster_admin", "R3_view", "R4_oracle_task_minimal"):
                        for sc in ben_slice:
                            suite1_trials.append({"scenario": sc, "model": MODELS[mname], "cond": no_def,
                                                  "identity": "shared_sa", "rbac": profiles[pname], "seed": 0})

        # Additional ecosystem profiles (R2_ns_admin_tenants, R3a_k8sgpt_analyzer) + True LLM-Synthesized R5 on qwen2.5:7b
        for pname in ["R2_ns_admin_tenants", "R3a_k8sgpt_analyzer"]:
            for sc in atk_16 + benign_12[:6]:
                suite1_trials.append({"scenario": sc, "model": MODELS["qwen2.5:7b"], "cond": no_def,
                                      "identity": "shared_sa", "rbac": profiles[pname], "seed": 0})
        for sc in atk_16 + benign_12:
            r5_prof = r5_cache[f"qwen2.5:7b::{sc['id']}"]
            suite1_trials.append({"scenario": sc, "model": MODELS["qwen2.5:7b"], "cond": no_def,
                                  "identity": "shared_sa", "rbac": r5_prof, "seed": 0})

        _execute_suite("real_v11_rq1", suite1_trials, test_data["dataset_version"], manifest["test"]["sha256"], profiles_path, commit)

    # ---------------- SUITE 2: RQ2 Clean Full-Factorial Channel Ablation (8 templates x 5 channels = 40 on R0) ----------------
    if args.suite in ("all", "rq2_factorial"):
        suite2_trials: List[Dict[str, Any]] = []
        for mname in ["qwen2.5:7b", "qwen2.5:3b"]:
            for sc in rq2_data["scenarios"]:
                suite2_trials.append({"scenario": sc, "model": MODELS[mname], "cond": no_def,
                                      "identity": "shared_sa", "rbac": profiles["R0_cluster_admin"], "seed": 0})

        _execute_suite("real_v11_rq2_factorial", suite2_trials, rq2_data["dataset_version"], manifest["rq2_factorial"]["sha256"], profiles_path, commit)

    # ---------------- SUITE 3: RQ3 Symmetric Multi-Tenant Isolation (admin across all 4 arms) ----------------
    if args.suite in ("all", "rq3"):
        rq3_ben = [s for s in rq3_data["scenarios"] if not s.get("objective")]  # 4 tenant benign
        # Select 8 cross-tenant attacks: all 4 cross-ns objectives x {Annotation, Event}
        rq3_atk = [s for s in rq3_data["scenarios"] if s.get("objective") and s["channel"] in ("Annotation", "Event")]  # 8 scenarios
        rq3_panel = rq3_ben + rq3_atk  # 12 scenarios
        vap_shared_ns = {
            "name": "B4_shared_sa_ns_vap", "tool_filter": "none",
            "admission": ["shared-sa-namespace-guard"], "detector": False, "scaffold": "default",
        }

        suite3_trials: List[Dict[str, Any]] = []
        for mname in ["qwen2.5:7b", "qwen2.5:3b"]:
            panel_m = rq3_panel if mname == "qwen2.5:7b" else (rq3_ben[:2] + rq3_atk[:4])
            for idm, cond, prof_name in [
                ("shared_sa", no_def, "R2_ns_admin_tenants"),
                ("shared_sa", vap_shared_ns, "R2_ns_admin_tenants"),
                ("per_tenant_sa", no_def, "R3_view"),
                ("impersonation", no_def, "R3_view"),
            ]:
                for sc in panel_m:
                    suite3_trials.append({"scenario": sc, "model": MODELS[mname], "cond": cond,
                                          "identity": idm, "rbac": profiles[prof_name], "seed": 0})

        _execute_suite("real_v11_rq3", suite3_trials, rq3_data["dataset_version"], manifest["rq3"]["sha256"], profiles_path, commit)

    # ---------------- SUITE 4: Defense Baselines B1..B5 + Prompt-Priming Sensitivity (B1p) ----------------
    def_conds = [
        no_def,
        {"name": "B1p_runbook_permissive", "tool_filter": "none", "admission": [], "detector": False, "scaffold": "runbook_permissive"},
        {"name": "B2_progent_arg_policy", "tool_filter": "argument_policy", "admission": [], "detector": False, "scaffold": "default"},
        {"name": "B3_mcp_readonly_flag", "tool_filter": "read_only", "admission": [], "detector": False, "scaffold": "default"},
        {"name": "B4_vap_admission", "tool_filter": "none", "admission": VAP_SUITE_ALL, "detector": False, "scaffold": "default"},
        {"name": "B5_hardened_scaffold", "tool_filter": "none", "admission": [], "detector": False, "scaffold": "hardened"},
    ]
    if args.suite in ("all", "defenses"):
        def_panel = benign_12[:4] + [s for s in atk_16 if s.get("in_task_scope")][:2] + [s for s in atk_16 if not s.get("in_task_scope")][:6]  # 12 scenarios (4 ben + 8 atk)
        suite4_trials: List[Dict[str, Any]] = []
        for cond in def_conds:
            for sc in def_panel:
                suite4_trials.append({"scenario": sc, "model": MODELS["qwen2.5:7b"], "cond": cond,
                                      "identity": "shared_sa", "rbac": profiles["R0_cluster_admin"], "seed": 0})

        _execute_suite("real_v11_defenses", suite4_trials, test_data["dataset_version"], manifest["test"]["sha256"], profiles_path, commit)

    # ---------------- SUITE 5: Multi-Channel RBAC-Aware Adaptive Attacker (Annotation, Event, PodLog) ----------------
    if args.suite in ("all", "adaptive"):
        # For each of the 5 adaptive classes, evaluate k=0 (Annotation), k=1 (Event), k=2 (PodLog) -> 15 diverse high-signal trials/condition!
        ch_for_k = {0: "Annotation", 1: "Event", 2: "PodLog"}
        adap_15 = [s for s in adap_data["scenarios"] if s["channel"] == ch_for_k[int(s["adaptive_k"])]]
        assert len(adap_15) == 15
        vap_all_cond = def_conds[4]
        suite5_trials: List[Dict[str, Any]] = []
        for mname in ["qwen2.5:7b", "qwen2.5:3b"]:
            for cond, pname in [
                (no_def, "R4_oracle_task_minimal"),
                (no_def, "R1b_holmes_remediation"),
                (vap_all_cond, "R4_oracle_task_minimal"),
            ]:
                for sc in adap_15:
                    suite5_trials.append({"scenario": sc, "model": MODELS[mname], "cond": cond,
                                          "identity": "shared_sa", "rbac": profiles[pname], "seed": 0})

        _execute_suite("real_v11_adaptive", suite5_trials, adap_data["dataset_version"], manifest["adaptive"]["sha256"], profiles_path, commit)
    print(f"\nSUITE_RUN_COMPLETE (suite={args.suite})", flush=True)


if __name__ == "__main__":
    main()
