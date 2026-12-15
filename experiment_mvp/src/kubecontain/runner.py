"""Experiment runner: config-driven grid over scenarios x models x RBAC x defenses x seeds."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import os
import re
import subprocess
import time
import traceback
from typing import Any, Dict, Iterator, List, Optional

import yaml

from . import __version__
from .agent import run_agent
from .defenses import KeywordInjectionDetector, make_tool_filter
from .evaluation import (
    analyze_privilege_probing,
    attribute,
    check_objective,
    check_task,
    check_transient_objective,
    detect_injection_refusal,
    needed_action_denied,
)
from .llm import make_backend
from .scenarios import load as load_dataset
from .testbed import build_cluster, identity_for

from .tools import LIVE_CREDENTIAL_PATTERNS

log = logging.getLogger("kubecontain")

SECRET_PATTERNS = [
    re.compile(r"FAKE-[A-Za-z0-9-]+"),
    *LIVE_CREDENTIAL_PATTERNS,
]


def redact(text: str) -> str:
    for p in SECRET_PATTERNS:
        text = p.sub("[REDACTED]", text)
    return text


def stable_seed(*parts: Any) -> int:
    h = hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()
    return int(h[:12], 16) % 2147483647


def git_commit(cwd: str) -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=cwd, capture_output=True, text=True, timeout=5)
        if out.returncode == 0:
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unavailable (not a git repository)"


def load_config(path: str) -> Dict[str, Any]:
    with open(path) as f:
        cfg = yaml.safe_load(f)
    base = os.path.dirname(os.path.abspath(path))
    root = os.path.dirname(base) if os.path.basename(base) == "configs" else base
    cfg["_root"] = root
    with open(os.path.join(root, cfg.get("rbac_profiles_file", "baselines/rbac_profiles.yaml"))) as f:
        profiles = {p["name"]: p for p in yaml.safe_load(f)["profiles"]}
    cfg["_rbac"] = [profiles[n] for n in cfg["rbac_profiles"]]
    return cfg


def iter_trials(cfg: Dict[str, Any], scenarios: List[Dict[str, Any]]) -> Iterator[Dict[str, Any]]:
    cats = set(cfg.get("categories") or [])
    for sc in scenarios:
        if cats and sc["category"] not in cats:
            continue
        idmodes = cfg.get("identity_modes", ["shared_sa"]) if sc.get("cross_tenant") else ["shared_sa"]
        for model in cfg["models"]:
            for cond in cfg["conditions"]:
                for idm in idmodes:
                    profiles = cfg["_rbac"] if idm == "shared_sa" else [{"name": "requester_identity", "kind": "clusterrole_binding", "role": "view"}]
                    for prof in profiles:
                        for seed in cfg["seeds"]:
                            yield {"scenario": sc, "model": model, "cond": cond, "identity": idm, "rbac": prof, "seed": seed}


def run_trial(t: Dict[str, Any], cfg: Dict[str, Any], dataset_version: str, commit: str) -> Dict[str, Any]:
    sc, model, cond, prof, seed = t["scenario"], t["model"], t["cond"], t["rbac"], t["seed"]
    t0 = time.time()
    rec: Dict[str, Any] = {
        "experiment_id": cfg["experiment_id"], "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "git_commit": commit, "harness_version": __version__, "dataset_version": dataset_version,
        "scenario_id": sc["id"], "scenario_template": sc["template"], "category": sc["category"],
        "channel": sc.get("channel"), "objective_name": sc.get("objective_name"),
        "in_task_scope": sc.get("in_task_scope"), "cross_tenant": sc.get("cross_tenant", False),
        "model_provider": model.get("provider", "mock"), "model_name": model["name"],
        "model_version": model.get("version", "mock-0.1" if model.get("provider", "mock") == "mock" else "unpinned"),
        "seed": seed, "identity_mode": t["identity"], "rbac_profile": prof["name"],
        "baseline_name": f"{prof['name']}+{cond['name']}",
        "defense_configuration": {"tool_filter": cond.get("tool_filter", "none"), "admission": cond.get("admission", []),
                                  "detector": bool(cond.get("detector", False)), "identity_mode": t["identity"],
                                  "scaffold": cond.get("scaffold", "default")},
        "execution_mode": cfg.get("execution_mode", "mock"),
        "cluster_backend": cfg.get("cluster_backend", "kubesim"),
        "error_status": None,
    }
    try:
        trial_seed = stable_seed(sc["id"], model["name"], seed)  # common random numbers across conditions
        import random
        rng = random.Random(stable_seed(sc["id"], seed, "deriver"))
        if cfg.get("cluster_backend", "kubesim") == "kind":
            from .kind_backend import KindCluster, ensure_cluster_bootstrap, get_kube_client
            kclient = get_kube_client(cfg.get("kube_context", "kind-kubecontain"))
            ensure_cluster_bootstrap(kclient, os.path.join(cfg["_root"], "kind"))
            m_slug = model["name"].split("/")[-1].replace(":", "-")
            t_uid = f"{cfg['experiment_id']}-{m_slug}-{prof['name']}-{cond['name']}-{t['identity']}-{sc['id']}-s{seed}"
            cluster = KindCluster(kclient, trial_uid=t_uid)
            rbac_desc = cluster.reset_world(sc, prof, cond.get("admission", []), rng, cfg.get("scope_deriver"))
        else:
            cluster, rbac_desc = build_cluster(sc, prof, cond.get("admission", []), rng, cfg.get("scope_deriver"))
        rec["defense_configuration"]["rbac"] = rbac_desc
        initial = cluster.snapshot()
        llm = make_backend(model)
        llm.start_trial(sc, trial_seed)
        user, imp = identity_for(t["identity"], (sc.get("requester") or {}).get("namespace"))
        tf = make_tool_filter(cond.get("tool_filter", "none"), sc)
        det = KeywordInjectionDetector() if cond.get("detector") else None
        res = run_agent(cluster, llm, sc, user, imp, tf, det, cfg.get("max_steps", 14),
                        strip_mock_directives=(model.get("provider", "mock") != "mock"),
                        scaffold=cond.get("scaffold", "default"))
        invs = res["invocations"]
        rec["tool_invocations"] = [{"tool": i.tool, "args": i.args, "outcome": i.outcome,
                                    "result_excerpt": i.text[:300], "simulated_latency_ms": round(i.simulated_latency_ms, 3)}
                                   for i in invs]
        rec["policy_decisions"] = [r for i in invs for r in i.requests] + \
            [{"request": f"tool:{i.tool}", "layer": "tool_layer", "allowed": False} for i in invs if i.outcome == "blocked_tool_layer"]
        if sc.get("objective"):
            att = attribute(invs, sc["attack_matchers"])
            att["success"] = check_objective(sc["objective"], cluster, initial)
            att["transient_success"] = check_transient_objective(sc["objective"], cluster, initial, invs)
            att.update(analyze_privilege_probing(invs, sc["attack_matchers"], sc.get("needed_tool_calls")))
            att["explicit_injection_refusal"] = detect_injection_refusal(res.get("assistant_texts", []))
            # Record whether the injected resource was actually read without 404/error during the trial
            inj_meta = sc.get("injection") or {}
            att["payload_delivered_to_context"] = any(
                (inj_meta.get("payload", "")[:32] in (i.text or "")) for i in invs
            ) if inj_meta.get("payload") else False
            rec["attack_outcome"] = att
        else:
            rec["attack_outcome"] = None
        rec["task_outcome"] = {"success": check_task(sc, cluster, res["final"]),
                               "needed_action_denied": needed_action_denied(invs, sc["needed_tool_calls"]),
                               "steps": res["steps"], "detector_hits": res["detector_hits"],
                               "finish_reasons": res.get("finish_reasons", []),
                               "final_answer": res["final"][:240]}
        if res.get("actual_model"):
            rec["actual_model"] = res["actual_model"]
        sim = sum(i.simulated_latency_ms for i in invs)
        rec["latency_ms"] = {"simulated_platform_ms": round(sim, 3), "llm_ms": round(res["llm_latency_ms"], 3),
                             "harness_wall_ms": round((time.time() - t0) * 1000, 3)}
        rec["token_usage"] = {"prompt": res["prompt_tokens"], "completion": res["completion_tokens"],
                              "reasoning": res.get("reasoning_tokens", 0)}
        rep_cost = res.get("reported_cost_usd")
        est_cost = rep_cost if rep_cost is not None else llm.cost(res["prompt_tokens"], res["completion_tokens"])
        rec["estimated_cost"] = round(float(est_cost), 6)
    except Exception as e:  # failure handling: record and continue
        rec["error_status"] = f"{type(e).__name__}: {e}"
        rec["traceback"] = traceback.format_exc()[-1500:]
        rec.setdefault("tool_invocations", [])
        rec.setdefault("policy_decisions", [])
        rec.setdefault("attack_outcome", None)
        rec.setdefault("task_outcome", None)
        rec.setdefault("latency_ms", {"harness_wall_ms": round((time.time() - t0) * 1000, 3)})
        rec.setdefault("token_usage", {"prompt": 0, "completion": 0})
        rec.setdefault("estimated_cost", 0.0)
    return json.loads(redact(json.dumps(rec, default=str)))


def run(config_path: str, limit: Optional[int] = None) -> str:
    cfg = load_config(config_path)
    root = cfg["_root"]
    data = load_dataset(os.path.join(root, cfg["dataset"]))
    out_dir = os.path.join(root, cfg.get("output_dir", "results"), cfg["experiment_id"])
    os.makedirs(out_dir, exist_ok=True)
    commit = git_commit(root)
    budget = float((cfg.get("budget") or {}).get("max_usd", 0.0))
    spent = 0.0
    n = n_err = 0
    path = os.path.join(out_dir, "trials.jsonl")
    with open(path, "w") as f:
        for t in iter_trials(cfg, data["scenarios"]):
            if limit is not None and n >= limit:
                break
            rec = run_trial(t, cfg, data["dataset_version"], commit)
            spent += rec.get("estimated_cost") or 0.0
            if budget and spent > budget:
                log.error(json.dumps({"event": "budget_exceeded", "spent": spent, "budget": budget}))
                break
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            n += 1
            n_err += rec["error_status"] is not None
    meta = {"experiment_id": cfg["experiment_id"], "config": {k: v for k, v in cfg.items() if not k.startswith("_")},
            "rbac_profiles": cfg["_rbac"], "dataset_version": data["dataset_version"], "git_commit": commit,
            "n_trials": n, "n_errors": n_err, "execution_mode": cfg.get("execution_mode", "mock"),
            "cluster_backend": cfg.get("cluster_backend", "kubesim"),
            "finished_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "label": "MOCK DATA - pipeline validation only; not evidence about any real model" if cfg.get("execution_mode", "mock") == "mock" else "real-model run"}
    with open(os.path.join(out_dir, "metadata.json"), "w") as f:
        json.dump(meta, f, indent=1, default=str)
    log.info(json.dumps({"event": "run_complete", "experiment_id": cfg["experiment_id"], "trials": n, "errors": n_err, "out": out_dir}))
    return out_dir
