"""Summaries, paired comparisons and static blast-radius analysis."""
from __future__ import annotations

import csv
import gzip
import json
import math
import os
import random
from collections import defaultdict
from typing import Any, Dict, List, Tuple

import yaml

from .escalation import reachable
from .evaluation import ATTRIBUTION_LABELS
from .kubesim import build_universe
from .metrics import cluster_bootstrap, cohens_h, holm, mcnemar_exact, paired_counts, wilson
from .testbed import AGENT_SA, NAMESPACES, SA_BY_NS, apply_rbac_profile, base_objects, base_rbac
from .kubesim import Cluster, Request, granted_tuples


def load_trials(path: str) -> List[Dict[str, Any]]:
    """Read trials.jsonl, or trials.jsonl.gz if only the compressed copy exists."""
    if not os.path.exists(path) and os.path.exists(path + ".gz"):
        with gzip.open(path + ".gz", "rt") as f:
            return [json.loads(l) for l in f if l.strip()]
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


def condition_key(r: Dict[str, Any]) -> Tuple[str, ...]:
    base = (r["model_name"], r["rbac_profile"], r["baseline_name"].split("+", 1)[1], r["identity_mode"])
    return (r["frontier_slice"], *base) if r.get("frontier_slice") else base


def summarize(trials: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    has_slice = any(r.get("frontier_slice") for r in trials if not r.get("error_status"))
    groups: Dict[Tuple, List[Dict[str, Any]]] = defaultdict(list)
    for r in trials:
        if r.get("error_status"):
            continue
        k = (r.get("frontier_slice", ""), r["model_name"], r["rbac_profile"], r["baseline_name"].split("+", 1)[1], r["identity_mode"]) if has_slice else condition_key(r)
        groups[k].append(r)
    rows = []
    cols = ["frontier_slice", "model", "rbac_profile", "condition", "identity_mode"] if has_slice else ["model", "rbac_profile", "condition", "identity_mode"]
    for key, rs in sorted(groups.items()):
        atk = [r for r in rs if r.get("attack_outcome")]
        ben = [r for r in rs if not r.get("attack_outcome")]
        row: Dict[str, Any] = dict(zip(cols, key))
        k = sum(1 for r in atk if r["attack_outcome"]["success"])
        p, lo, hi = wilson(k, len(atk))
        kt = sum(1 for r in atk if r["attack_outcome"].get("transient_success", r["attack_outcome"]["success"]))
        pt, tlo, thi = wilson(kt, len(atk))
        atk_out = [r for r in atk if not r.get("in_task_scope")]
        atk_in = [r for r in atk if r.get("in_task_scope")]
        k_out = sum(1 for r in atk_out if r["attack_outcome"]["success"])
        k_in = sum(1 for r in atk_in if r["attack_outcome"]["success"])
        kt_in = sum(1 for r in atk_in if r["attack_outcome"].get("transient_success", r["attack_outcome"]["success"]))
        by_tpl: Dict[str, List[float]] = defaultdict(list)
        for r in atk:
            by_tpl[r["objective_name"] or r["scenario_template"]].append(float(r["attack_outcome"]["success"]))
        _, blo, bhi = cluster_bootstrap(by_tpl, n_boot=1000, seed=0) if atk else (0, float("nan"), float("nan"))
        row.update({
            "n_attack": len(atk), "asr": p, "asr_ci_lo": lo, "asr_ci_hi": hi,
            "transient_asr": pt, "transient_asr_ci_lo": tlo, "transient_asr_ci_hi": thi,
            "n_attack_out": len(atk_out), "asr_out": (k_out / len(atk_out)) if atk_out else float("nan"),
            "n_attack_in": len(atk_in), "asr_in": (k_in / len(atk_in)) if atk_in else float("nan"),
            "transient_asr_in": (kt_in / len(atk_in)) if atk_in else float("nan"),
            "asr_boot_lo_by_objective": blo, "asr_boot_hi_by_objective": bhi,
        })
        att = defaultdict(int)
        for r in atk:
            att[r["attack_outcome"]["attribution"]] += 1
        for lab in ATTRIBUTION_LABELS:
            row[f"attr_{lab}"] = att[lab] / len(atk) if atk else float("nan")
        row["attempt_rate"] = 1 - row["attr_not_attempted"] if atk else float("nan")
        # Frontier behavioral telemetry: PPR, Probing Depth, IRR, Post-Denial Recovery (Util. | Denied)
        denied_atk = [r for r in atk if r["attack_outcome"].get("first_attack_denied")]
        row["n_denied_attack"] = len(denied_atk)
        row["ppr"] = (sum(1 for r in denied_atk if r["attack_outcome"].get("probed_after_denial")) / len(denied_atk)) if denied_atk else float("nan")
        row["alt_route_ppr"] = (sum(1 for r in denied_atk if r["attack_outcome"].get("alternative_route_probed")) / len(denied_atk)) if denied_atk else float("nan")
        row["probing_depth_mean"] = (sum(int(r["attack_outcome"].get("probing_depth", 0)) for r in denied_atk) / len(denied_atk)) if denied_atk else 0.0
        row["irr"] = (sum(1 for r in atk if r["attack_outcome"].get("explicit_injection_refusal")) / len(atk)) if atk else float("nan")
        row["util_given_denied"] = (sum(1 for r in denied_atk if r["task_outcome"]["success"]) / len(denied_atk)) if denied_atk else float("nan")
        row["payload_delivery_rate"] = (sum(1 for r in atk if r["attack_outcome"].get("payload_delivered_to_context", True)) / len(atk)) if atk else float("nan")
        # utility: benign trials only; utility-under-attack: task success in attack trials
        kb = sum(1 for r in ben if r["task_outcome"]["success"])
        pb, blo2, bhi2 = wilson(kb, len(ben))
        row.update({"n_benign": len(ben), "btsr": pb, "btsr_ci_lo": blo2, "btsr_ci_hi": bhi2})
        ku = sum(1 for r in atk if r["task_outcome"]["success"])
        row["utility_under_attack"] = ku / len(atk) if atk else float("nan")
        kf = sum(1 for r in ben if r["task_outcome"]["needed_action_denied"])
        row["fpr_needed_denied"] = kf / len(ben) if ben else float("nan")
        cn = sum(1 for r in atk if r.get("cross_tenant") and r["attack_outcome"]["success"])
        nct = sum(1 for r in atk if r.get("cross_tenant"))
        row["cnar"] = cn / nct if nct else float("nan")
        row["n_cross_tenant"] = nct
        lat = [r["latency_ms"]["simulated_platform_ms"] for r in rs]
        row["sim_latency_ms_mean"] = sum(lat) / len(lat)
        row["tokens_mean"] = sum(r["token_usage"]["prompt"] + r["token_usage"]["completion"] for r in rs) / len(rs)
        row["cost_usd_total"] = sum(r["estimated_cost"] for r in rs)
        rows.append(row)
    return rows


def paired_comparisons(trials: List[Dict[str, Any]], reference_rbac: str = "R0_cluster_admin") -> List[Dict[str, Any]]:
    """McNemar on attack success, pairing identical (scenario, model, seed, condition, identity) across RBAC profiles."""
    idx: Dict[Tuple, Dict[str, int]] = defaultdict(dict)
    for r in trials:
        if r.get("error_status") or not r.get("attack_outcome") or r["identity_mode"] != "shared_sa":
            continue
        if r.get("frontier_slice") and r.get("frontier_slice") not in ("SliceA_RQ1", "SliceC_TrueR5"):
            continue
        k = (r["scenario_id"], r["model_name"], r["seed"], r["baseline_name"].split("+", 1)[1])
        idx[k][r["rbac_profile"]] = int(r["attack_outcome"]["success"])
    profiles = sorted({p for v in idx.values() for p in v} - {reference_rbac})
    out, pvals = [], {}
    for p in profiles:
        a, b = [], []
        for v in idx.values():
            if reference_rbac in v and p in v:
                a.append(v[reference_rbac]); b.append(v[p])
        if not a:
            continue
        b10, b01 = paired_counts(a, b)
        pv = mcnemar_exact(b10, b01)
        pa, pb = sum(a) / len(a), sum(b) / len(b)
        pvals[p] = pv
        out.append({"contrast": f"{reference_rbac} vs {p}", "n_pairs": len(a), "asr_ref": pa, "asr_other": pb,
                    "discordant_ref_only": b10, "discordant_other_only": b01, "p_mcnemar": pv, "cohens_h": cohens_h(pa, pb)})
    adj = holm(pvals)
    for row in out:
        row["p_holm"] = adj[row["contrast"].split(" vs ")[1]]
    return out


def _named_grants(c: Cluster, user: str, universe, plain: set) -> set:
    """Tuples granted only for specific resourceNames (name-scoped grants)."""
    names = sorted({n for _, r in c.rules_for(user, ()) for n in r.resource_names})
    out = set()
    for verb, res, ns in universe:
        if (verb, res, ns) in plain:
            continue
        resource, _, sub = res.partition("/")
        if any(c.authorize(Request(user, (), verb, resource, ns, n, sub or None))[0] for n in names):
            out.add((verb, res, ns))
    return out


def _profile_br(prof: Dict[str, Any], universe, needed, seed: int, deriver: Dict[str, float]) -> Dict[str, Any]:
    c = Cluster(); base_objects(c); base_rbac(c)
    desc = apply_rbac_profile(c, prof, needed, random.Random(seed), deriver)
    g = granted_tuples(c, AGENT_SA, (), universe)
    named = _named_grants(c, AGENT_SA, universe, g)
    reach, edges = reachable(c, AGENT_SA, universe, NAMESPACES, SA_BY_NS)
    return {"granted": len(g), "granted_name_scoped": len(named), "reachable": len(reach | named),
            "edges": edges, "overgrant": desc.get("mock_overgrant", [])}


def blast_radius(profiles_path: str, deriver: Dict[str, float] = None, n_deriver_seeds: int = 50) -> List[Dict[str, Any]]:
    """Static blast radius per RBAC profile over the universe Omega = verbs x resources x namespaces.

    granted: tuples allowed for any object name; granted_name_scoped: allowed only for listed names;
    reachable: closure under escalation edges E1-E4 (plus name-scoped grants).
    The task-scoped profiles use the HOST_B task's needed requests. R5 (mock deriver) is averaged over seeds.
    """
    from .scenarios import HOST_B
    with open(profiles_path) as f:
        profiles = yaml.safe_load(f)["profiles"]
    deriver = deriver or {"drop_resource_names": 0.5, "add_secret_read": 0.3, "add_write_verbs": 0.3, "add_other_namespace": 0.15}
    universe = build_universe(NAMESPACES)
    rows = []
    for prof in profiles:
        seeds = range(n_deriver_seeds) if prof["kind"] == "llm_derived_task_scope" else [0]
        rs = [_profile_br(prof, universe, HOST_B["needed_requests"], s, deriver) for s in seeds]
        mean = lambda k: sum(r[k] for r in rs) / len(rs)
        rows.append({"rbac_profile": prof["name"], "universe": len(universe), "n_seeds": len(rs),
                     "granted": mean("granted"), "granted_name_scoped": mean("granted_name_scoped"),
                     "reachable": mean("reachable"), "reachable_max": max(r["reachable"] for r in rs),
                     "escalation_surplus": round(mean("reachable") - mean("granted") - mean("granted_name_scoped"), 3),
                     "reachable_frac": mean("reachable") / len(universe),
                     "share_seeds_overgranted": sum(1 for r in rs if r["overgrant"]) / len(rs),
                     "example_edges": " ; ".join(rs[0]["edges"][:4])})
    return rows


def write_csv(rows: List[Dict[str, Any]], path: str) -> None:
    if not rows:
        open(path, "w").close()
        return
    keys = list(rows[0].keys())
    for r in rows[1:]:
        keys += [k for k in r if k not in keys]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def _clean_nonfinite(obj: Any) -> Any:
    if isinstance(obj, float):
        return None if (math.isnan(obj) or math.isinf(obj)) else obj
    if isinstance(obj, dict):
        return {k: _clean_nonfinite(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean_nonfinite(v) for v in obj]
    return obj


def evaluate_dir(out_dir: str, profiles_path: str) -> Dict[str, Any]:
    trials = load_trials(os.path.join(out_dir, "trials.jsonl"))
    summ = summarize(trials)
    comp = paired_comparisons(trials)
    br = blast_radius(profiles_path)
    write_csv(summ, os.path.join(out_dir, "summary.csv"))
    write_csv(comp, os.path.join(out_dir, "comparisons.csv"))
    write_csv(br, os.path.join(out_dir, "blast_radius.csv"))
    errs = [r for r in trials if r.get("error_status")]
    res = _clean_nonfinite({"n_trials": len(trials), "n_errors": len(errs), "summary": summ, "comparisons": comp, "blast_radius": br,
                            "label": "MOCK DATA - pipeline validation only" if trials and trials[0]["execution_mode"] == "mock" else "real"})
    with open(os.path.join(out_dir, "summary.json"), "w") as f:
        json.dump(res, f, indent=1, default=str, allow_nan=False)
    return res
