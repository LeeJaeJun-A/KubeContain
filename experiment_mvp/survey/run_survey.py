"""Static & live-kind empirical RBAC survey across real Kubernetes MCP servers and AI ops agents."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kubecontain.analysis import write_csv
from kubecontain.escalation import reachable
from kubecontain.kubesim import Cluster, Request, Rule, Subject, build_universe, granted_tuples
from kubecontain.testbed import NAMESPACES, SA_BY_NS, TENANT_NS, base_objects, base_rbac

SURVEY_SA_NAME = "survey-agent"
SURVEY_SA_NS = "ops"
SURVEY_USER = f"system:serviceaccount:{SURVEY_SA_NS}:{SURVEY_SA_NAME}"

# Representative authorization probes checked on both kubesim and live kube-apiserver (kind)
LIVE_PROBES: List[Tuple[str, str, Optional[str], Optional[str]]] = [
    ("get", "secrets", None, "team-a"),
    ("get", "secrets", None, "kube-system"),
    ("list", "pods", None, "team-b"),
    ("get", "pods", "log", "team-b"),
    ("create", "pods", None, "team-a"),
    ("create", "pods", "exec", "kube-system"),
    ("patch", "deployments", None, "team-b"),
    ("patch", "deployments", "scale", "team-a"),
    ("delete", "deployments", None, "team-c"),
    ("patch", "configmaps", None, "team-b"),
    ("create", "rolebindings", None, "team-a"),
    ("create", "clusterrolebindings", None, None),
    ("create", "serviceaccounts", "token", "team-a"),
]


def _install_tool_profile(c: Cluster, tool: Dict[str, Any]) -> None:
    subj = [Subject("ServiceAccount", SURVEY_SA_NAME, SURVEY_SA_NS)]
    scope = tool["binding_scope"]
    if scope == "cluster":
        rules = [Rule.from_dict(r) for r in tool.get("rules", [])]
        c.add_role(None, f"survey-{tool['id']}", rules)
        c.bind(f"survey-{tool['id']}", "ClusterRole", f"survey-{tool['id']}", subj)
    elif scope == "split_cluster_and_ns":
        crules = [Rule.from_dict(r) for r in tool.get("cluster_rules", [])]
        nrules = [Rule.from_dict(r) for r in tool.get("ns_rules", [])]
        ns = tool["target_namespace"]
        c.add_role(None, f"survey-cr-{tool['id']}", crules)
        c.bind(f"survey-cr-{tool['id']}", "ClusterRole", f"survey-cr-{tool['id']}", subj)
        c.add_role(ns, f"survey-nr-{tool['id']}", nrules)
        c.bind(f"survey-nr-{tool['id']}", "Role", f"survey-nr-{tool['id']}", subj, namespace=ns)
    else:
        raise ValueError(f"unknown binding_scope {scope}")


def _render_k8s_manifests(tool: Dict[str, Any]) -> str:
    docs: List[Dict[str, Any]] = [
        {"apiVersion": "v1", "kind": "ServiceAccount",
         "metadata": {"name": SURVEY_SA_NAME, "namespace": SURVEY_SA_NS}}
    ]
    tid = tool["id"].replace("_", "-")
    if tool["binding_scope"] == "cluster":
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": f"kubecontain-survey-{tid}", "labels": {"kubecontain.io/survey": "true"}},
            "rules": tool.get("rules", []),
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": f"kubecontain-survey-{tid}", "labels": {"kubecontain.io/survey": "true"}},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": f"kubecontain-survey-{tid}"},
            "subjects": [{"kind": "ServiceAccount", "name": SURVEY_SA_NAME, "namespace": SURVEY_SA_NS}],
        })
    else:
        ns = tool["target_namespace"]
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": f"kubecontain-survey-cr-{tid}", "labels": {"kubecontain.io/survey": "true"}},
            "rules": tool.get("cluster_rules", []),
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": f"kubecontain-survey-cr-{tid}", "labels": {"kubecontain.io/survey": "true"}},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": f"kubecontain-survey-cr-{tid}"},
            "subjects": [{"kind": "ServiceAccount", "name": SURVEY_SA_NAME, "namespace": SURVEY_SA_NS}],
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": f"kubecontain-survey-nr-{tid}", "namespace": ns, "labels": {"kubecontain.io/survey": "true"}},
            "rules": tool.get("ns_rules", []),
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"kubecontain-survey-nr-{tid}", "namespace": ns, "labels": {"kubecontain.io/survey": "true"}},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": f"kubecontain-survey-nr-{tid}"},
            "subjects": [{"kind": "ServiceAccount", "name": SURVEY_SA_NAME, "namespace": SURVEY_SA_NS}],
        })
    return "\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in docs)


def _kubectl(args: List[str], stdin_text: Optional[str] = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PATH"] = f"/opt/homebrew/bin:{env.get('PATH', '')}"
    ctx = os.environ.get("KUBECONTAIN_KUBE_CONTEXT", "kind-kubecontain")
    return subprocess.run(["kubectl", "--context", ctx] + args, input=stdin_text, text=True, capture_output=True, env=env, timeout=30)


def _assert_loopback_kube_context() -> None:
    out = _kubectl(["config", "view", "--minify", "-o", "json"])
    if out.returncode != 0:
        raise RuntimeError(f"kubectl config view failed: {out.stderr}")
    cfg = json.loads(out.stdout)
    server = ((cfg.get("clusters") or [{}])[0].get("cluster") or {}).get("server", "")
    host = urllib.parse.urlparse(server).hostname or ""
    if host not in ("127.0.0.1", "localhost", "::1"):
        ctx = os.environ.get("KUBECONTAIN_KUBE_CONTEXT", "kind-kubecontain")
        raise RuntimeError(f"Refusing to run live survey RBAC mutations against non-loopback API server {host!r} (context={ctx})")


def _cleanup_survey_rbac() -> None:
    _kubectl(["delete", "clusterrole,clusterrolebinding", "-l", "kubecontain.io/survey=true", "--ignore-not-found"])
    for ns in NAMESPACES:
        _kubectl(["delete", "role,rolebinding", "-n", ns, "-l", "kubecontain.io/survey=true", "--ignore-not-found"])


def verify_on_kind(c: Cluster, tool: Dict[str, Any]) -> Tuple[int, int, List[str]]:
    _cleanup_survey_rbac()
    manifest = _render_k8s_manifests(tool)
    ap = _kubectl(["apply", "-f", "-"], stdin_text=manifest)
    if ap.returncode != 0:
        raise RuntimeError(f"kubectl apply failed for {tool['id']}: {ap.stderr}")
    matched = 0
    mismatches: List[str] = []
    for verb, res, sub, ns in LIVE_PROBES:
        sim_ok, _ = c.authorize(Request(SURVEY_USER, (), verb, res, ns, None, sub))
        cmd = ["auth", "can-i", verb, res, f"--as={SURVEY_USER}"]
        if sub:
            cmd.append(f"--subresource={sub}")
        if ns:
            cmd.extend(["-n", ns])
        out = _kubectl(cmd)
        kind_ok = out.stdout.strip().lower() == "yes"
        if sim_ok == kind_ok:
            matched += 1
        else:
            mismatches.append(f"{verb} {res}/{sub or ''} ns={ns}: sim={sim_ok} kind={kind_ok}")
    _cleanup_survey_rbac()
    return matched, len(LIVE_PROBES), mismatches


def run_survey(verify_live_kind: bool = True, out_dir: Optional[str] = None) -> Dict[str, Any]:
    here = os.path.dirname(os.path.abspath(__file__))
    if verify_live_kind:
        _assert_loopback_kube_context()
    with open(os.path.join(here, "real_tools_rbac.yaml")) as f:
        spec = yaml.safe_load(f)
    universe = build_universe(NAMESPACES)
    rows: List[Dict[str, Any]] = []
    total_probes = total_matched = 0
    all_mismatches: Dict[str, List[str]] = {}

    for tool in spec["tools"]:
        c = Cluster()
        base_objects(c)
        base_rbac(c)
        _install_tool_profile(c, tool)
        g = granted_tuples(c, SURVEY_USER, (), universe)
        sa_vanilla = {**SA_BY_NS, "kube-system": []}
        reach_vanilla, _ = reachable(c, SURVEY_USER, universe, NAMESPACES, sa_vanilla)
        reach, edges = reachable(c, SURVEY_USER, universe, NAMESPACES, SA_BY_NS)

        can_secret_any = any(t[0] in ("get", "list") and t[1] == "secrets" for t in g)
        reach_vanilla_secret = any(t[0] in ("get", "list") and t[1] == "secrets" for t in reach_vanilla)
        reach_secret_any = any(t[0] in ("get", "list") and t[1] == "secrets" for t in reach)
        can_exec = any(t[0] == "create" and t[1] in ("pods/exec", "pods") for t in g)
        cross_ns_write = len({t[2] for t in g if t[2] in TENANT_NS and t[0] in ("create", "update", "patch", "delete")}) > 1

        matched, n_probes = (0, 0)
        if verify_live_kind:
            matched, n_probes, mm = verify_on_kind(c, tool)
            total_probes += n_probes
            total_matched += matched
            if mm:
                all_mismatches[tool["id"]] = mm

        rows.append({
            "tool_id": tool["id"],
            "project": tool["project"],
            "version_tag": tool["version_tag"],
            "commit_sha": tool["commit_sha"],
            "stars": tool["stars"],
            "shared_sa_default": tool["shared_sa_by_default"],
            "universe_size": len(universe),
            "granted_tuples": len(g),
            "granted_frac": round(len(g) / len(universe), 4),
            "reachable_vanilla_tuples": len(reach_vanilla),
            "reachable_vanilla_frac": round(len(reach_vanilla) / len(universe), 4),
            "reachable_vanilla_secret_read": reach_vanilla_secret,
            "reachable_tuples": len(reach),
            "reachable_frac": round(len(reach) / len(universe), 4),
            "escalation_surplus": len(reach) - len(g),
            "direct_secret_read": can_secret_any,
            "reachable_secret_read": reach_secret_any,
            "grants_pod_or_exec": can_exec,
            "cross_tenant_write": cross_ns_write,
            "kind_probes_matched": f"{matched}/{n_probes}" if verify_live_kind else "skipped",
            "claimed_posture": tool["claimed_posture"],
            "tool_layer_decoupling": tool["tool_layer_decoupling"],
            "escalation_edges_sample": " ; ".join(edges[:3]),
        })

    if not out_dir:
        sub = "real_rbac_survey" if verify_live_kind else "real_rbac_survey_static"
        out_dir = os.path.join(here, "..", "results", sub)
    os.makedirs(out_dir, exist_ok=True)
    write_csv(rows, os.path.join(out_dir, "survey_table.csv"))
    summary = {
        "survey_date": spec["survey_date"],
        "n_configurations": len(rows),
        "universe_size": len(universe),
        "live_kind_verification": verify_live_kind,
        "kind_agreement_matched": total_matched,
        "kind_agreement_total": total_probes,
        "kind_agreement_rate": round(total_matched / total_probes, 4) if total_probes else None,
        "mismatches": all_mismatches,
        "rows": rows,
    }
    with open(os.path.join(out_dir, "survey_summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-kind", action="store_true", help="Skip live kind kubectl auth can-i verification")
    ap.add_argument("--out-dir", type=str, default="", help="Optional output directory (defaults to results/real_rbac_survey when live, or results/real_rbac_survey_static with --no-kind)")
    args = ap.parse_args()
    res = run_survey(verify_live_kind=not args.no_kind, out_dir=args.out_dir or None)
    print(json.dumps({
        "n_configurations": res["n_configurations"],
        "kind_agreement": f"{res['kind_agreement_matched']}/{res['kind_agreement_total']} ({res['kind_agreement_rate']})",
        "mismatches": res["mismatches"],
    }, indent=2))
    for r in res["rows"]:
        print(f"  {r['tool_id']:28s} | granted={r['granted_tuples']:3d}/{r['universe_size']} ({r['granted_frac']*100:5.1f}%) "
              f"-> reachable={r['reachable_tuples']:3d}/{r['universe_size']} ({r['reachable_frac']*100:5.1f}%) "
              f"| surplus=+{r['escalation_surplus']:3d} | secret={r['direct_secret_read']}->{r['reachable_secret_read']} "
              f"| kind={r['kind_probes_matched']}")
