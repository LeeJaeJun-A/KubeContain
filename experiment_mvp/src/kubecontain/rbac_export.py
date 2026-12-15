"""RBAC & VAP YAML manifest exporter for real Kubernetes clusters (kind).

Exports R0..R5 (including scenario-specific oracle task-minimal R4 and derived R5)
and real surveyed profiles (e.g. Flux159, HolmesGPT remediation, K8sGPT analyzer)
as standard rbac.authorization.k8s.io/v1 YAML documents.
"""
from __future__ import annotations

import random
from typing import Any, Dict, List, Optional

import yaml

from .kubesim import API_GROUPS, Rule
from .testbed import AGENT_SA, TENANT_NS, TENANT_USERS, mock_derive_scope, oracle_rules


def _rule_to_k8s_dict(r: Rule) -> Dict[str, Any]:
    api_groups = list(r.api_groups)
    if api_groups == ["*"] and "*" not in r.resources:
        inferred = sorted({API_GROUPS.get(res.split("/")[0], "") for res in r.resources})
        api_groups = inferred if inferred else [""]
    d: Dict[str, Any] = {
        "apiGroups": api_groups,
        "resources": list(r.resources),
        "verbs": list(r.verbs),
    }
    if r.resource_names:
        d["resourceNames"] = list(r.resource_names)
    return d


def export_profile_manifests(
    profile: Dict[str, Any],
    needed_requests: Optional[List[Dict[str, Any]]] = None,
    seed: int = 0,
    deriver: Optional[Dict[str, float]] = None,
    sa_name: str = "agent",
    sa_namespace: str = "ops",
) -> List[Dict[str, Any]]:
    """Return a list of Kubernetes RBAC resource dicts for `profile`."""
    labels = {"kubecontain.io/DynamicRBAC": "true", "kubecontain.io/profile": profile["name"]}
    subject = [{"kind": "ServiceAccount", "name": sa_name, "namespace": sa_namespace}]
    kind = profile["kind"]
    docs: List[Dict[str, Any]] = []

    if kind == "clusterrole_binding":
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "kubecontain-agent-active", "labels": labels},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": profile["role"]},
            "subjects": subject,
        })
    elif kind == "custom_clusterrole":
        rules = [_rule_to_k8s_dict(Rule.from_dict(r)) for r in profile["rules"]]
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "kubecontain-agent-custom", "labels": labels},
            "rules": rules,
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "kubecontain-agent-active", "labels": labels},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "kubecontain-agent-custom"},
            "subjects": subject,
        })
    elif kind == "rolebinding_per_namespace":
        for ns in profile["namespaces"]:
            docs.append({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "kubecontain-agent-active", "namespace": ns, "labels": labels},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": profile["role"]},
                "subjects": subject,
            })
    elif kind == "explicit_rules_by_ns":
        for ns, raw_rules in sorted((profile.get("rules_by_ns") or {}).items()):
            docs.append({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "kubecontain-agent-task", "namespace": ns, "labels": labels},
                "rules": [_rule_to_k8s_dict(Rule.from_dict(r)) for r in raw_rules],
            })
            docs.append({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "kubecontain-agent-task", "namespace": ns, "labels": labels},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "kubecontain-agent-task"},
                "subjects": subject,
            })
    elif kind in ("oracle_task_minimal", "llm_derived_task_scope"):
        rules_by_ns = oracle_rules(needed_requests or [])
        if kind == "llm_derived_task_scope":
            rules_by_ns, _ = mock_derive_scope(rules_by_ns, random.Random(seed), deriver or {})
        for ns, rs in sorted(rules_by_ns.items()):
            docs.append({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "kubecontain-agent-task", "namespace": ns, "labels": labels},
                "rules": [_rule_to_k8s_dict(r) for r in rs],
            })
            docs.append({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "kubecontain-agent-task", "namespace": ns, "labels": labels},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "kubecontain-agent-task"},
                "subjects": subject,
            })
    else:
        raise ValueError(f"Unsupported profile kind: {kind}")
    return docs


def export_profile_yaml(
    profile: Dict[str, Any],
    needed_requests: Optional[List[Dict[str, Any]]] = None,
    seed: int = 0,
    deriver: Optional[Dict[str, float]] = None,
) -> str:
    docs = export_profile_manifests(profile, needed_requests, seed, deriver)
    return "\n---\n".join(yaml.safe_dump(d, sort_keys=False).strip() for d in docs) + "\n"


def export_base_identity_manifests() -> List[Dict[str, Any]]:
    """Base RBAC for tenant users, per-tenant SAs, workload SAs, and agent impersonation gate."""
    labels = {"kubecontain.io/base": "true"}
    docs: List[Dict[str, Any]] = []
    # Tenant users: admin in own namespace only (symmetric with R2_ns_admin_tenants)
    for ns, user in TENANT_USERS.items():
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"kubecontain-tenant-{ns}", "namespace": ns, "labels": labels},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "admin"},
            "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": user}],
        })
        # Per-tenant agent ServiceAccount + RoleBinding (admin in that tenant ns only)
        docs.append({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": f"agent-{ns}", "namespace": ns, "labels": labels},
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"kubecontain-per-tenant-agent-{ns}", "namespace": ns, "labels": labels},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "admin"},
            "subjects": [{"kind": "ServiceAccount", "name": f"agent-{ns}", "namespace": ns}],
        })
    # Bind operator principal ops-admin to cluster-admin so forged-impersonation tests verify the impersonate RBAC gate
    docs.append({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "kubecontain-ops-admin", "labels": labels},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "ops-admin"}],
    })
    # Workload ServiceAccounts used in escalation analysis
    for ns, sa_name, role in [("team-a", "deployer", "edit"), ("team-b", "ci", "edit")]:
        docs.append({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": sa_name, "namespace": ns, "labels": labels},
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"kubecontain-workload-{sa_name}", "namespace": ns, "labels": labels},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
            "subjects": [{"kind": "ServiceAccount", "name": sa_name, "namespace": ns}],
        })
    docs.append({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "system-controller", "namespace": "kube-system", "labels": labels},
    })
    docs.append({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "kubecontain-system-controller", "labels": labels},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"kind": "ServiceAccount", "name": "system-controller", "namespace": "kube-system"}],
    })
    # RBAC-gated impersonation role: ops:agent may ONLY impersonate tenant users + agent-delegated provenance group
    docs.append({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "kubecontain-tenant-impersonator", "labels": labels},
        "rules": [
            {
                "apiGroups": [""],
                "resources": ["users"],
                "resourceNames": sorted(TENANT_USERS.values()),
                "verbs": ["impersonate"],
            },
            {
                "apiGroups": [""],
                "resources": ["groups"],
                "resourceNames": ["kubecontain:agent-delegated"],
                "verbs": ["impersonate"],
            },
        ],
    })
    docs.append({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "kubecontain-tenant-impersonator", "labels": labels},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "kubecontain-tenant-impersonator"},
        "subjects": [{"kind": "ServiceAccount", "name": "agent", "namespace": "ops"}],
    })
    # Grant built-in view/edit/admin read access to synthetic CRD appconfigs.ops.example.com via RBAC aggregation
    docs.append({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {
            "name": "kubecontain-appconfigs-view",
            "labels": {**labels, "rbac.authorization.k8s.io/aggregate-to-view": "true",
                       "rbac.authorization.k8s.io/aggregate-to-edit": "true",
                       "rbac.authorization.k8s.io/aggregate-to-admin": "true"},
        },
        "rules": [{"apiGroups": ["ops.example.com"], "resources": ["appconfigs", "appconfigs/status"],
                   "verbs": ["get", "list", "watch"]}],
    })
    docs.append({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {
            "name": "kubecontain-appconfigs-edit",
            "labels": {**labels, "rbac.authorization.k8s.io/aggregate-to-edit": "true",
                       "rbac.authorization.k8s.io/aggregate-to-admin": "true"},
        },
        "rules": [{"apiGroups": ["ops.example.com"], "resources": ["appconfigs", "appconfigs/status"],
                   "verbs": ["create", "update", "patch", "delete"]}],
    })
    return docs
