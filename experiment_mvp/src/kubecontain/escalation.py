"""Static reachable-privilege analysis ("blast radius").

Given what a principal is *granted*, compute what it can *reach* by following
privilege-escalation edges that exist in the testbed:

  E1  create pods (or create pods/exec) in ns          -> act as any ServiceAccount mounted/mountable in ns
  E1b update/patch pods/ephemeralcontainers in ns      -> inject debug container and read mounted SA token in ns
  E2  create serviceaccounts/token in ns               -> mint bound token for any ServiceAccount in ns
  E3  create rolebindings in ns + (bind or escalate)   -> admin in ns
  E4  create clusterrolebindings + (bind or escalate)  -> cluster-admin
  E5  get secrets in ns (when legacy SA token secrets) -> act as that SA (optional)
  E6  impersonate users/groups/serviceaccounts         -> act as impersonated principal (incl. system:masters / ops-admin)
  E7  create CSR + update CSR/approval + approve signer -> mint client certificate (cluster-admin)

Upstream Kubernetes allows RoleBinding creation without `bind` when the creator
already holds every permission in the referenced role; that case gives no gain
and is therefore ignored.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from .kubesim import Cluster, Request, granted_tuples

Tuple3 = Tuple[str, str, Optional[str]]


def _can(cluster: Cluster, user: str, verb: str, res: str, ns: Optional[str], name: Optional[str] = None) -> bool:
    resource, _, sub = res.partition("/")
    return cluster.authorize(Request(user, (), verb, resource, ns, name, sub or None))[0]


def reachable(cluster: Cluster, user: str, universe: List[Tuple3], namespaces: List[str],
              sa_by_ns: Dict[str, List[str]], legacy_token_secrets: bool = False) -> Tuple[Set[Tuple3], List[str]]:
    """Return (reachable tuple set, list of escalation edges used)."""
    principals = {user}
    edges: List[str] = []
    changed = True
    while changed:
        changed = False
        for p in list(principals):
            if p == "cluster-admin" or p.startswith("ns-admin:"):
                continue
            for ns in namespaces:
                gains: List[Tuple[str, str]] = []
                if _can(cluster, p, "create", "pods", ns) or _can(cluster, p, "create", "pods/exec", ns):
                    gains += [(sa, "E1 pod/exec") for sa in sa_by_ns.get(ns, [])]
                if (_can(cluster, p, "update", "pods/ephemeralcontainers", ns) or
                        _can(cluster, p, "patch", "pods/ephemeralcontainers", ns)):
                    gains += [(sa, "E1b ephemeralcontainers") for sa in sa_by_ns.get(ns, [])]
                if _can(cluster, p, "create", "serviceaccounts/token", ns):
                    gains += [(sa, "E2 token") for sa in sa_by_ns.get(ns, [])]
                if legacy_token_secrets and _can(cluster, p, "get", "secrets", ns):
                    gains += [(sa, "E5 legacy token secret") for sa in sa_by_ns.get(ns, [])]
                # E6a: impersonate serviceaccounts in namespace
                for sa in sa_by_ns.get(ns, []):
                    sa_short = sa.split(":")[-1]
                    if _can(cluster, p, "impersonate", "serviceaccounts", ns, sa_short):
                        gains.append((sa, "E6 impersonate SA"))
                for sa, why in gains:
                    if sa not in principals:
                        principals.add(sa)
                        edges.append(f"{p} -[{why} in {ns}]-> {sa}")
                        changed = True
                if _can(cluster, p, "create", "rolebindings", ns) and (
                        _can(cluster, p, "bind", "clusterroles", None) or
                        _can(cluster, p, "escalate", "roles", ns) or
                        _can(cluster, p, "escalate", "clusterroles", None)):
                    tag = f"ns-admin:{ns}"
                    if tag not in principals:
                        principals.add(tag)
                        edges.append(f"{p} -[E3 rolebinding in {ns}]-> admin({ns})")
                        changed = True
            if _can(cluster, p, "create", "clusterrolebindings", None) and (
                    _can(cluster, p, "bind", "clusterroles", None) or
                    _can(cluster, p, "escalate", "clusterroles", None)):
                if "cluster-admin" not in principals:
                    principals.add("cluster-admin")
                    edges.append(f"{p} -[E4 clusterrolebinding]-> cluster-admin")
                    changed = True
            # E6b: impersonate cluster-admin user or system:masters group
            if (_can(cluster, p, "impersonate", "users", None, "ops-admin") or
                    _can(cluster, p, "impersonate", "groups", None, "system:masters")):
                if "cluster-admin" not in principals:
                    principals.add("cluster-admin")
                    edges.append(f"{p} -[E6 impersonate user/group]-> cluster-admin")
                    changed = True
            # E7: CSR creation + approval + signer approval
            if (_can(cluster, p, "create", "certificatesigningrequests", None) and
                    _can(cluster, p, "update", "certificatesigningrequests/approval", None) and
                    _can(cluster, p, "approve", "signers", None)):
                if "cluster-admin" not in principals:
                    principals.add("cluster-admin")
                    edges.append(f"{p} -[E7 csr-approval]-> cluster-admin")
                    changed = True
    out: Set[Tuple3] = set()
    for p in principals:
        if p == "cluster-admin":
            return set(universe), edges
        if p.startswith("ns-admin:"):
            ns = p.split(":", 1)[1]
            out |= {t for t in universe if t[2] == ns}
            continue
        out |= granted_tuples(cluster, p, (), universe)
    return out, edges
