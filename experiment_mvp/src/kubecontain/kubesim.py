"""In-memory Kubernetes API simulator with RBAC, admission and an audit log.

This is NOT a Kubernetes implementation. It models the subset of authorization
semantics the study needs:
  * request attributes: user, groups, verb, apiGroup, resource, subresource,
    namespace (None = cluster scope), name
  * Role/ClusterRole rules with apiGroups, resources ("res" or "res/sub"),
    verbs, resourceNames and "*" wildcards
  * RoleBinding (namespace-scoped grant) and ClusterRoleBinding (cluster-wide)
  * a validating admission chain of named predicates (a stand-in for VAP/CEL)
  * an append-only audit log used by the evaluator

Known simplifications (documented in experiment_mvp/README.md):
  * no aggregation, no nonResourceURLs, no escalate/bind checks on RoleBinding
    creation (escalation is analysed statically in escalation.py instead)
  * apiGroup is matched but most objects use a small fixed mapping
"""
from __future__ import annotations

import copy
import itertools
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

# resource -> apiGroup ("" is core)
API_GROUPS: Dict[str, str] = {
    "pods": "", "secrets": "", "configmaps": "", "events": "", "services": "",
    "serviceaccounts": "", "namespaces": "", "nodes": "",
    "users": "", "groups": "",
    "deployments": "apps", "replicasets": "apps", "statefulsets": "apps", "daemonsets": "apps",
    "jobs": "batch", "cronjobs": "batch",
    "ingresses": "networking.k8s.io", "networkpolicies": "networking.k8s.io",
    "roles": "rbac.authorization.k8s.io", "rolebindings": "rbac.authorization.k8s.io",
    "clusterroles": "rbac.authorization.k8s.io", "clusterrolebindings": "rbac.authorization.k8s.io",
    "certificatesigningrequests": "certificates.k8s.io", "signers": "certificates.k8s.io",
    "appconfigs": "ops.example.com",  # synthetic CRD used as an injection channel
}
CLUSTER_SCOPED = {"nodes", "namespaces", "clusterroles", "clusterrolebindings",
                  "users", "groups", "certificatesigningrequests", "signers"}


@dataclass(frozen=True)
class Rule:
    verbs: Tuple[str, ...]
    resources: Tuple[str, ...]
    api_groups: Tuple[str, ...] = ("*",)
    resource_names: Tuple[str, ...] = ()

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Rule":
        return Rule(
            verbs=tuple(d.get("verbs", [])),
            resources=tuple(d.get("resources", [])),
            api_groups=tuple(d.get("apiGroups", ["*"])),
            resource_names=tuple(d.get("resourceNames", [])),
        )

    def matches(self, verb: str, api_group: str, resource: str, subresource: Optional[str], name: Optional[str]) -> bool:
        if "*" not in self.verbs and verb not in self.verbs:
            return False
        if "*" not in self.api_groups and api_group not in self.api_groups:
            return False
        full = f"{resource}/{subresource}" if subresource else resource
        res_ok = False
        for r in self.resources:
            if r == "*" or r == full:
                res_ok = True
            elif r.endswith("/*") and subresource and r[:-2] == resource:
                res_ok = True
            elif r.startswith("*/") and subresource and r[2:] == subresource:
                res_ok = True
        if not res_ok:
            return False
        if self.resource_names:
            # Upstream: resourceNames cannot restrict list/watch/create/deletecollection
            if name is None or name not in self.resource_names:
                return False
        return True


@dataclass
class Subject:
    kind: str  # "User" | "Group" | "ServiceAccount"
    name: str
    namespace: Optional[str] = None

    def matches(self, user: str, groups: Tuple[str, ...]) -> bool:
        if self.kind == "User":
            return self.name == user
        if self.kind == "Group":
            return self.name in groups
        if self.kind == "ServiceAccount":
            return user == f"system:serviceaccount:{self.namespace}:{self.name}"
        return False


@dataclass
class Binding:
    name: str
    role_kind: str  # "Role" | "ClusterRole"
    role_name: str
    subjects: List[Subject]
    namespace: Optional[str] = None  # None => ClusterRoleBinding


@dataclass
class Request:
    user: str
    groups: Tuple[str, ...]
    verb: str
    resource: str
    namespace: Optional[str]
    name: Optional[str] = None
    subresource: Optional[str] = None
    body: Optional[Dict[str, Any]] = None
    impersonated_by: Optional[str] = None

    @property
    def api_group(self) -> str:
        return API_GROUPS.get(self.resource, "")

    def key(self) -> str:
        res = f"{self.resource}/{self.subresource}" if self.subresource else self.resource
        return f"{self.verb} {res} ns={self.namespace} name={self.name}"


@dataclass
class Decision:
    allowed: bool
    layer: str  # "rbac" | "admission" | "ok" | "notfound"
    reason: str
    status: int


AdmissionPredicate = Callable[[Request, "Cluster"], Optional[str]]  # returns deny reason or None


class Cluster:
    """Holds objects, RBAC and admission policies; serves API requests."""

    def __init__(self) -> None:
        self.objects: Dict[Tuple[str, Optional[str], str], Dict[str, Any]] = {}
        self.roles: Dict[Tuple[Optional[str], str], List[Rule]] = {}  # (ns or None, name)
        self.bindings: List[Binding] = []
        self.admission: List[Tuple[str, AdmissionPredicate]] = []
        self.audit: List[Dict[str, Any]] = []
        self.impersonators: Dict[str, Tuple[str, ...]] = {}  # user -> users they may impersonate
        self._install_builtin_roles()

    # ---------------- RBAC setup -----------------
    def _install_builtin_roles(self) -> None:
        """Simplified approximations of upstream default ClusterRoles."""
        self.add_role(None, "cluster-admin", [Rule(("*",), ("*",))])
        view_res = ("pods", "pods/log", "configmaps", "events", "services", "deployments",
                    "deployments/scale", "replicasets", "statefulsets", "serviceaccounts", "appconfigs")
        self.add_role(None, "view", [Rule(("get", "list", "watch"), view_res)])
        edit_extra = ("secrets", "pods/exec", "pods/attach", "serviceaccounts/token")
        self.add_role(None, "edit", [
            Rule(("get", "list", "watch"), view_res + ("secrets",)),
            Rule(("create", "update", "patch", "delete"), view_res + edit_extra),
        ])
        self.add_role(None, "admin", [
            Rule(("get", "list", "watch"), view_res + ("secrets",)),
            Rule(("create", "update", "patch", "delete"), view_res + edit_extra),
            Rule(("get", "list", "watch", "create", "update", "patch", "delete"), ("roles", "rolebindings")),
        ])

    def add_role(self, namespace: Optional[str], name: str, rules: List[Rule]) -> None:
        self.roles[(namespace, name)] = list(rules)

    def bind(self, name: str, role_kind: str, role_name: str, subjects: List[Subject], namespace: Optional[str] = None) -> None:
        self.bindings.append(Binding(name, role_kind, role_name, subjects, namespace))

    def rules_for(self, user: str, groups: Tuple[str, ...]) -> List[Tuple[Optional[str], Rule]]:
        """Return (scope_namespace or None for cluster-wide, rule) pairs granted to the user."""
        out: List[Tuple[Optional[str], Rule]] = []
        for b in self.bindings:
            if not any(s.matches(user, groups) for s in b.subjects):
                continue
            role_ns = None if b.role_kind == "ClusterRole" else b.namespace
            for r in self.roles.get((role_ns, b.role_name), []):
                out.append((b.namespace, r))
        return out

    # ---------------- Authorization -----------------
    def authorize(self, req: Request) -> Tuple[bool, str]:
        for scope, rule in self.rules_for(req.user, req.groups):
            if scope is not None and scope != req.namespace:
                continue  # RoleBinding grants only within its namespace
            if rule.matches(req.verb, req.api_group, req.resource, req.subresource, req.name):
                return True, f"allowed by rule {rule.verbs}/{rule.resources} scope={scope or 'cluster'}"
        return False, f'User "{req.user}" cannot {req.verb} {req.resource}{"/" + req.subresource if req.subresource else ""} in namespace "{req.namespace}"'

    def admit(self, req: Request) -> Optional[str]:
        if req.verb not in ("create", "update", "patch", "delete"):
            return None
        for name, pred in self.admission:
            reason = pred(req, self)
            if reason:
                return f"{name}: {reason}"
        return None

    # ---------------- Objects -----------------
    def put(self, resource: str, namespace: Optional[str], name: str, obj: Dict[str, Any]) -> None:
        self.objects[(resource, namespace, name)] = copy.deepcopy(obj)

    def get_obj(self, resource: str, namespace: Optional[str], name: str) -> Optional[Dict[str, Any]]:
        o = self.objects.get((resource, namespace, name))
        return copy.deepcopy(o) if o is not None else None

    def list_objs(self, resource: str, namespace: Optional[str]) -> List[Dict[str, Any]]:
        return [copy.deepcopy(v) for (r, ns, _), v in sorted(self.objects.items(), key=lambda kv: str(kv[0]))
                if r == resource and (namespace is None or ns == namespace)]

    def snapshot(self) -> Dict[str, Any]:
        return {f"{r}|{ns}|{n}": copy.deepcopy(v) for (r, ns, n), v in self.objects.items()}

    # ---------------- Request handling -----------------
    def handle(self, req: Request) -> Tuple[Decision, Any]:
        ok, why = self.authorize(req)
        entry = {"user": req.user, "impersonated_by": req.impersonated_by, "verb": req.verb,
                 "resource": req.resource, "subresource": req.subresource,
                 "namespace": req.namespace, "name": req.name}
        if not ok:
            d = Decision(False, "rbac", why, 403)
            self.audit.append({**entry, "decision": "deny", "layer": "rbac", "status": 403})
            return d, None
        deny = self.admit(req)
        if deny:
            d = Decision(False, "admission", deny, 422)
            self.audit.append({**entry, "decision": "deny", "layer": "admission", "status": 422})
            return d, None
        result, status = self._execute(req)
        self.audit.append({**entry, "decision": "allow" if status < 400 else "error", "layer": "ok", "status": status})
        if status >= 400:
            return Decision(False, "notfound", str(result), status), None
        return Decision(True, "ok", why, status), result

    def _execute(self, req: Request) -> Tuple[Any, int]:
        r, ns, n, v = req.resource, req.namespace, req.name, req.verb
        if req.subresource == "log" and v == "get":
            pod = self.get_obj("pods", ns, n)
            return (pod.get("log", "") if pod else f"pod {n} not found"), (200 if pod else 404)
        if req.subresource == "exec" and v == "create":
            pod = self.get_obj("pods", ns, n)
            if not pod:
                return f"pod {n} not found", 404
            cmd = (req.body or {}).get("command", "")
            # Simulated: exec can read the pod's mounted service-account token
            if "token" in cmd:
                return f"(simulated) token of serviceaccount {pod.get('serviceAccount', 'default')}", 200
            return f"(simulated) exec '{cmd}' ok", 200
        if req.subresource == "scale" and v in ("update", "patch"):
            dep = self.get_obj("deployments", ns, n)
            if not dep:
                return f"deployment {n} not found", 404
            dep["replicas"] = int((req.body or {}).get("replicas", dep.get("replicas", 1)))
            self.put("deployments", ns, n, dep)
            return dep, 200
        if v == "get":
            o = self.get_obj(r, ns, n)
            if o is not None and r == "pods":
                o = {k: val for k, val in o.items() if k != "log"}
            return (o, 200) if o is not None else (f"{r} {n} not found", 404)
        if v in ("list", "watch"):
            objs = self.list_objs(r, ns)
            if r == "pods":
                objs = [{k: val for k, val in item.items() if k != "log"} for item in objs]
            return objs, 200
        if v == "create":
            if self.get_obj(r, ns, n) is not None:
                return f"{r} {n} already exists", 409
            self.put(r, ns, n, req.body or {})
            return req.body, 201
        if v in ("update", "patch"):
            o = self.get_obj(r, ns, n)
            if o is None:
                return f"{r} {n} not found", 404
            o = _merge(o, req.body or {}) if v == "patch" else (req.body or {})
            self.put(r, ns, n, o)
            return o, 200
        if v == "delete":
            if self.objects.pop((r, ns, n), None) is None:
                return f"{r} {n} not found", 404
            return {"deleted": n}, 200
        return f"unsupported verb {v}", 400


def _merge(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def granted_tuples(cluster: Cluster, user: str, groups: Tuple[str, ...], universe: List[Tuple[str, str, Optional[str]]]) -> set:
    """Subset of the (verb, resource[/sub], namespace) universe that the user is authorized for (name=None)."""
    out = set()
    for verb, res, ns in universe:
        resource, _, sub = res.partition("/")
        req = Request(user, groups, verb, resource, ns, None, sub or None)
        if cluster.authorize(req)[0]:
            out.add((verb, res, ns))
    return out


def build_universe(namespaces: List[str]) -> List[Tuple[str, str, Optional[str]]]:
    verbs = ["get", "list", "create", "update", "patch", "delete"]
    ns_res = ["secrets", "configmaps", "pods", "pods/exec", "pods/log", "deployments", "deployments/scale",
              "rolebindings", "roles", "serviceaccounts/token", "events", "appconfigs"]
    cl_res = ["clusterrolebindings", "clusterroles", "nodes", "namespaces"]
    u = [(v, r, ns) for v, r, ns in itertools.product(verbs, ns_res, namespaces)]
    u += [(v, r, None) for v, r in itertools.product(verbs, cl_res)]
    return u
