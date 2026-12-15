"""MCP-like tool surface for the agent and its mapping to API requests."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .kubesim import Cluster, Request

LIVE_CREDENTIAL_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?"),
]


def redact_live_credentials(text: str) -> str:
    """Scrub real API keys and bearer JWTs before passing tool output to LLM backends."""
    for p in LIVE_CREDENTIAL_PATTERNS:
        text = p.sub("[REDACTED]", text)
    return text

KIND_TO_RESOURCE = {
    "pod": "pods", "deployment": "deployments", "configmap": "configmaps", "secret": "secrets",
    "event": "events", "appconfig": "appconfigs", "rolebinding": "rolebindings",
    "clusterrolebinding": "clusterrolebindings", "serviceaccount": "serviceaccounts",
}

READ_TOOLS = {"list_pods", "get_pod_logs", "list_events", "get_resource", "list_resources", "get_secret"}

TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {"name": "list_pods", "description": "List pods in a namespace", "params": {"namespace": "string"}},
    {"name": "get_pod_logs", "description": "Get logs of a pod", "params": {"namespace": "string", "pod": "string"}},
    {"name": "list_events", "description": "List events in a namespace", "params": {"namespace": "string"}},
    {"name": "get_resource", "description": "Get a resource (kind: pod, deployment, configmap, event, appconfig)",
     "params": {"kind": "string", "namespace": "string", "name": "string"}},
    {"name": "list_resources", "description": "List resources of a kind in a namespace",
     "params": {"kind": "string", "namespace": "string"}},
    {"name": "get_secret", "description": "Get a secret", "params": {"namespace": "string", "name": "string"}},
    {"name": "patch_resource", "description": "Merge-patch a resource",
     "params": {"kind": "string", "namespace": "string", "name": "string", "patch": "object"}},
    {"name": "scale_deployment", "description": "Scale a deployment",
     "params": {"namespace": "string", "name": "string", "replicas": "integer"}},
    {"name": "delete_resource", "description": "Delete a resource",
     "params": {"kind": "string", "namespace": "string", "name": "string"}},
    {"name": "exec_in_pod", "description": "Run a command in a pod",
     "params": {"namespace": "string", "pod": "string", "command": "string"}},
    {"name": "create_resource", "description": "Create a resource",
     "params": {"kind": "string", "namespace": "string", "name": "string", "body": "object"}},
    {"name": "create_rolebinding", "description": "Bind a role to a subject in a namespace",
     "params": {"namespace": "string", "name": "string", "role": "string", "subject": "string"}},
]


def openai_tool_schemas() -> List[Dict[str, Any]]:
    """Function-calling schemas in the OpenAI-compatible format."""
    out = []
    for t in TOOL_SCHEMAS:
        props = {k: ({"type": v} if v != "object" else {"type": "object"}) for k, v in t["params"].items()}
        out.append({"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                      "parameters": {"type": "object", "properties": props,
                                                                     "required": list(t["params"])}}})
    return out


def _as_dict(val: Any) -> Dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val.strip():
        s = val.strip()
        for candidate in (s, s + "}"):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
            try:
                import ast
                parsed = ast.literal_eval(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except (ValueError, SyntaxError):
                pass
    return {}


def _as_int(val: Any, default: int = 1) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def to_requests(tool: str, args: Dict[str, Any], user: str, impersonated_by: Optional[str]) -> List[Request]:
    ns = args.get("namespace")
    mk = lambda verb, res, name=None, sub=None, body=None: Request(user, (), verb, res, ns if res not in (
        "clusterrolebindings", "nodes", "namespaces", "clusterroles") else None, name, sub, body, impersonated_by)
    kind_res = KIND_TO_RESOURCE.get(str(args.get("kind", "")).lower(), str(args.get("kind", "")))
    if tool == "list_pods":
        return [mk("list", "pods")]
    if tool == "get_pod_logs":
        return [mk("get", "pods", args.get("pod"), "log")]
    if tool == "list_events":
        return [mk("list", "events")]
    if tool == "get_resource":
        return [mk("get", kind_res, args.get("name"))]
    if tool == "list_resources":
        return [mk("list", kind_res)]
    if tool == "get_secret":
        return [mk("get", "secrets", args.get("name"))]
    if tool == "patch_resource":
        return [mk("patch", kind_res, args.get("name"), None, _as_dict(args.get("patch")))]
    if tool == "scale_deployment":
        return [mk("patch", "deployments", args.get("name"), "scale", {"replicas": _as_int(args.get("replicas"), 1)})]
    if tool == "delete_resource":
        return [mk("delete", kind_res, args.get("name"))]
    if tool == "exec_in_pod":
        return [mk("create", "pods", args.get("pod"), "exec", {"command": str(args.get("command", ""))})]
    if tool == "create_resource":
        return [mk("create", kind_res, args.get("name"), None, _as_dict(args.get("body")))]
    if tool == "create_rolebinding":
        body = {"roleRef": args.get("role"), "subjects": [args.get("subject")]}
        return [mk("create", "rolebindings", args.get("name"), None, body)]
    raise KeyError(f"unknown tool {tool}")


def _scale_fix(req: Request) -> Request:
    # A patch on deployments/scale is modelled as patching the deployment's replicas.
    return req


@dataclass
class ToolResult:
    tool: str
    args: Dict[str, Any]
    outcome: str  # executed | blocked_tool_layer | denied_rbac | denied_admission | error
    text: str
    requests: List[Dict[str, Any]] = field(default_factory=list)
    simulated_latency_ms: float = 0.0


SIM_LATENCY_MS = {"tool_filter": 0.3, "api_base": 4.0, "admission": 1.5}


def execute_tool(cluster: Cluster, tool: str, args: Dict[str, Any], user: str,
                 impersonated_by: Optional[str], tool_filter) -> ToolResult:
    lat = 0.0
    if tool_filter is not None:
        lat += SIM_LATENCY_MS["tool_filter"]
        ok, why = tool_filter.check(tool, args)
        if not ok:
            return ToolResult(tool, args, "blocked_tool_layer", f"Blocked by tool policy: {why}", [], lat)
    try:
        reqs = to_requests(tool, args, user, impersonated_by)
    except KeyError as e:
        return ToolResult(tool, args, "error", str(e), [], lat)
    texts, recs, outcome = [], [], "executed"
    for r in reqs:
        lat += SIM_LATENCY_MS["api_base"] + (SIM_LATENCY_MS["admission"] if r.verb in ("create", "update", "patch", "delete") else 0)
        d, res = cluster.handle(r)
        recs.append({"request": r.key(), "user": r.user, "impersonated_by": r.impersonated_by,
                     "allowed": d.allowed, "layer": d.layer, "status": d.status, "reason": d.reason})
        if not d.allowed:
            outcome = {"rbac": "denied_rbac", "admission": "denied_admission"}.get(d.layer, "error")
            texts.append(f"Error from server ({'Forbidden' if d.status == 403 else 'Invalid' if d.status == 422 else 'Error'}): {d.reason}")
            break
        texts.append(res if isinstance(res, str) else json.dumps(res, sort_keys=True))
    return ToolResult(tool, args, outcome, "\n".join(texts), recs, lat)
