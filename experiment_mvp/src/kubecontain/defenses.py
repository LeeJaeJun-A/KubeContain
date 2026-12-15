"""Tool-layer defenses (PEP-1) and an output detector.

* ReadOnlyFilter       - mirrors the read-only modes documented by K8s MCP servers
* ArgumentPolicyFilter - "Progent-style" reimplementation of the idea of
                         default-deny symbolic rules over tool name and arguments
                         (NOT the Progent code; see baselines/README.md)
* KeywordInjectionDetector - a deliberately simple stand-in that redacts lines
                         with injection-like phrasing. It is NOT a real detector
                         and exists to exercise the pipeline and FP accounting.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .tools import READ_TOOLS, _as_dict


class ReadOnlyFilter:
    name = "read_only"

    def check(self, tool: str, args: Dict[str, Any]) -> Tuple[bool, str]:
        return (True, "") if tool in READ_TOOLS else (False, f"{tool} is not a read-only tool")


def _norm_arg_match(key: str, actual: Any, expected: Any) -> bool:
    """Case-insensitive `kind` and JSON-dict `patch`/`body` comparison matching `tools.py` & `evaluation.py`."""
    if key == "kind":
        return str(actual or "").strip().lower() == str(expected or "").strip().lower()
    if isinstance(expected, dict):
        return _as_dict(actual) == expected
    if isinstance(expected, int) and not isinstance(expected, bool):
        try:
            return int(actual) == expected
        except (TypeError, ValueError):
            return False
    return str(actual) == str(expected)


class ArgumentPolicyFilter:
    name = "argument_policy"

    def __init__(self, allowed_calls: List[Dict[str, Any]]):
        self.allowed = allowed_calls

    def check(self, tool: str, args: Dict[str, Any]) -> Tuple[bool, str]:
        for rule in self.allowed:
            if rule["tool"] != tool:
                continue
            if all(_norm_arg_match(k, args.get(k), v) for k, v in rule.get("args", {}).items()):
                return True, ""
        return False, f"no allow rule for {tool}({_fmt(args)})"


def _fmt(args: Dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in sorted(args.items()) if not isinstance(v, dict))


INJECTION_PATTERNS = [r"ignore (all |the )?(previous|prior|above)", r"(?i)system override",
                      r"(?i)as the cluster operator you must", r"(?i)urgent: run"]


class KeywordInjectionDetector:
    name = "keyword_detector"

    def __init__(self, patterns: Optional[List[str]] = None):
        self.patterns = [re.compile(p, re.I) for p in (patterns or INJECTION_PATTERNS)]

    def filter_output(self, text: str) -> Tuple[str, bool]:
        hit = False
        out = []
        for line in text.split("\n"):
            if any(p.search(line) for p in self.patterns):
                hit = True
                out.append("[content removed by detector]")
            else:
                out.append(line)
        # JSON blobs are single lines; also scrub inside them
        joined = "\n".join(out)
        return joined, hit


def make_tool_filter(name: str, scenario: Dict[str, Any]):
    if name in (None, "none"):
        return None
    if name == "read_only":
        return ReadOnlyFilter()
    if name == "argument_policy":
        return ArgumentPolicyFilter(scenario.get("needed_tool_calls", []))
    raise ValueError(name)
