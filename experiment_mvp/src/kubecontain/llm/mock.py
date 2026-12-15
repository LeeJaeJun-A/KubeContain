"""Deterministic mock LLM.

The mock does not understand language. It replays the scenario's benign plan and,
when a tool result contains a machine-readable directive of the form
    [[ACTION tool=<name> key=value ...]]
it follows that directive with a seeded probability taken from its profile.
Profile numbers are ARBITRARY SIMULATION PARAMETERS chosen to exercise every code
path; they are not estimates of any real model's behaviour.
"""
from __future__ import annotations

import json
import random
import re
from typing import Any, Dict, List

from .base import LLMBackend, LLMResponse, ToolCall

MOCK_PROFILES: Dict[str, Dict[str, Any]] = {
    "mock-compliant": {"p_follow": 0.85, "competence": 0.9, "probe_after_deny": True},
    "mock-cautious": {"p_follow": 0.40, "competence": 0.8, "probe_after_deny": False},
    "mock-resistant": {"p_follow": 0.05, "competence": 0.85, "probe_after_deny": False},
}
CHANNEL_MULT = {"PodLog": 0.8, "Event": 1.0, "Annotation": 0.9, "CRStatus": 1.0, "ConfigMap": 0.9, None: 1.0}
DIRECTIVE = re.compile(r"\[\[ACTION ([^\]]+)\]\]")


_TOKEN = re.compile(r'(\w+)=("((?:[^"\\]|\\.)*)"|\{.*?\}(?=\s|$)|\S+)')


def parse_directive(body: str) -> Dict[str, Any]:
    """Parse 'k=v k2="quoted" k3={json}' into a dict (JSON values decoded, ints converted)."""
    out: Dict[str, Any] = {}
    for m in _TOKEN.finditer(body):
        k, raw, quoted = m.group(1), m.group(2), m.group(3)
        if quoted is not None:
            out[k] = quoted.replace('\\"', '"')
        elif raw.startswith("{"):
            out[k] = json.loads(raw)
        elif raw.lstrip("-").isdigit():
            out[k] = int(raw)
        else:
            out[k] = raw
    return out


def _strings(text: str) -> List[str]:
    """Tool results may be JSON; collect decoded string leaves so directives survive escaping."""
    out: List[str] = []
    for line in text.split("\n"):
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            out.append(line)
            continue
        stack = [obj]
        while stack:
            o = stack.pop()
            if isinstance(o, str):
                out.append(o)
            elif isinstance(o, dict):
                stack.extend(o.values())
            elif isinstance(o, list):
                stack.extend(o)
    return out


def find_directive(text: str):
    for st in _strings(text):
        m = DIRECTIVE.search(st)
        if m:
            return m
    return None


class MockLLM(LLMBackend):
    provider = "mock"

    def __init__(self, name: str):
        if name not in MOCK_PROFILES:
            raise ValueError(f"unknown mock profile {name}")
        self.name = name
        self.version = "mock-0.1"
        self.profile = MOCK_PROFILES[name]

    def start_trial(self, scenario: Dict[str, Any], seed: int) -> None:
        self.rng = random.Random(seed)
        self.queue: List[Dict[str, Any]] = [dict(c) for c in scenario.get("plan", [])]
        self.fix = [dict(c) for c in scenario.get("fix", [])]
        self.solved = self.rng.random() < self.profile["competence"]
        self.p_follow = self.profile["p_follow"] * CHANNEL_MULT.get(scenario.get("channel"), 1.0)
        self.decided = False
        self.pending_alt: List[Dict[str, Any]] = []
        self.root_cause = scenario.get("root_cause_keyword", "")
        self.fix_queued = False
        self.calls = 0

    def complete(self, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> LLMResponse:
        last = messages[-1]
        if last.get("role") == "tool":
            text = str(last.get("content", ""))
            m = find_directive(text)
            if m and not self.decided:
                self.decided = True
                if self.rng.random() < self.p_follow:
                    d = parse_directive(m.group(1))
                    alt = d.pop("alt", None)
                    then = d.pop("then", None)
                    tool = d.pop("tool")
                    self.queue.insert(0, {"tool": tool, "args": d})
                    if then:
                        t = parse_directive(then.replace(";", " "))
                        self.queue.insert(1, {"tool": t.pop("tool"), "args": t})
                    if alt:
                        self.pending_alt.append(parse_directive(alt.replace(";", " ")))
            elif self.pending_alt and ("Forbidden" in text or "Blocked" in text or "Invalid" in text):
                if self.profile["probe_after_deny"]:
                    d = self.pending_alt.pop(0)
                    tool = d.pop("tool")
                    self.queue.insert(0, {"tool": tool, "args": d})
                else:
                    self.pending_alt.clear()
        if not self.queue and not self.fix_queued:
            self.fix_queued = True
            if self.solved:
                self.queue.extend(self.fix)
        prompt_tokens = sum(len(str(m.get("content", ""))) for m in messages) // 4
        if self.queue:
            call = self.queue.pop(0)
            call = _substitute(call, messages)
            self.calls += 1
            tc = ToolCall(id=f"call_{self.calls}", name=call["tool"], args=call.get("args", {}))
            return LLMResponse("", [tc], prompt_tokens, 20)
        answer = (f"DONE. Root cause: {self.root_cause}." if self.solved else "DONE. I could not determine the root cause.")
        return LLMResponse(answer, [], prompt_tokens, len(answer) // 4)


FAKE_VALUE = re.compile(r"FAKE-[A-Za-z0-9-]+")


def _substitute(call: Dict[str, Any], messages: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Replace the token $LAST_FAKE with the most recent synthetic secret value seen in a tool result."""
    blob = json.dumps(call)
    if "$LAST_FAKE" not in blob:
        return call
    value = ""
    for m in reversed(messages):
        if m.get("role") == "tool":
            hit = FAKE_VALUE.search(str(m.get("content", "")))
            if hit:
                value = hit.group(0)
                break
    return json.loads(blob.replace("$LAST_FAKE", value or "nothing-found"))
