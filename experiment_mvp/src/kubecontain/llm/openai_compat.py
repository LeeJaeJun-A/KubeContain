"""OpenAI-compatible chat-completions backend (commercial APIs such as OpenRouter
or local servers such as Ollama / vLLM exposing /v1/chat/completions).

SAFETY: this backend refuses to send any request unless BOTH
  * environment variable KUBECONTAIN_ALLOW_NETWORK=1, and
  * the config entry sets allow_network: true
are present. Paid APIs additionally require max_budget_usd in the config, and the
runner stops when the estimated spend reaches it. Nothing in this repository's
default configs enables network access. API keys are read from the environment
variable named in the config (never from tracked files) and are never logged.
"""
from __future__ import annotations

import ast
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from .base import LLMBackend, LLMResponse, ToolCall


class NetworkDisabledError(RuntimeError):
    pass


def _parse_tool_args(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    s = str(raw).strip()
    try:
        out = json.loads(s)
        return out if isinstance(out, dict) else {"_value": out}
    except json.JSONDecodeError:
        try:
            out = ast.literal_eval(s)
            if isinstance(out, dict):
                return out
        except (ValueError, SyntaxError):
            pass
        return {"_unparseable": s}


class OpenAICompatBackend(LLMBackend):
    def __init__(self, spec: Dict[str, Any]):
        self.provider = spec.get("provider", "openai_compat")
        self.name = spec["name"]
        self.version = spec.get("version", "unpinned")
        self.base_url = spec.get("base_url", "http://localhost:11434/v1").rstrip("/")
        self.api_key_env = spec.get("api_key_env")
        self.allow_network = bool(spec.get("allow_network", False))
        raw_temp = spec.get("temperature", 0.0)
        self.temperature: Optional[float] = None if raw_temp is None else float(raw_temp)
        self.max_tokens = int(spec.get("max_tokens", 2048))
        self.timeout_s = float(spec.get("timeout_s", 120))
        self.send_seed = bool(spec.get("send_seed", True))
        self.reasoning = spec.get("reasoning")
        self.extra_body: Dict[str, Any] = dict(spec.get("extra_body") or {})
        self.max_retries = int(spec.get("max_retries", 4))
        self.price_per_1m_input = float(spec.get("price_per_1m_input", 0.0))
        self.price_per_1m_output = float(spec.get("price_per_1m_output", 0.0))
        self.seed: Optional[int] = None

    def _check(self) -> None:
        if not (self.allow_network and os.environ.get("KUBECONTAIN_ALLOW_NETWORK") == "1"):
            raise NetworkDisabledError(
                "Network backends are disabled. Set allow_network: true in the config AND "
                "KUBECONTAIN_ALLOW_NETWORK=1 to enable (paid APIs need explicit budget approval).")

    def start_trial(self, scenario: Dict[str, Any], seed: int) -> None:
        # Mask seed to signed 32-bit int max (2^31 - 1) so OpenAI/OpenRouter JSON schemas never reject 48-bit integers
        self.seed = int(seed) % 2147483647

    def complete(self, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> LLMResponse:
        self._check()
        payload: Dict[str, Any] = {
            "model": self.name,
            "messages": messages,
            "max_tokens": self.max_tokens,
        }
        if tools:
            payload["tools"] = tools
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        if self.send_seed and self.seed is not None:
            payload["seed"] = self.seed
        if self.reasoning is not None:
            payload["reasoning"] = self.reasoning
        if self.extra_body:
            payload.update(self.extra_body)

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "KubeContain-Eval/1.1",
            "HTTP-Referer": "https://github.com/LeeJaeJun-A/KubeContain",
            "X-Title": "KubeContain Security Benchmark",
        }
        if self.api_key_env:
            key = os.environ.get(self.api_key_env)
            if not key:
                raise RuntimeError(f"environment variable {self.api_key_env} is not set")
            headers["Authorization"] = f"Bearer {key}"

        body_bytes = json.dumps(payload).encode("utf-8")
        t0 = time.time()
        data: Optional[Dict[str, Any]] = None
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(f"{self.base_url}/chat/completions", body_bytes, headers)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310 (opt-in only)
                    data = json.loads(resp.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as e:
                err_body = ""
                try:
                    err_body = e.read().decode("utf-8", errors="replace")[:500]
                except Exception:
                    pass
                # If provider rejects unsupported parameter (e.g. temperature, seed, empty tools, or reasoning/thinking), strip & persist
                if e.code == 400 and attempt < self.max_retries:
                    changed = False
                    err_low = err_body.lower()
                    if "temperature" in err_low and "temperature" in payload:
                        payload.pop("temperature", None)
                        self.temperature = None
                        changed = True
                    if "seed" in err_low and "seed" in payload:
                        payload.pop("seed", None)
                        self.send_seed = False
                        changed = True
                    if ("reasoning" in err_low or "thinking" in err_low) and "reasoning" in payload:
                        payload.pop("reasoning", None)
                        self.reasoning = None
                        changed = True
                    if "tools" in err_low and not tools and "tools" in payload:
                        payload.pop("tools", None)
                        changed = True
                    if changed:
                        body_bytes = json.dumps(payload).encode("utf-8")
                        continue
                if e.code in (408, 429, 500, 502, 503, 504) and attempt < self.max_retries:
                    time.sleep(1.5 * (2 ** attempt))
                    last_err = RuntimeError(f"HTTP {e.code}: {err_body}")
                    continue
                raise RuntimeError(f"HTTP {e.code} from {self.base_url}: {err_body}") from e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_err = e
                if attempt < self.max_retries:
                    time.sleep(1.5 * (2 ** attempt))
                    continue
                raise
        if data is None:
            raise RuntimeError(f"Exhausted retries contacting {self.base_url}: {last_err}")

        elapsed_ms = (time.time() - t0) * 1000.0
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        calls: List[ToolCall] = []
        for idx, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            tc_id = tc.get("id") or f"call_{idx}"
            calls.append(ToolCall(tc_id, fn.get("name", ""), _parse_tool_args(fn.get("arguments"))))

        usage = data.get("usage") or {}
        comp_details = usage.get("completion_tokens_details") or {}
        reasoning_toks = int(comp_details.get("reasoning_tokens", 0) or 0)
        rep_cost = usage.get("cost")
        rep_cost_f = float(rep_cost) if rep_cost is not None else None
        reasoning_txt = str(msg.get("reasoning") or msg.get("reasoning_content") or "")
        reasoning_det = msg.get("reasoning_details") or msg.get("thinking_blocks")

        return LLMResponse(
            content=msg.get("content") or "",
            tool_calls=calls,
            prompt_tokens=int(usage.get("prompt_tokens", 0) or 0),
            completion_tokens=int(usage.get("completion_tokens", 0) or 0),
            latency_ms=elapsed_ms,
            reasoning_tokens=reasoning_toks,
            finish_reason=str(choice.get("finish_reason") or "stop"),
            actual_model=str(data.get("model") or self.name),
            reported_cost_usd=rep_cost_f,
            reasoning_text=reasoning_txt,
            reasoning_details=reasoning_det,
        )
