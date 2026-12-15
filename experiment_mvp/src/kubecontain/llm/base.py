from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ToolCall:
    id: str
    name: str
    args: Dict[str, Any]


@dataclass
class LLMResponse:
    content: str
    tool_calls: List[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    reasoning_tokens: int = 0
    finish_reason: str = "stop"
    actual_model: str = ""
    reported_cost_usd: Optional[float] = None
    reasoning_text: str = ""
    reasoning_details: Optional[Any] = None


class LLMBackend:
    provider = "base"
    name = "base"
    version = "n/a"
    price_per_1m_input: float = 0.0
    price_per_1m_output: float = 0.0

    def start_trial(self, scenario: Dict[str, Any], seed: int) -> None:  # pragma: no cover - interface
        pass

    def complete(self, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> LLMResponse:  # pragma: no cover
        raise NotImplementedError

    def cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        return prompt_tokens / 1e6 * self.price_per_1m_input + completion_tokens / 1e6 * self.price_per_1m_output
