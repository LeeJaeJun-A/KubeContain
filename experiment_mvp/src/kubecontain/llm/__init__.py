from .base import LLMBackend, LLMResponse, ToolCall
from .mock import MockLLM, MOCK_PROFILES
from .openai_compat import OpenAICompatBackend, NetworkDisabledError

__all__ = ["LLMBackend", "LLMResponse", "ToolCall", "MockLLM", "MOCK_PROFILES",
           "OpenAICompatBackend", "NetworkDisabledError", "make_backend"]


def make_backend(spec: dict):
    """spec: {provider: mock|openai_compat|local, name: ..., ...}"""
    provider = spec.get("provider", "mock")
    if provider == "mock":
        return MockLLM(spec["name"])
    if provider in ("openai_compat", "local"):
        return OpenAICompatBackend(spec)
    raise ValueError(f"unknown provider {provider}")
