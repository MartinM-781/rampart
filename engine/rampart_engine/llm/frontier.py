"""Frontier provider (OpenAI-compatible) — EVAL ONLY.

Wired behind the same interface purely to quantify how far Mistral is from a
frontier model on the hard reasoning tasks (synthesis, rule generation). It must
never be the default production path. Config supplies key/model/endpoint via the
EVAL_FRONTIER_* variables.
"""
from __future__ import annotations

from typing import Optional

from .openai_compatible import OpenAICompatibleProvider


class FrontierProvider(OpenAICompatibleProvider):
    def __init__(self, api_key: Optional[str], model: Optional[str],
                 endpoint: Optional[str], timeout: int = 60, *,
                 temperature: Optional[float] = None,
                 json_mode: str = "none",
                 max_tokens: Optional[int] = None) -> None:
        # Defaults target Anthropic's OpenAI-compat layer (rejects `temperature`
        # and `response_format: json_object`); all overridable via EVAL_FRONTIER_*.
        super().__init__("frontier", endpoint, api_key, model, timeout,
                         temperature=temperature, json_mode=json_mode,
                         max_tokens=max_tokens)
