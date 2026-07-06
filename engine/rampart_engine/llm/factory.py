"""Provider factory — selects + wires an LlmProvider from config.

Keeps provider choice a configuration concern: the engine code only ever sees an
``LlmProvider``. Caching is applied uniformly when enabled.
"""
from __future__ import annotations

from typing import Optional

from ..config import ConfigError, RampartConfig
from .base import LlmProvider
from .cache import CachingLlmProvider, LlmCache
from .frontier import FrontierProvider
from .mistral import MistralProvider
from .mock import DeterministicMockProvider


def build_provider(config: RampartConfig, provider_name: Optional[str] = None,
                   cache: Optional[LlmCache] = None) -> LlmProvider:
    cfg = config.llm()
    name = provider_name or cfg.provider

    if name == "mock":
        base: LlmProvider = DeterministicMockProvider()
    elif name == "mistral":
        if not cfg.mistral_api_key:
            raise ConfigError("mistral: MISTRAL_API_KEY not set")
        base = MistralProvider(cfg.mistral_api_key, cfg.mistral_model, cfg.mistral_endpoint)
    elif name == "frontier":
        if not cfg.frontier_api_key:
            raise ConfigError("frontier: EVAL_FRONTIER_API_KEY not set")
        base = FrontierProvider(cfg.frontier_api_key, cfg.frontier_model, cfg.frontier_endpoint,
                                temperature=cfg.frontier_temperature,
                                json_mode=cfg.frontier_json_mode,
                                max_tokens=cfg.frontier_max_tokens)
    else:
        raise ConfigError(f"unknown LLM provider '{name}'")

    if cfg.cache:
        return CachingLlmProvider(base, cache)
    return base
