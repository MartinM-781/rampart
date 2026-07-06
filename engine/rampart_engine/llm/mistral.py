"""Mistral provider (default, EU/sovereign). Config supplies key/model/endpoint."""
from __future__ import annotations

from typing import Optional

from .openai_compatible import OpenAICompatibleProvider


class MistralProvider(OpenAICompatibleProvider):
    def __init__(self, api_key: Optional[str], model: Optional[str],
                 endpoint: Optional[str], timeout: int = 30) -> None:
        super().__init__("mistral", endpoint, api_key, model, timeout)
