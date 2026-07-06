"""Provider-agnostic LLM interface.

Sovereignty is an architecture property, not a vendor lock-in: every LLM call
goes through this interface, so Mistral (default, EU), a frontier model (eval),
or a self-hosted model are interchangeable, and caching/tracing are uniform.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class ClassifyResult:
    label: str
    confidence: float
    fields: dict[str, Any] = field(default_factory=dict)
    provider: str = ""
    cached: bool = False
    raw: str = ""


@dataclass
class GenerateResult:
    structured: dict[str, Any] = field(default_factory=dict)
    provider: str = ""
    cached: bool = False
    raw: str = ""


class LlmProvider(ABC):
    """Two primitives are enough for the whole engine:

    * ``classify`` — pick one label from a closed set + extract structured fields
      (stage 1 of the two-stage pipeline).
    * ``generate`` — emit a constrained structured object (stage 2).
    """

    name: str = "abstract"

    def cache_fingerprint(self) -> dict[str, Any]:
        """Everything about this provider that changes its output, folded into the
        cache key. The default is just the provider name; concrete providers MUST
        add the model and any output-affecting params, so a stale cache hit can
        never mask a model/param change (a regression-suite requirement)."""
        return {"name": self.name}

    @abstractmethod
    def classify(
        self, prompt: str, labels: list[str], context: Optional[dict[str, Any]] = None
    ) -> ClassifyResult:
        ...

    @abstractmethod
    def generate(
        self, prompt: str, context: Optional[dict[str, Any]] = None
    ) -> GenerateResult:
        ...
