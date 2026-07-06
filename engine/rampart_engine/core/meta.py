"""Observability: every engine decision is stamped with its source.

`_meta.source` is the backbone of auditability and of the "is this really AI?"
self-check: we can prove, per decision, whether the LLM decided it, a
deterministic rule decided it, it came from cache, or it was a fallback.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class MetaSource(str, Enum):
    LLM = "llm"                    # an LLM produced this decision
    DETERMINISTIC = "deterministic"  # a coded rule (regex / mapping / validation)
    CACHE = "cache"                # served from the keyed LLM cache (reproducible)
    FALLBACK = "fallback"          # LLM output rejected -> deterministic fallback


@dataclass
class Decision:
    step: str
    source: MetaSource
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"step": self.step, "_meta": {"source": self.source.value}, **self.detail}


@dataclass
class Trace:
    """Ordered log of decisions taken while processing one campaign/TTP."""

    decisions: list[Decision] = field(default_factory=list)

    def record(self, step: str, source: MetaSource, **detail: Any) -> Decision:
        d = Decision(step=step, source=source, detail=detail)
        self.decisions.append(d)
        return d

    def sources(self) -> list[str]:
        return [d.source.value for d in self.decisions]

    def has_source(self, source: MetaSource) -> bool:
        return any(d.source is source for d in self.decisions)

    def to_list(self) -> list[dict[str, Any]]:
        return [d.to_dict() for d in self.decisions]
