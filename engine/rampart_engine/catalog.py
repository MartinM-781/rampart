"""Technique catalog — product data (not deployment config), loaded from JSON.

Classification labels and their keywords live here, decoupled from which
techniques have a wired helper. This is what lets the eval classify a *non-wired*
technique (e.g. T1110.003) from the same label set, while helper resolution
separately returns None for it (graceful, no hallucinated attack).

Override the default packaged catalog with the env var RAMPART_TECHNIQUE_CATALOG.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Optional

from .core.models import AttackType

_DEFAULT_PATH = os.path.join(os.path.dirname(__file__), "data", "techniques.json")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    keywords: tuple[str, ...] = ()


class TechniqueCatalog:
    def __init__(self, techniques: list[Technique]) -> None:
        self._by_id = {t.id: t for t in techniques}

    @classmethod
    def load(cls, path: Optional[str] = None) -> "TechniqueCatalog":
        path = path or os.environ.get("RAMPART_TECHNIQUE_CATALOG") or _DEFAULT_PATH
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return cls([
            Technique(id=d["id"], name=d["name"], tactic=d["tactic"],
                      keywords=tuple(d.get("keywords", [])))
            for d in data
        ])

    def ids(self) -> list[str]:
        return list(self._by_id)

    def get(self, technique_id: str) -> Optional[Technique]:
        return self._by_id.get(technique_id)

    def keywords_map(self) -> dict[str, list[str]]:
        return {t.id: list(t.keywords) for t in self._by_id.values()}

    def tactic_of(self, technique_id: str) -> Optional[AttackType]:
        t = self._by_id.get(technique_id)
        if not t:
            return None
        try:
            return AttackType(t.tactic)
        except ValueError:
            return None

    def name_of(self, technique_id: str) -> str:
        t = self._by_id.get(technique_id)
        return t.name if t else technique_id
