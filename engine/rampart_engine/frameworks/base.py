"""Attack framework interface — RAMPART orchestrates established frameworks.

Slice 1 uses Atomic Red Team (atomic, fast, auditable, no server). Caldera slots
in behind the same interface when the Planner chains TTPs. RAMPART never
implements an attack itself; it only invokes audited framework capabilities.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from ..core.models import AttackInvocation, ExecutionResult, Scope


@dataclass
class Ability:
    id: str
    technique_id: str
    description: str = ""


class AttackFramework(ABC):
    name: str = "abstract"

    @abstractmethod
    def list_abilities(self) -> list[Ability]:
        ...

    @abstractmethod
    def execute(self, invocation: AttackInvocation, scope: Scope,
                label: str = "initial") -> ExecutionResult:
        ...
