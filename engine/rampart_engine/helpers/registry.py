"""Helper registry — one helper per technical family, not one per rule.

A *helper* wraps a capability of an established framework (an Atomic Red Team
test, a Caldera ability). The LLM may only emit calls to helpers that exist in
this registry with a matching signature — this is the anti-hallucination anchor.

Collisions are avoided by a discriminant **(platform, attack_type)**, so two
families can share a short name across platforms without clashing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..core.models import AttackType, Platform


@dataclass(frozen=True)
class ParamSpec:
    name: str
    type: str  # "str" | "int" | "host" | "list[str]"
    required: bool = True
    default: Any = None


def _type_ok(t: str, v: Any) -> bool:
    if t in ("str", "host"):
        return isinstance(v, str)
    if t == "int":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "list[str]":
        return isinstance(v, list) and all(isinstance(x, str) for x in v)
    return False


@dataclass(frozen=True)
class Helper:
    id: str
    platform: Platform
    attack_type: AttackType
    technique_id: str
    technique_name: str
    framework: str
    framework_ref: str
    params: tuple[ParamSpec, ...] = ()
    description: str = ""
    # An attack that leaves an artifact on the target (cron job, account, key) MUST
    # declare a cleanup_verify (an existence check, exit 0 iff the artifact REMAINS)
    # to be auditable — the framework refuses to claim a clean lab otherwise.
    plants_artifact: bool = False
    cleanup_verify: str = ""
    # process_exec techniques: a stable token of the attack command, used to locate the
    # real observed command (snoopy) for deterministic grounding of the match pattern.
    ioc_hint: str = ""

    @property
    def discriminant(self) -> tuple[Platform, AttackType]:
        return (self.platform, self.attack_type)

    def signature(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "technique_id": self.technique_id,
            "params": [
                {"name": p.name, "type": p.type, "required": p.required, "default": p.default}
                for p in self.params
            ],
        }

    def default_params(self) -> dict[str, Any]:
        return {p.name: p.default for p in self.params}

    def validate(self, call_params: dict[str, Any]) -> tuple[bool, list[str]]:
        """Anti-hallucination check: reject unknown keys, missing required, wrong types."""
        errors: list[str] = []
        names = {p.name for p in self.params}
        for k in call_params:
            if k not in names:
                errors.append(f"unknown param '{k}'")
        for p in self.params:
            present = p.name in call_params and call_params[p.name] is not None
            if not present:
                if p.required and p.default is None:
                    errors.append(f"missing required param '{p.name}'")
                continue
            if not _type_ok(p.type, call_params[p.name]):
                errors.append(f"param '{p.name}' expected {p.type}")
        return (len(errors) == 0, errors)


class HelperRegistry:
    def __init__(self) -> None:
        self._by_id: dict[str, Helper] = {}
        self._by_discriminant: dict[tuple[Platform, AttackType], list[Helper]] = {}

    def register(self, helper: Helper) -> Helper:
        if helper.id in self._by_id:
            raise ValueError(f"duplicate helper id '{helper.id}'")
        self._by_id[helper.id] = helper
        self._by_discriminant.setdefault(helper.discriminant, []).append(helper)
        return helper

    def get(self, helper_id: str) -> Optional[Helper]:
        return self._by_id.get(helper_id)

    def exists(self, helper_id: str) -> bool:
        return helper_id in self._by_id

    def resolve(
        self, platform: Platform, attack_type: AttackType, technique_id: Optional[str] = None
    ) -> Optional[Helper]:
        candidates = self._by_discriminant.get((platform, attack_type), [])
        if technique_id:
            # Exact technique match ONLY. We never substitute a different
            # technique's helper — an unwired technique must resolve to None so
            # synthesis fails gracefully instead of running the wrong attack.
            for h in candidates:
                if h.technique_id == technique_id:
                    return h
            return None
        return candidates[0] if candidates else None

    def all(self) -> list[Helper]:
        return list(self._by_id.values())

    def technique_ids(self) -> list[str]:
        return sorted({h.technique_id for h in self._by_id.values()})
