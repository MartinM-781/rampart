"""Append-only audit log — a product feature, not an option.

Every actor/action/decision is recorded with the tenant id. There is no update
or delete: entries can only be appended.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    ts: float
    tenant_id: str
    actor: str
    action: str
    decision: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


class AuditLog:
    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []
        self._seq = 0

    def record(self, tenant_id: str, actor: str, action: str,
               decision: str = "", meta: dict[str, Any] | None = None) -> AuditEntry:
        self._seq += 1
        entry = AuditEntry(seq=self._seq, ts=time.time(), tenant_id=tenant_id,
                           actor=actor, action=action, decision=decision, meta=meta or {})
        self._entries.append(entry)
        return entry

    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def to_list(self) -> list[dict[str, Any]]:
        return [asdict(e) for e in self._entries]
