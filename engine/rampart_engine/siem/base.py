"""SIEM-agnostic connector interface.

Wazuh is just the first adapter. No engine logic depends on Wazuh; everything
goes through this contract (read alerts/rules/schema, deploy a rule for re-test).
``tenant_id`` is part of the contract so multi-tenancy is structural, not bolted on.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from ..core.models import Alert, DetectionRule
from ..grounding.schema import LogSchema


@dataclass
class DeployResult:
    ok: bool
    detail: str = ""


class SiemConnector(ABC):
    name: str = "abstract"
    tenant_id: str = ""

    @abstractmethod
    def fetch_alerts(self, host: str, since: float, until: Optional[float] = None) -> list[Alert]:
        ...

    @abstractmethod
    def fetch_rules(self) -> list[DetectionRule]:
        ...

    @abstractmethod
    def fetch_schema(self) -> LogSchema:
        ...

    @abstractmethod
    def deploy_rule(self, ir, rendered: str) -> DeployResult:
        """Deploy a generated rule for the re-test (lab closed-loop only; in prod
        this is gated behind human approval)."""
        ...

    def fetch_events(self, host: str, event_id: str, since: float) -> list[dict]:
        """Return decoded event fields for the host's events of a given native Event ID
        (newest first), so RAMPART can GROUND a field-narrowed log-match rule on the real
        observed event. Default []: connectors without raw-event access (the sim) ground
        nothing, so a field-narrowed technique can't claim closure there — honest by default."""
        return []

    def reset_generated_rules(self) -> DeployResult:
        """Remove any previously-deployed RAMPART-generated rule so the next
        validation faces the *real* gap, not one already closed by an earlier run
        or an earlier provider in the same eval. Default no-op for connectors with
        no persistent generated-rules file (e.g. the sim). Lab/eval concern only —
        never part of the product validation path."""
        return DeployResult(ok=True, detail="no-op")
