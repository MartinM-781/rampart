"""FixtureSiem — a Wazuh-like SIEM whose detection emerges from its own config.

Four builders model the bench (docs/architecture.md §5):
  A baseline (detects), B missing rule (blind), C high threshold (partial),
  D custom schema (correlation keyed on a field the decoder doesn't emit).
Each reads the same LabBus event stream and yields a different, correct verdict.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..core.models import Alert, DetectionRule
from ..grounding.schema import LogSchema, build_ssh_schema
from ..siem.base import DeployResult, SiemConnector
from .bus import LabBus

_CORRELATION_LEVEL = 12
_BASE_LEVEL = 5


@dataclass
class _Detection:
    technique_id: str
    count: int
    timeframe_sec: int
    group_field: str  # CLIENT field name the correlation groups by


class FixtureSiem(SiemConnector):
    def __init__(self, name: str, bus: LabBus, schema: LogSchema,
                 detections: list[_Detection], rules: list[DetectionRule],
                 emits_base: bool, tenant_id: str = "tenant__DEMO") -> None:
        self.name = name
        self.bus = bus
        self.schema = schema
        self.detections = list(detections)
        self._rules = list(rules)
        self.emits_base = emits_base
        self.tenant_id = tenant_id
        self._seq = 0

    # -- reads ---------------------------------------------------------- #
    def fetch_schema(self) -> LogSchema:
        return self.schema

    def fetch_rules(self) -> list[DetectionRule]:
        return list(self._rules)

    def fetch_alerts(self, host: str, since: float, until: Optional[float] = None) -> list[Alert]:
        events = self.bus.query(host, since, until)
        alerts: list[Alert] = []
        if self.emits_base and events:
            alerts.append(self._alert("base", _BASE_LEVEL, host, events[-1].timestamp,
                                      None, "authentication failure (base log)"))
        for det in self.detections:
            canonical = self.schema.canonical_of(det.group_field)
            if det.group_field not in self.schema.available_fields or canonical is None:
                continue  # schema mismatch: decoder doesn't emit the grouping field
            counts: dict[str, int] = {}
            for e in events:
                val = e.fields.get(canonical)
                if val is None:
                    continue
                counts[val] = counts.get(val, 0) + 1
            if counts and max(counts.values()) >= det.count:
                alerts.append(self._alert(
                    f"corr-{det.technique_id}", _CORRELATION_LEVEL, host,
                    events[-1].timestamp, det.technique_id,
                    f">= {det.count} events / {det.timeframe_sec}s grouped by {det.group_field}",
                ))
        return alerts

    # -- write (lab closed-loop) ---------------------------------------- #
    def deploy_rule(self, ir, rendered: str) -> DeployResult:
        client_field = self.schema.client_field(ir.correlation.field) if ir.correlation else "srcip"
        count = ir.correlation.count if ir.correlation else 5
        tf = ir.correlation.timeframe_sec if ir.correlation else 120
        self.detections.append(_Detection(ir.technique_id, count, tf, client_field))
        self._rules.append(DetectionRule(
            id=f"deployed-{ir.technique_id}", siem=self.name, raw=rendered,
            technique_id=ir.technique_id, level=_CORRELATION_LEVEL,
            frequency=count, timeframe=tf, key_field=client_field,
        ))
        return DeployResult(ok=True, detail=f"deployed correlation grouped by {client_field}")

    # -- helpers -------------------------------------------------------- #
    def _alert(self, rule_id, level, host, ts, technique_id, desc) -> Alert:
        self._seq += 1
        return Alert(id=f"{self.name}-{self._seq}", rule_id=rule_id, level=level,
                     timestamp=ts, host=host, technique_id=technique_id, description=desc)


# --------------------------------------------------------------------------- #
# Bench configs (docs/architecture.md §5)
# --------------------------------------------------------------------------- #
def config_A(bus: LabBus) -> FixtureSiem:
    schema = build_ssh_schema("standard")
    return FixtureSiem(
        "config_A_baseline", bus, schema,
        detections=[_Detection("T1110.001", 5, 120, "srcip")],
        rules=[DetectionRule("wz-5712", "wazuh", "sshd brute force (default)",
                             "T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip")],
        emits_base=True,
    )


def config_B(bus: LabBus) -> FixtureSiem:
    schema = build_ssh_schema("standard")
    return FixtureSiem("config_B_missing_rule", bus, schema,
                       detections=[], rules=[], emits_base=False)


def config_C(bus: LabBus) -> FixtureSiem:
    schema = build_ssh_schema("standard")
    return FixtureSiem(
        "config_C_high_threshold", bus, schema,
        detections=[_Detection("T1110.001", 20, 120, "srcip")],
        rules=[DetectionRule("wz-5712-tuned", "wazuh", "sshd brute force (freq=20)",
                             "T1110.001", level=10, frequency=20, timeframe=120, key_field="srcip")],
        emits_base=True,
    )


def config_D(bus: LabBus) -> FixtureSiem:
    schema = build_ssh_schema("custom")  # decoder emits source_address, not srcip
    return FixtureSiem(
        "config_D_custom_schema", bus, schema,
        detections=[_Detection("T1110.001", 5, 120, "srcip")],  # keyed on a field that won't exist
        rules=[DetectionRule("wz-custom", "wazuh", "sshd brute force (custom decoder)",
                             "T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip")],
        emits_base=False,
    )
