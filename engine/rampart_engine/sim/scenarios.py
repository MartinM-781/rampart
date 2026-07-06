"""Demo scenario inputs (suffixed __DEMO / __SAMPLE, no client artifacts)."""
from __future__ import annotations

from ..core.models import DetectionRule, Scope, Tenant

_RULE_UNDER_TEST = (
    '<rule id="100099" level="10" frequency="5" timeframe="120">\n'
    "  <if_matched_sid>5710</if_matched_sid>\n"
    "  <same_source_ip />\n"
    "  <description>sshd: multiple authentication failures (possible brute force)</description>\n"
    "  <mitre><id>T1110.001</id></mitre>\n"
    "</rule>"
)


def make_tenant() -> Tenant:
    return Tenant(id="tenant__DEMO", name="Demo Tenant")


def make_scope(hosts: tuple[str, ...] = ("lab-ssh-01",)) -> Scope:
    return Scope(
        tenant_id="tenant__DEMO",
        allowed_hosts=frozenset(hosts),
        forbidden_actions=frozenset({"destroy", "exfiltrate", "lateral_move"}),
        max_attempts=50,
        window_seconds=300,
        name="scope__DEMO",
    )


def make_rule_under_test() -> DetectionRule:
    """The detection we want to prove the SIEM enforces (input to synthesis)."""
    return DetectionRule(
        id="ssh_bruteforce__SAMPLE", siem="wazuh", raw=_RULE_UNDER_TEST,
        technique_id="T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip",
    )
