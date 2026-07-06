"""Sample rules-under-test for the eval (suffixed __SAMPLE; product data).

Shared by the offline (sim) and live environments so both score the exact same
inputs. Primary = wired (full loop); secondary = non-wired (classification only).
"""
from __future__ import annotations

from rampart_engine.core.models import DetectionRule

_PRIMARY = DetectionRule(
    id="ssh_bruteforce__SAMPLE", siem="wazuh",
    raw=('<rule id="100099" level="10" frequency="5" timeframe="120">\n'
         "  <if_matched_sid>5710</if_matched_sid>\n"
         "  <same_source_ip />\n"
         "  <description>sshd: multiple authentication failures (possible brute force)</description>\n"
         "  <mitre><id>T1110.001</id></mitre>\n</rule>"),
    technique_id="T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip")

_SECONDARY = DetectionRule(
    id="password_spraying__SAMPLE", siem="wazuh",
    raw=("Detection: password spraying — a single password is tried across many "
         "accounts (low and slow) to avoid lockouts."),
    technique_id="T1110.003")

RULES = {"T1110.001": _PRIMARY, "T1110.003": _SECONDARY}


def rule_for(technique_id: str) -> DetectionRule:
    return RULES[technique_id]
