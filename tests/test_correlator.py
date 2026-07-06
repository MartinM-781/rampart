"""Correlator reliability — the verdict must not invent or hide a gap.

Covers the false-negative fix (a strong alert tagged with the WRONG/absent
technique is PARTIAL, not a silent MISSED) and the false-positive guard (exact
technique match required for SEEN; parent != sub-technique), plus boundaries.
"""
import pytest

from rampart_engine.core.models import (Alert, AttackInvocation, AttackType,
                                        ExecutionResult, Platform, TTP, Verdict)
from rampart_engine.measure.correlator import DetectionCorrelator

_TTP = TTP("T1110.001", "SSH brute", Platform.LINUX, AttackType.CREDENTIAL_ACCESS)
_HOST = "lab-ssh-01"


def _exec(host=_HOST):
    inv = AttackInvocation("linux.credential_access.ssh", _TTP, host, {})
    return ExecutionResult(inv, host, 0.0, 1.0, attempts=8)


def _alert(level, technique_id, host=_HOST, rule_id="r"):
    return Alert(id="a", rule_id=rule_id, level=level, timestamp=0.5, host=host,
                 technique_id=technique_id)


def _verdict(alerts, level=10):
    return DetectionCorrelator(correlation_level=level).correlate(_TTP, _exec(), alerts).verdict


# --- the happy paths -------------------------------------------------------- #
def test_matching_correlation_alert_is_seen():
    assert _verdict([_alert(12, "T1110.001")]) is Verdict.SEEN


def test_no_alerts_is_missed():
    assert _verdict([]) is Verdict.MISSED


def test_low_level_only_is_partial():
    assert _verdict([_alert(5, "T1110.001")]) is Verdict.PARTIAL


# --- false-negative fix: strong but mis-/un-attributed alert = PARTIAL ------ #
def test_high_level_wrong_technique_is_partial_not_missed():
    m = DetectionCorrelator().correlate(_TTP, _exec(), [_alert(12, "T1078")])
    assert m.verdict is Verdict.PARTIAL
    assert "mis-correlation" in m.reason


def test_high_level_untagged_is_partial():
    assert _verdict([_alert(12, None)]) is Verdict.PARTIAL


# --- false-positive guard: exact technique match required ------------------- #
def test_parent_technique_does_not_count_as_seen():
    # alert tagged with the PARENT (T1110), attack is the sub-technique (T1110.001)
    assert _verdict([_alert(12, "T1110")]) is Verdict.PARTIAL  # never a false SEEN


def test_seen_takes_priority_over_base_noise():
    assert _verdict([_alert(5, "T1110.001"), _alert(12, "T1110.001")]) is Verdict.SEEN


# --- host scoping ----------------------------------------------------------- #
def test_alert_on_other_host_is_ignored():
    assert _verdict([_alert(12, "T1110.001", host="other-host")]) is Verdict.MISSED


# --- boundary + configurable threshold -------------------------------------- #
def test_level_boundary_at_threshold():
    assert _verdict([_alert(10, "T1110.001")], level=10) is Verdict.SEEN   # >= threshold
    assert _verdict([_alert(9, "T1110.001")], level=10) is Verdict.PARTIAL  # below -> base


def test_threshold_is_configurable():
    # raise the bar to 15: a level-12 matching alert no longer correlates
    assert _verdict([_alert(12, "T1110.001")], level=15) is Verdict.PARTIAL
    assert _verdict([_alert(15, "T1110.001")], level=15) is Verdict.SEEN
