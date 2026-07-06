"""End-to-end validation loop across the four bench configs.

Proves the gap measurement produces a *different and correct* result per config,
and that the gap->rule->re-test loop closes B, C and D.
"""
from rampart_engine.core.models import Verdict
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.loop.orchestrator import CampaignOrchestrator
from rampart_engine.sim import (FixtureFramework, LabBus, config_A, config_B,
                                config_C, config_D, make_rule_under_test,
                                make_scope, make_tenant)


def _run(config_factory):
    bus = LabBus()
    framework = FixtureFramework(bus)
    siem = config_factory(bus)
    orch = CampaignOrchestrator(DeterministicMockProvider(), build_default_registry(),
                                framework, siem)
    return orch.run_validation(make_rule_under_test(), make_scope(), make_tenant())


def test_config_A_baseline_is_seen():
    card = _run(config_A)
    assert card.initial_verdict is Verdict.SEEN
    assert card.gap is None
    assert card.generated_rule_native is None
    assert card.closed is False


def test_config_B_missing_rule_closes():
    card = _run(config_B)
    assert card.initial_verdict is Verdict.MISSED
    assert card.gap.kind.value == "absent_rule"
    assert card.retest_verdict is Verdict.SEEN
    assert card.closed is True
    assert 'frequency="5"' in card.generated_rule_native


def test_config_C_high_threshold_is_partial_then_closes():
    card = _run(config_C)
    assert card.initial_verdict is Verdict.PARTIAL
    assert card.gap.kind.value == "high_threshold"
    assert card.retest_verdict is Verdict.SEEN


def test_config_D_custom_schema_mismatch_closes_with_anchored_rule():
    card = _run(config_D)
    assert card.initial_verdict is Verdict.MISSED
    assert card.gap.kind.value == "schema_mismatch"
    assert card.retest_verdict is Verdict.SEEN
    # the regenerated rule is anchored on the client's field, not the baseline's
    assert "<same_field>source_address</same_field>" in card.generated_rule_native


def test_each_config_yields_a_distinct_initial_verdict_or_gap():
    a, b, c, d = (_run(f) for f in (config_A, config_B, config_C, config_D))
    assert a.initial_verdict is Verdict.SEEN
    gaps = {b.gap.kind.value, c.gap.kind.value, d.gap.kind.value}
    assert gaps == {"absent_rule", "high_threshold", "schema_mismatch"}
