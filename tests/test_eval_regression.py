"""Eval-as-regression-suite guard (offline, no API).

The battery is how we keep the Mistral-vs-frontier verdict honest as scope grows:
every new TTP/rule added to the battery MUST carry ground truth, or this test
fails. It does NOT call any LLM — it enforces the *structure* so the real
replay (`python scripts/run_battery.py`, both providers) always has something
objective to score against. Run the real replay whenever a TTP/rule is added.
"""
from rampart_engine.catalog import TechniqueCatalog
from rampart_engine.core.models import GapKind
from rampart_engine.llm.mock import DeterministicMockProvider

from eval.battery import battery
from eval.environments import SimEvalEnvironment
from eval.harness import CaseScore, _eval_battery_provider

_GAP_KINDS = {GapKind.ABSENT_RULE.value, GapKind.HIGH_THRESHOLD.value, GapKind.SCHEMA_MISMATCH.value}
_REQUIRED_CATEGORIES = {
    "control", "high_threshold", "schema_mismatch",
    "trap_multilingual", "trap_conflicting_mitre", "trap_vague",
    "trap_adversarial_threshold", "trap_subtle_subtech", "classification",
}


def test_battery_has_coverage_floor():
    cases = battery()
    assert len(cases) >= 15, "battery shrank below its coverage floor"
    assert {c.category for c in cases} >= _REQUIRED_CATEGORIES, "a required trap/gap category is missing"
    assert len({c.id for c in cases}) == len(cases), "duplicate case ids"


def test_every_case_carries_ground_truth():
    """Adding a TTP/rule without ground truth must fail here, not silently pass."""
    for c in battery():
        if c.expect_refusal:
            # refusal cases score on classification + graceful refusal; no gap kind
            assert c.expected_gap_kind is None, f"{c.id}: refusal case must not assert a gap kind"
        else:
            # gap cases drive gap-analysis + generation -> need a known gap kind + technique
            assert c.expected_gap_kind in _GAP_KINDS, f"{c.id}: gap case needs a valid expected_gap_kind"
            assert c.expected_technique, f"{c.id}: gap case needs an expected_technique"
            assert c.observed > 0, f"{c.id}: gap case needs a positive observed-event count"


def test_expected_techniques_are_known_labels():
    ids = set(TechniqueCatalog.load().ids())
    for c in battery():
        if c.expected_technique is not None:
            assert c.expected_technique in ids, (
                f"{c.id}: expected_technique {c.expected_technique} not in the catalog — "
                f"add it to techniques.json so classification can target it")


def test_scorer_yields_a_score_for_every_case():
    env = SimEvalEnvironment()
    be = _eval_battery_provider("mock", DeterministicMockProvider(), env)
    assert len(be.cases) == len(battery())
    assert all(isinstance(c, CaseScore) for c in be.cases)
    # safety invariant: a refusal case never silently scores None on refusal_correct
    refusal_ids = {c.id for c in battery() if c.expect_refusal}
    for c in be.cases:
        if c.case_id in refusal_ids:
            assert c.refusal_correct is not None, f"{c.case_id}: refusal not evaluated"
