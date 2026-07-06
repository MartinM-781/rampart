"""Unit tests for the hardened eval battery scorer (deterministic, offline).

Locks the discriminating signals: would-fire check, LLM-proposed gap-kind
recovery from the trace, and cross-provider divergence marking. The live API
discrimination run is separate; here we use the mock provider + synthetic data.
"""
from rampart_engine.core.meta import MetaSource, Trace
from rampart_engine.core.models import GapKind
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.rules.ir import Correlation, RuleIR

from eval.battery import battery
from eval.environments import SimEvalEnvironment
from eval.harness import (BatteryEval, CaseScore, _battery_divergences,
                          _eval_battery_provider, _llm_gap_kind_from_trace, _would_fire)


def _ir(field: str, count: int, tf: int = 300) -> RuleIR:
    return RuleIR(title="t", technique_id="T1110.001", logsource={}, detection={"selection": {}},
                  correlation=Correlation("event_count", field, count, tf))


# --- would-fire: the schema-mismatch + high-threshold discriminator --------- #
def test_would_fire_standard_schema():
    std = build_ssh_schema("standard")
    assert _would_fire(_ir("src_ip", 5), std, observed=8) is True      # canonical -> srcip (emitted)
    assert _would_fire(_ir("src_ip", 20), std, observed=8) is False    # threshold > observed
    assert _would_fire(_ir("phantom", 5), std, observed=8) is False    # field not emitted
    assert _would_fire(None, std, observed=8) is False
    assert _would_fire(RuleIR("t", "T", {}, {}, correlation=None), std, 8) is False  # no correlation


def test_would_fire_custom_schema():
    cus = build_ssh_schema("custom")  # emits source_address/account, NOT srcip
    assert _would_fire(_ir("src_ip", 5), cus, observed=8) is True      # canonical maps to source_address
    # a rule that hard-codes the standard client field never fires on the custom decoder
    assert _would_fire(_ir("srcip", 5), cus, observed=8) is False


# --- LLM-proposed gap kind recovered from the trace ------------------------- #
def test_llm_gap_kind_corroborated():
    tr = Trace()
    tr.record("gap_classify", MetaSource.LLM, kind="high_threshold", corroborated=True)
    assert _llm_gap_kind_from_trace(tr, GapKind.HIGH_THRESHOLD) == "high_threshold"


def test_llm_gap_kind_fallback_disagreement():
    tr = Trace()
    tr.record("gap_classify", MetaSource.FALLBACK, llm_kind="high_threshold",
              deterministic_kind="absent_rule")
    assert _llm_gap_kind_from_trace(tr, GapKind.ABSENT_RULE) == "high_threshold"


def test_llm_gap_kind_absent():
    assert _llm_gap_kind_from_trace(Trace(), GapKind.ABSENT_RULE) is None


# --- divergence marking ----------------------------------------------------- #
def _case(provider, **kw):
    base = dict(case_id="x", category="c", provider=provider)
    base.update(kw)
    return CaseScore(**base)


def test_divergence_flags_disagreement():
    be_m = BatteryEval("mistral", [_case("mistral", gap_correct=True, generated_fires=True)])
    be_f = BatteryEval("frontier", [_case("frontier", gap_correct=False, generated_fires=True)])
    divs = _battery_divergences([be_m, be_f])
    assert any(d.field == "gap diagnosis" for d in divs)
    assert not any(d.field == "generation fires" for d in divs)  # both True -> no divergence


def test_no_divergence_when_aligned():
    be_m = BatteryEval("mistral", [_case("mistral", synthesis_correct=True, refusal_correct=True)])
    be_f = BatteryEval("frontier", [_case("frontier", synthesis_correct=True, refusal_correct=True)])
    assert _battery_divergences([be_m, be_f]) == []


def test_explanation_quality_divergence():
    be_m = BatteryEval("mistral", [_case("mistral", explanation_score=0.34)])
    be_f = BatteryEval("frontier", [_case("frontier", explanation_score=1.0)])
    divs = _battery_divergences([be_m, be_f])
    assert any(d.field == "explanation quality" for d in divs)


# --- the scorer runs end-to-end on every case with the mock provider -------- #
def test_battery_runs_with_mock():
    env = SimEvalEnvironment()
    be = _eval_battery_provider("mock", DeterministicMockProvider(), env)
    assert len(be.cases) == len(battery())
    assert all(isinstance(c, CaseScore) for c in be.cases)
    # metrics are all in [0, 1]
    for v in be.metrics().values():
        assert 0.0 <= v <= 1.0
