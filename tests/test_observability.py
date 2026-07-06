"""Observability — every loop step stamps _meta.source, end to end.

`_meta.source` is the backbone of the audit trail and the "is this really AI?"
self-check. This pins that the full validation loop is traceable: each step
records a source, the source is always a valid MetaSource (llm/deterministic/
cache/fallback), and both an LLM decision and a deterministic decision are
present (the distinction is real, not decorative).
"""
from rampart_engine.core.meta import MetaSource
from rampart_engine.core.models import Verdict
from rampart_engine.llm.mock import DeterministicMockProvider

from eval.environments import SimEvalEnvironment

# Every step the end-to-end loop (gap path) must stamp into the trace.
_REQUIRED_STEPS = {
    "classify", "normalize", "resolve_helper", "generate_params", "anti_hallucination",
    "scope_authorize", "execute", "measure",
    "gap_evidence", "gap_classify", "generate_rule", "rule_validate", "deploy_rule",
}


def _run_gap_path():
    env = SimEvalEnvironment()
    # config B = the gap: MISSED -> gap -> generate -> deploy -> retest (full loop).
    card = env.orchestrator(DeterministicMockProvider(), "B").run_validation(
        env.rule_for("T1110.001"), env.scope, env.tenant)
    return card


def test_every_decision_has_a_valid_meta_source():
    card = _run_gap_path()
    assert card.trace.decisions, "trace is empty"
    for d in card.trace.decisions:
        assert isinstance(d.source, MetaSource), f"{d.step}: source not a MetaSource"
        assert d.to_dict()["_meta"]["source"] in {s.value for s in MetaSource}


def test_full_loop_trace_covers_all_steps():
    card = _run_gap_path()
    steps = {d.step for d in card.trace.decisions}
    missing = _REQUIRED_STEPS - steps
    assert not missing, f"loop steps not stamped in the trace: {sorted(missing)}"


def test_execute_and_measure_traced_for_initial_and_retest():
    card = _run_gap_path()
    exec_labels = {d.detail.get("label") for d in card.trace.decisions if d.step == "execute"}
    meas_labels = {d.detail.get("label") for d in card.trace.decisions if d.step == "measure"}
    assert exec_labels == {"initial", "retest"}
    assert meas_labels == {"initial", "retest"}


def test_both_llm_and_deterministic_sources_present():
    # Proves the source distinction is real: AI decisions AND deterministic ones.
    card = _run_gap_path()
    assert card.trace.has_source(MetaSource.LLM) or card.trace.has_source(MetaSource.CACHE)
    assert card.trace.has_source(MetaSource.DETERMINISTIC)


def test_seen_path_is_also_fully_traced():
    # Whatever the verdict, the steps taken must each carry a valid source.
    env = SimEvalEnvironment()
    card = env.orchestrator(DeterministicMockProvider(), "A").run_validation(
        env.rule_for("T1110.001"), env.scope, env.tenant)
    assert {"classify", "scope_authorize", "execute", "measure"} <= {d.step for d in card.trace.decisions}
    assert all(isinstance(d.source, MetaSource) for d in card.trace.decisions)
    # the early-exit (SEEN) path must not fabricate gap/deploy steps
    if card.initial_verdict is Verdict.SEEN:
        assert "deploy_rule" not in {d.step for d in card.trace.decisions}
