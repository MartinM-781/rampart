"""Offline test of the eval harness scoring (deterministic provider + sim env)."""
from eval.environments import SimEvalEnvironment
from eval.harness import render_eval_markdown, run_eval
from rampart_engine.llm.mock import DeterministicMockProvider


def test_eval_offline_single_provider_metrics():
    env = SimEvalEnvironment()
    result = run_eval(env, {"mistral": DeterministicMockProvider()},
                      "T1110.001", "T1110.003", tolerance=0.15)
    pe = result.providers[0]
    assert pe.synthesis_accuracy == 1.0       # both techniques classified correctly
    assert pe.retest_fire_rate == 1.0         # the config-B gap closes on re-test
    secondary = next(t for t in pe.techniques if not t.wired)
    assert secondary.graceful_no_helper is True   # non-wired refused, not hallucinated
    md = render_eval_markdown(result)
    assert "Verdict" in md and "T1110.001" in md


def test_eval_two_identical_providers_yields_mistral_suffit():
    env = SimEvalEnvironment()
    result = run_eval(env,
                      {"mistral": DeterministicMockProvider(), "frontier": DeterministicMockProvider()},
                      "T1110.001", "T1110.003", tolerance=0.15)
    assert "Mistral suffit" in result.verdict
