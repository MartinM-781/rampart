"""Two-stage pipeline: synthesis, anti-hallucination, deterministic cache."""
import pytest

from rampart_engine.core.meta import Trace
from rampart_engine.core.models import DetectionRule, Scope
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.llm.cache import CachingLlmProvider, LlmCache
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.pipeline.two_stage import SynthesisError, TwoStagePipeline
from rampart_engine.sim.scenarios import make_rule_under_test, make_scope


def _pipeline():
    return TwoStagePipeline(DeterministicMockProvider(), build_default_registry())


def test_synthesis_resolves_ssh_helper_from_rule():
    trace = Trace()
    inv = _pipeline().synthesize_attack(make_rule_under_test(), make_scope(), trace)
    assert inv.helper_id == "linux.credential_access.ssh_password_guessing"
    assert inv.ttp.technique_id == "T1110.001"
    assert inv.target_host == "lab-ssh-01"
    assert inv.params["attempts"] <= make_scope().max_attempts
    # the pipeline is genuinely two-stage with a deterministic middle layer
    srcs = trace.sources()
    assert "llm" in srcs and "deterministic" in srcs
    steps = [d.step for d in trace.decisions]
    assert steps[:4] == ["classify", "normalize", "resolve_helper", "generate_params"]


def test_anti_hallucination_validates_helper_signature():
    helper = build_default_registry().get("linux.credential_access.ssh_password_guessing")
    ok, _ = helper.validate({"target_host": "lab-ssh-01"})
    assert ok  # required present, rest defaulted
    bad_type, errs = helper.validate({"target_host": "h", "attempts": "five"})
    assert not bad_type and any("attempts" in e for e in errs)
    unknown, errs2 = helper.validate({"target_host": "h", "bogus": 1})
    assert not unknown and any("unknown" in e for e in errs2)


def test_scope_clamps_target_outside_scope():
    # Even if a stage-2 result proposed an out-of-scope host, the deterministic
    # clamp forces it back into the authorized set.
    trace = Trace()
    scope = make_scope(("lab-ssh-01", "lab-ssh-02"))
    inv = _pipeline().synthesize_attack(make_rule_under_test(), scope, trace)
    assert inv.target_host in scope.allowed_hosts


# --- confidence gate: refuse on ambiguity (backlog garde-fou #1) --------------- #
_VAGUE = DetectionRule(id="vague", siem="wazuh",
                       raw="Anomalous activity detected on a host; analyst review recommended.",
                       technique_id=None)


def test_confidence_gate_refuses_ambiguous_rule():
    # A vague rule classifies with low confidence (mock -> 0.34) and would otherwise drive an
    # audited-but-wrong attack (the trap_vague case). With the gate set, it must REFUSE instead.
    pipe = TwoStagePipeline(DeterministicMockProvider(), build_default_registry(),
                            min_classification_confidence=0.5)
    with pytest.raises(SynthesisError) as exc:
        pipe.synthesize_attack(_VAGUE, make_scope(), Trace())
    assert "confidence" in str(exc.value) and "ambiguous" in str(exc.value)


def test_confidence_gate_no_false_refusal_on_clear_rule():
    # A clear rule classifies confidently (mock -> 0.9) -> the SAME gate must let it through
    # (zero false refusals on legitimate rules is part of the DoD).
    trace = Trace()
    pipe = TwoStagePipeline(DeterministicMockProvider(), build_default_registry(),
                            min_classification_confidence=0.5)
    inv = pipe.synthesize_attack(make_rule_under_test(), make_scope(), trace)
    assert inv.ttp.technique_id == "T1110.001"
    assert "refused" not in {d.detail.get("decision") for d in trace.decisions}


def test_confidence_gate_disabled_by_default():
    # Default threshold 0.0 -> gate never fires; the vague rule reaches helper resolution and is
    # refused for the EXISTING reason (no helper / unknown family), NOT the confidence gate.
    pipe = TwoStagePipeline(DeterministicMockProvider(), build_default_registry())
    assert pipe.min_classification_confidence == 0.0
    trace = Trace()
    try:
        pipe.synthesize_attack(_VAGUE, make_scope(), trace)
    except SynthesisError as exc:
        assert "ambiguous" not in str(exc)   # not the confidence gate
    assert "confidence_gate" not in {d.step for d in trace.decisions}


def test_llm_cache_is_keyed_and_reproducible():
    cache = LlmCache()
    llm = CachingLlmProvider(DeterministicMockProvider(), cache)
    a = llm.classify("sshd authentication failure", ["T1110.001"], {"rule": "sshd"})
    b = llm.classify("sshd authentication failure", ["T1110.001"], {"rule": "sshd"})
    assert a.cached is False and b.cached is True
    assert a.label == b.label == "T1110.001"
    assert len(cache) == 1
