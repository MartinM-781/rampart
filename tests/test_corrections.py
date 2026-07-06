"""Closure honesty: a gap is closed ONLY on a SEEN re-test.

Covers the two failure exits — failed deploy and failed generation — which must
terminate without a re-test and claim no closure.
"""
from rampart_engine.core.models import Verdict
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.llm.base import GenerateResult
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.loop.orchestrator import CampaignOrchestrator
from rampart_engine.siem.base import DeployResult
from rampart_engine.sim import (FixtureFramework, LabBus, config_B,
                                make_rule_under_test, make_scope, make_tenant)


def _orch(llm, siem, bus):
    return CampaignOrchestrator(llm, build_default_registry(), FixtureFramework(bus), siem)


def test_failed_deploy_does_not_claim_closure():
    bus = LabBus()
    siem = config_B(bus)
    siem.deploy_rule = lambda ir, rendered: DeployResult(ok=False, detail="simulated failure")
    card = _orch(DeterministicMockProvider(), siem, bus).run_validation(
        make_rule_under_test(), make_scope(), make_tenant())
    assert card.initial_verdict is Verdict.MISSED
    assert card.generated_rule_native is not None          # a rule WAS generated
    assert card.deploy_ok is False
    assert card.remediation_status == "deploy_failed"
    assert card.retest_verdict is None                      # no re-test happened
    assert card.closed is False                             # ... so NOT closed


class _BadGenLLM(DeterministicMockProvider):
    def generate(self, prompt, context=None):
        if (context or {}).get("intent") == "generate_rule":
            return GenerateResult(structured={}, provider=self.name, raw="invalid")
        return super().generate(prompt, context)


def test_failed_generation_does_not_claim_closure():
    bus = LabBus()
    card = _orch(_BadGenLLM(), config_B(bus), bus).run_validation(
        make_rule_under_test(), make_scope(), make_tenant())
    assert card.remediation_status == "generation_failed"
    assert card.generated_rule_native is None
    assert card.retest_verdict is None
    assert card.closed is False


def test_no_canned_rule_in_generator():
    # The generator module must not embed a hand-written detection fallback.
    import inspect
    from rampart_engine.rulegen import generator
    src = inspect.getsource(generator)
    assert "authentication failure" not in src  # no canned Wazuh content
    assert "_fallback_rule" not in src
