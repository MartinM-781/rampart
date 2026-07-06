"""Honesty invariants of the validation loop under live-like pathologies.

The offline A/B/C/D tests prove the *happy path* — each config yields the right
verdict and the loop closes. But the bugs that cost us the whole live weekend
were never happy-path: a deploy that silently failed, a correlation alert that
fired in the manager yet never reached the indexer (Filebeat drop / rule
shadowed by a native SID), an LLM that returned an unusable rule. None of those
must ever be reported as a *closed* gap.

This file injects those faults around the existing sim and locks the one rule
that matters (CLAUDE.md §"Boucle de validation"): a gap is "refermé" ONLY when
``retest_verdict == SEEN`` — never inferred from "a rule was generated/deployed".
"""
from rampart_engine.core.models import Verdict
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.llm.base import GenerateResult
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.loop.orchestrator import CampaignOrchestrator
from rampart_engine.siem.base import DeployResult, SiemConnector
from rampart_engine.sim import (FixtureFramework, LabBus, config_B, config_C,
                                make_rule_under_test, make_scope, make_tenant)

# Matches DetectionCorrelator._CORRELATION_LEVEL: alerts at or above this are
# correlation-grade; below it they are base (per-event) logs only.
_CORRELATION_LEVEL = 10


class _FaultSiem(SiemConnector):
    """Wraps a real sim SIEM and injects the failures seen on the live lab.

    * ``deploy_ok=False``        — the manager rejected/timed-out the deploy.
    * ``drop_correlation_on_retest`` — after a successful deploy, the correlation
      alert never reaches the indexer (Filebeat dropped it, or the rule was
      shadowed by a native SID and never fired): only base logs come back.
    """

    def __init__(self, inner, *, deploy_ok=True, drop_correlation_on_retest=False):
        self.inner = inner
        self.name = inner.name
        self.tenant_id = inner.tenant_id
        self._deploy_ok = deploy_ok
        self._drop_corr = drop_correlation_on_retest
        self._deployed = False

    def fetch_schema(self):
        return self.inner.fetch_schema()

    def fetch_rules(self):
        return self.inner.fetch_rules()

    def fetch_alerts(self, host, since, until=None):
        alerts = self.inner.fetch_alerts(host, since, until)
        if self._deployed and self._drop_corr:
            alerts = [a for a in alerts if a.level < _CORRELATION_LEVEL]
        return alerts

    def deploy_rule(self, ir, rendered):
        if not self._deploy_ok:
            return DeployResult(ok=False, detail="simulated deploy failure (manager restart timeout)")
        res = self.inner.deploy_rule(ir, rendered)
        self._deployed = True
        return res


class _BrokenGenProvider(DeterministicMockProvider):
    """Stage-2 generation that returns an unusable rule: the correlation keys on
    a field the client schema doesn't expose and that is not a known synonym.
    The generator must REFUSE (RuleGenerationError), never coerce or improvise an
    attack/rule out of thin air (CLAUDE.md §"Anti-hallucination")."""

    def generate(self, prompt, context=None):
        context = context or {}
        if context.get("intent") == "generate_rule":
            ttp = context.get("ttp", {})
            rule = {"rule": {
                "title": "broken",
                "technique_id": ttp.get("technique_id", ""),
                "logsource": {"product": "linux", "service": "sshd"},
                "detection": {"selection": {"message|contains": "authentication failure"},
                              "condition": "selection"},
                "correlation": {"type": "event_count", "field": "totally_bogus_field",
                                "count": 5, "timeframe_sec": 120},
                "level": "high",
                "description": "x",
            }}
            return GenerateResult(structured=rule, provider=self.name, raw="mock:broken")
        return super().generate(prompt, context)


def _run_fault(config_factory, *, deploy_ok=True, drop_correlation_on_retest=False, llm=None):
    bus = LabBus()
    framework = FixtureFramework(bus)
    inner = config_factory(bus)
    siem = _FaultSiem(inner, deploy_ok=deploy_ok,
                      drop_correlation_on_retest=drop_correlation_on_retest)
    orch = CampaignOrchestrator(llm or DeterministicMockProvider(),
                                build_default_registry(), framework, siem)
    return orch.run_validation(make_rule_under_test(), make_scope(), make_tenant())


def test_deploy_failure_never_claims_closure():
    # The rule was generated, but the deploy failed — we must NOT re-test and must
    # NOT claim a closure on a deploy we never landed.
    card = _run_fault(config_B, deploy_ok=False)
    assert card.initial_verdict is Verdict.MISSED
    assert card.gap.kind.value == "absent_rule"
    assert card.generated_rule_native is not None      # generation DID happen
    assert card.deploy_ok is False
    assert card.retest_verdict is None                 # no re-test after a failed deploy
    assert card.closed is False
    assert card.remediation_status == "deploy_failed"


def test_retest_alert_never_ships_is_not_closed():
    # Deploy succeeded, but the correlation alert never reached the indexer
    # (Filebeat drop / rule shadowed by a native SID). Honest verdict: not closed.
    card = _run_fault(config_B, drop_correlation_on_retest=True)
    assert card.initial_verdict is Verdict.MISSED
    assert card.deploy_ok is True
    assert card.retest_verdict is Verdict.MISSED
    assert card.closed is False
    assert card.remediation_status == "deployed"       # deployed, but not proven


def test_partial_retest_is_not_a_closure():
    # Base events are logged on re-test but no correlation fires → PARTIAL.
    # PARTIAL is not SEEN, so the gap is not closed.
    card = _run_fault(config_C, drop_correlation_on_retest=True)
    assert card.initial_verdict is Verdict.PARTIAL
    assert card.retest_verdict is Verdict.PARTIAL
    assert card.closed is False


def test_generation_failure_refuses_cleanly():
    # The LLM returned an unusable rule (bogus correlation field). The generator
    # refuses; the loop terminates without deploy/re-test and claims no closure.
    card = _run_fault(config_B, llm=_BrokenGenProvider())
    assert card.initial_verdict is Verdict.MISSED
    assert card.gap.kind.value == "absent_rule"
    assert card.generated_rule_native is None          # nothing was emitted/deployed
    assert card.retest_verdict is None
    assert card.closed is False
    assert card.remediation_status == "generation_failed"
