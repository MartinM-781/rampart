"""Pre-execute readiness gate — the attack must not run into a blind collector.

After a manager restart the SIEM agent reconnects (~45s); an attack launched
meanwhile produces no forwarded logs and the re-test silently MISSES. The
orchestrator now gates each execute on a readiness callable (wired to
wait_for_agent_active in live; no-op in sim) and traces it.
"""
from rampart_engine.catalog import TechniqueCatalog
from rampart_engine.core.meta import MetaSource
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.loop.orchestrator import CampaignOrchestrator
from rampart_engine.sim import FixtureFramework, LabBus, config_B, make_scope, make_tenant

from eval import samples


def _orch(readiness=None):
    bus = LabBus()
    return CampaignOrchestrator(
        DeterministicMockProvider(), build_default_registry(), FixtureFramework(bus),
        config_B(bus), catalog=TechniqueCatalog.load(), readiness=readiness)


def test_readiness_gate_runs_before_each_execute_and_is_traced():
    calls = []
    card = _orch(readiness=lambda host: (calls.append(host) or True)).run_validation(
        samples.rule_for("T1110.001"), make_scope(), make_tenant())
    # config B = gap -> generate -> deploy -> retest: two executes -> two gates
    assert calls == ["lab-ssh-01", "lab-ssh-01"]
    gates = [d for d in card.trace.decisions if d.step == "agent_readiness"]
    assert {d.detail.get("label") for d in gates} == {"initial", "retest"}
    assert all(d.source is MetaSource.DETERMINISTIC and d.detail.get("active") is True for d in gates)


def test_no_readiness_is_a_noop():
    card = _orch(readiness=None).run_validation(
        samples.rule_for("T1110.001"), make_scope(), make_tenant())
    assert not [d for d in card.trace.decisions if d.step == "agent_readiness"]


def test_readiness_false_is_recorded_not_hidden():
    card = _orch(readiness=lambda host: False).run_validation(
        samples.rule_for("T1110.001"), make_scope(), make_tenant())
    gates = [d for d in card.trace.decisions if d.step == "agent_readiness"]
    assert gates and all(d.detail.get("active") is False for d in gates)
