"""Observability + auditability invariants of the engine."""
from rampart_engine.core.models import Verdict
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.loop.orchestrator import CampaignOrchestrator
from rampart_engine.sim import (FixtureFramework, LabBus, config_B,
                                make_rule_under_test, make_scope, make_tenant)


def _run(config_factory):
    bus = LabBus()
    siem = config_factory(bus)
    orch = CampaignOrchestrator(DeterministicMockProvider(), build_default_registry(),
                                FixtureFramework(bus), siem)
    return orch.run_validation(make_rule_under_test(), make_scope(), make_tenant())


def test_every_decision_is_meta_sourced():
    card = _run(config_B)
    for d in card.trace.to_list():
        assert d["_meta"]["source"] in {"llm", "deterministic", "cache", "fallback"}
    srcs = set(card.trace.sources())
    assert {"llm", "deterministic"} <= srcs  # the loop mixes reasoning and plumbing


def test_audit_is_append_only_and_tenant_scoped():
    card = _run(config_B)
    audit = card.audit_excerpt
    assert len(audit) >= 6
    seqs = [e["seq"] for e in audit]
    assert seqs == sorted(seqs) == list(range(1, len(seqs) + 1))  # strictly appended
    assert all(e["tenant_id"] == "tenant__DEMO" for e in audit)
    actions = {e["action"] for e in audit}
    assert {"authorize", "execute", "measure", "generate", "deploy_rule"} <= actions


def test_closed_loop_is_recorded():
    card = _run(config_B)
    assert card.initial_verdict is Verdict.MISSED and card.retest_verdict is Verdict.SEEN
    decisions = {e["action"]: e["decision"] for e in card.audit_excerpt}
    assert decisions.get("measure") == "missed"
    assert decisions.get("measure_retest") == "seen"
