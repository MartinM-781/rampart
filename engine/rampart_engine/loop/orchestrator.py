"""Campaign orchestrator — drives the validation loop state machine end-to-end.

  scope -> synthesize -> authorize -> execute -> measure
        -> (SEEN: report)
        -> (MISSED/PARTIAL: gap -> generate -> deploy -> re-test -> report)

Honesty rules (validated):
  * A gap is "closed" ONLY if the re-test verdict is SEEN — never inferred from
    "a rule was generated/deployed".
  * If generation fails (RuleGenerationError) or the deploy fails (deploy.ok is
    False), the loop terminates WITHOUT a re-test and claims no closure.

Multi-tenant: ``tenant``/``scope.tenant_id`` threads through every step and into
the audit log. Closing the loop by deploying happens in the **lab only**; in
production it is gated behind human approval.
"""
from __future__ import annotations

import time
from typing import Callable, Optional

from ..audit.log import AuditLog
from ..catalog import TechniqueCatalog
from ..core.meta import MetaSource, Trace
from ..core.models import DefensibilityCard, DetectionRule, GapKind, Scope, Tenant, TTP, Verdict
from ..core.state import CampaignState, assert_transition
from ..frameworks.base import AttackFramework
from ..gaps.analyzer import GapAnalyzer
from ..helpers.registry import HelperRegistry
from ..llm.base import LlmProvider
from ..measure.correlator import DetectionCorrelator
from ..pipeline.two_stage import TwoStagePipeline
from ..rulegen.generator import RuleGenerationError, RuleGenerator
from ..rules.emit_wazuh import emit_wazuh
from ..rules.shapes import (requires_command_telemetry, is_field_narrowed_logmatch,
                            logmatch_event_id, ground_logmatch,
                            correlation_event_id, ground_correlation_count)
from ..scope.guard import ScopeGuard
from ..siem.base import SiemConnector


class CampaignOrchestrator:
    def __init__(self, llm: LlmProvider, registry: HelperRegistry,
                 framework: AttackFramework, siem: SiemConnector,
                 audit: Optional[AuditLog] = None,
                 catalog: Optional[TechniqueCatalog] = None,
                 pipeline_wait_sec: int = 0,
                 readiness: Optional[Callable[[str], bool]] = None,
                 telemetry: Optional["TelemetryController"] = None,
                 min_classification_confidence: float = 0.0,
                 rulegen_max_attempts: int = 3) -> None:
        self.pipeline = TwoStagePipeline(
            llm, registry, catalog,
            min_classification_confidence=min_classification_confidence)
        self.correlator = DetectionCorrelator()
        self.gap_analyzer = GapAnalyzer(llm)
        self.rule_generator = RuleGenerator(llm, max_attempts=rulegen_max_attempts)
        self.scope_guard = ScopeGuard()
        self.framework = framework
        self.siem = siem
        self.audit = audit or AuditLog()
        self.pipeline_wait_sec = pipeline_wait_sec
        # Optional pre-execute readiness gate (e.g. wait for the SIEM agent to be
        # Active after a manager restart) so the attack never runs into a blind
        # collector. Generic hook — Wazuh specifics stay in the connector. No-op
        # (None) for the sim.
        self.readiness = readiness
        # Optional telemetry controller: closes a NO_TELEMETRY gap by provisioning the
        # missing data source (LAB closed-loop) or, by default, recommending it (PROD
        # HITL). None -> NO_TELEMETRY gaps are reported, never auto-closed.
        self.telemetry = telemetry

    def run_validation(self, rule: DetectionRule, scope: Scope, tenant: Tenant) -> DefensibilityCard:
        trace = Trace()
        state = CampaignState.SCOPED
        self.audit.record(tenant.id, "orchestrator", "campaign_start",
                          meta={"rule": rule.id, "siem": self.siem.name})

        inv = self.pipeline.synthesize_attack(rule, scope, trace)
        state = assert_transition(state, CampaignState.PLANNED)
        state = assert_transition(state, CampaignState.SYNTHESIZED)

        # Authorization is deterministic and happens BEFORE any execution.
        self.scope_guard.authorize_invocation(inv, scope, self.audit, trace)

        self._await_readiness(inv.target_host, trace, "initial")
        execution = self.framework.execute(inv, scope, label="initial")
        state = assert_transition(state, CampaignState.EXECUTED)
        self.audit.record(tenant.id, "executor", "execute",
                          meta={"host": inv.target_host, "attempts": execution.observed,
                                "framework": execution.framework})
        trace.record("execute", MetaSource.DETERMINISTIC, label="initial",
                     host=inv.target_host, framework=execution.framework,
                     attempts=execution.observed,
                     artifact_confirmed_present=execution.artifact_confirmed_present)

        if self.pipeline_wait_sec:
            time.sleep(self.pipeline_wait_sec)
        alerts = self.siem.fetch_alerts(inv.target_host, since=execution.started_at)
        measurement = self.correlator.correlate(inv.ttp, execution, alerts)
        state = assert_transition(state, CampaignState.MEASURED)
        self.audit.record(tenant.id, "correlator", "measure",
                          decision=measurement.verdict.value, meta={"reason": measurement.reason})
        trace.record("measure", MetaSource.DETERMINISTIC, label="initial",
                     verdict=measurement.verdict.value, reason=measurement.reason)

        if measurement.verdict is Verdict.SEEN:
            assert_transition(state, CampaignState.REPORTED)
            return self._card(inv.ttp, measurement.verdict, trace, status="none")

        schema = self.siem.fetch_schema()

        # -- gap ------------------------------------------------------------ #
        state = assert_transition(state, CampaignState.GAP_ANALYZED)
        gap = self.gap_analyzer.analyze(inv.ttp, self.siem.fetch_rules(),
                                        measurement, execution, schema, trace)
        self.audit.record(tenant.id, "gap_analyzer", "analyze", decision=gap.kind.value,
                          meta={"explanation": gap.explanation})

        # -- telemetry source + command observation (process_exec only) ---- #
        # A process_exec rule MUST be grounded on the REAL observed command (the
        # 2026-06-09 finding), so for these techniques RAMPART determines the telemetry
        # source and reads back the executed command line. Two cases:
        #   * NO_TELEMETRY  — the host emits nothing: PROVISION the source (heavier half;
        #     LAB closed-loop / PROD recommend-only), then PROBE + observe. A missing data
        #     source can't be fixed by a SIEM rule; if it can't be provisioned, do NOT
        #     claim closure.
        #   * telemetry PRESENT (e.g. Windows 4688 already audited) — CONFIRM the source
        #     and observe the command the INITIAL execute already produced; no probe, and
        #     no telemetry "remediation" is claimed (nothing was provisioned).
        telemetry_source: Optional[str] = None
        telemetry_remediation: Optional[dict] = None
        observed_commands: list[str] = []
        if requires_command_telemetry(inv.ttp.technique_id):
            from ..telemetry.controller import RecommendOnlyTelemetryController
            controller = self.telemetry or RecommendOnlyTelemetryController()
            if gap.kind is GapKind.NO_TELEMETRY:
                tele = controller.ensure_command_telemetry(inv.target_host)
                telemetry_remediation = {"kind": tele.kind, "ok": tele.ok, "detail": tele.detail}
                self.audit.record(tenant.id, "telemetry", "provision",
                                  decision="ok" if tele.ok else "recommend",
                                  meta=telemetry_remediation)
                trace.record("telemetry_remediation",
                             MetaSource.DETERMINISTIC if tele.ok else MetaSource.FALLBACK,
                             kind=tele.kind, ok=tele.ok)
                if not tele.ok:
                    # Host telemetry not provisioned (PROD HITL, or lab enable failed) ->
                    # cannot close: the data source is still missing. Report, don't fake it.
                    assert_transition(state, CampaignState.REPORTED)
                    return self._card(inv.ttp, measurement.verdict, trace, gap=gap,
                                      status="telemetry_required",
                                      telemetry_remediation=telemetry_remediation)
                telemetry_source = tele.kind
                # PROBE + OBSERVE: now that telemetry is on, re-run the atomic and read the
                # REAL command it executed, so the process_exec rule is GROUNDED on the
                # observed command (not the LLM's canonical IOC).
                self.scope_guard.authorize_invocation(inv, scope, self.audit, trace)
                self._await_readiness(inv.target_host, trace, "probe")
                probe = self.framework.execute(inv, scope, label="probe")
                if self.pipeline_wait_sec:
                    time.sleep(min(self.pipeline_wait_sec, 5))   # let snoopy -> auth.log flush
                observed_commands = controller.observe_commands(
                    inv.target_host, inv.ioc_hint, since=probe.started_at)
            else:
                # Telemetry is already present (host_event_count > 0): confirm the source
                # and observe the command the INITIAL execute produced. No provisioning,
                # no probe — the command line is already in the telemetry.
                tele = controller.ensure_command_telemetry(inv.target_host)
                trace.record("telemetry_confirm",
                             MetaSource.DETERMINISTIC if tele.ok else MetaSource.FALLBACK,
                             kind=tele.kind, ok=tele.ok)
                if tele.ok:
                    telemetry_source = tele.kind
                    observed_commands = controller.observe_commands(
                        inv.target_host, inv.ioc_hint, since=execution.started_at)
            trace.record("observe_command", MetaSource.DETERMINISTIC, hint=inv.ioc_hint,
                         count=len(observed_commands), sample=observed_commands[:3])

        # -- field-narrowed log-match: GROUND on the observed event -------- #
        # For techniques whose native Event ID is too broad (Kerberoasting 4769, AS-REP
        # 4768), RAMPART reads the REAL event the initial execute produced and grounds the
        # rule's narrowing field(s) on its observed values (never the LLM) — selecting the
        # SALIENT event deployment-agnostically (a roastable SPN/no-preauth account, not
        # normal Kerberos). No salient event observed -> no grounding -> generate refuses
        # (no closed=True without a provable match, same invariant as process_exec).
        grounded_logmatch = None
        if is_field_narrowed_logmatch(inv.ttp.technique_id):
            eid = logmatch_event_id(inv.ttp.technique_id)
            events = self.siem.fetch_events(inv.target_host, eid, since=execution.started_at)
            grounded_logmatch = ground_logmatch(inv.ttp.technique_id, events)
            trace.record("observe_event", MetaSource.DETERMINISTIC, event_id=eid,
                         count=len(events), grounded=bool(grounded_logmatch),
                         fields=(list(grounded_logmatch[1]) if grounded_logmatch else None))

        # -- correlation: GROUND the threshold on the observed burst ------- #
        # For a correlated technique (password spraying) RAMPART reads the native failure
        # events the initial execute produced and grounds the frequency threshold on the
        # observed BREADTH (distinct target accounts from one source), never the LLM. No
        # real burst observed -> no grounded count -> generate refuses (hard invariant).
        grounded_correlation = None
        ceid = correlation_event_id(inv.ttp.technique_id)
        if ceid is not None:
            cevents = self.siem.fetch_events(inv.target_host, ceid, since=execution.started_at)
            grounded_correlation = ground_correlation_count(inv.ttp.technique_id, cevents)
            trace.record("observe_burst", MetaSource.DETERMINISTIC, event_id=ceid,
                         count=len(cevents), grounded_count=grounded_correlation)

        # -- generate (real generation; may fail) -------------------------- #
        try:
            ir = self.rule_generator.generate(inv.ttp, gap, schema, execution.observed,
                                              trace, telemetry_source=telemetry_source,
                                              observed_commands=observed_commands,
                                              grounded_logmatch=grounded_logmatch,
                                              grounded_correlation_count=grounded_correlation)
        except RuleGenerationError as exc:
            self.audit.record(tenant.id, "rule_generator", "generate",
                              decision="failed", meta={"error": str(exc)})
            assert_transition(state, CampaignState.REPORTED)
            return self._card(inv.ttp, measurement.verdict, trace, gap=gap,
                              status="generation_failed")
        native = emit_wazuh(ir, schema)
        state = assert_transition(state, CampaignState.RULE_GENERATED)
        self.audit.record(tenant.id, "rule_generator", "generate", decision="ok",
                          meta={"technique": ir.technique_id})

        # -- deploy (lab closed-loop; may fail) ---------------------------- #
        deploy = self.siem.deploy_rule(ir, native)
        self.audit.record(tenant.id, "siem", "deploy_rule",
                          decision="ok" if deploy.ok else "fail", meta={"detail": deploy.detail})
        trace.record("deploy_rule", MetaSource.DETERMINISTIC, ok=deploy.ok, detail=deploy.detail)
        if not deploy.ok:
            assert_transition(state, CampaignState.REPORTED)
            return self._card(inv.ttp, measurement.verdict, trace, gap=gap, ir=ir,
                              native=native, status="deploy_failed", deploy_ok=False,
                              telemetry_remediation=telemetry_remediation)
        state = assert_transition(state, CampaignState.RULE_DEPLOYED)

        # -- re-test -------------------------------------------------------- #
        # Re-authorize before the re-test execute too — every execute is gated,
        # not just the initial one (defence in depth; the framework also self-guards).
        self.scope_guard.authorize_invocation(inv, scope, self.audit, trace)
        self._await_readiness(inv.target_host, trace, "retest")
        execution2 = self.framework.execute(inv, scope, label="retest")
        state = assert_transition(state, CampaignState.RETESTED)
        trace.record("execute", MetaSource.DETERMINISTIC, label="retest",
                     host=inv.target_host, framework=execution2.framework,
                     attempts=execution2.observed,
                     artifact_confirmed_present=execution2.artifact_confirmed_present)
        if self.pipeline_wait_sec:
            time.sleep(self.pipeline_wait_sec)
        alerts2 = self.siem.fetch_alerts(inv.target_host, since=execution2.started_at)
        measurement2 = self.correlator.correlate(inv.ttp, execution2, alerts2)
        state = assert_transition(state, CampaignState.MEASURED)
        self.audit.record(tenant.id, "correlator", "measure_retest",
                          decision=measurement2.verdict.value)
        trace.record("measure", MetaSource.DETERMINISTIC, label="retest",
                     verdict=measurement2.verdict.value, reason=measurement2.reason)

        assert_transition(state, CampaignState.REPORTED)
        return self._card(inv.ttp, measurement.verdict, trace, gap=gap, ir=ir, native=native,
                          retest=measurement2.verdict, status="deployed", deploy_ok=True,
                          telemetry_remediation=telemetry_remediation)

    def _await_readiness(self, host: str, trace: Trace, label: str) -> None:
        """Block until the target is observable by the SIEM (agent Active), so the
        attack is never launched into a blind collector after a manager restart.
        Deterministic, traced; no-op when no readiness gate is wired (sim)."""
        if self.readiness is None:
            return
        active = self.readiness(host)
        trace.record("agent_readiness", MetaSource.DETERMINISTIC, host=host,
                     label=label, active=bool(active))

    def _card(self, ttp: TTP, initial_verdict: Verdict, trace: Trace, *, gap=None, ir=None,
              native=None, retest: Optional[Verdict] = None, status: str = "none",
              deploy_ok: Optional[bool] = None,
              telemetry_remediation: Optional[dict] = None) -> DefensibilityCard:
        return DefensibilityCard(
            ttp=ttp, breached=True, initial_verdict=initial_verdict, gap=gap,
            generated_rule_ir=ir, generated_rule_native=native, retest_verdict=retest,
            remediation_status=status, deploy_ok=deploy_ok,
            telemetry_remediation=telemetry_remediation, trace=trace,
            audit_excerpt=self.audit.to_list(),
        )
