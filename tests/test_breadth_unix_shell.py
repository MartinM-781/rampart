"""Helper #3 (T1059.004 Unix Shell) — offline guards. THE DIFFERENT ANIMAL: a
NON-PLANTER (transient command execution).

Phase A locks the planter/non-planter distinction in the framework:
  * the planter machinery (verify-present / verify-clean) must NOT engage for a
    non-planter — "clean" = ART -Cleanup ran OK + the command exits, NOT "artifact X
    is gone" (forcing a cleanup_verify on a transient command would be vacant);
  * the standing safety invariants still hold: scope-guard BEFORE execute, ART-only,
    cleanup ALWAYS runs (even on a failed atomic).
(Detection shape + telemetry-gap logic are exercised in the B/C test sections.)
"""
import pytest

from rampart_engine.config import ArtConfig, TargetConfig
from rampart_engine.core.models import (AttackInvocation, AttackType, Platform, Scope, TTP)
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework, RunResult
from rampart_engine.helpers.linux import build_default_registry, UNIX_SHELL
from rampart_engine.scope.guard import ScopeGuard, ScopeViolation

_TTP = TTP("T1059.004", "Command and Scripting Interpreter: Unix Shell",
           Platform.LINUX, AttackType.EXECUTION)
_ART = ArtConfig(invoke_cmd="docker exec tgt pwsh -NoProfile -Command",
                 atomics_path="/opt/AtomicRedTeam/atomics",
                 module_path="/opt/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1")
_TARGET = TargetConfig(host="lab-ssh-01", ssh_port=2222, ssh_user="root")
# Non-planter invocation: NO plants_artifact, NO cleanup_verify (by design).
_INV = AttackInvocation("linux.execution.unix_shell", _TTP, "lab-ssh-01", {"test_numbers": "9"})


def _scope(hosts=("lab-ssh-01",)):
    return Scope(tenant_id="t", allowed_hosts=frozenset(hosts),
                 forbidden_actions=frozenset({"exfiltrate"}), max_attempts=50)


class _SpyRunner:
    """Records every runner call. For a non-planter there must be NO verify call —
    only the atomic test and its cleanup."""
    def __init__(self, fail_test=False):
        self.calls = []
        self.fail_test = fail_test

    def run(self, args, timeout=180):
        self.calls.append(args)
        script = args[-1] if args else ""
        if "Invoke-AtomicTest" in script:
            return RunResult(ok=not self.fail_test if "-Cleanup" not in script else True)
        # any non-ART call here would be a verify existence-check — must NOT happen
        return RunResult(ok=False, returncode=1)


def _kinds(spy):
    return ["cleanup" if "-Cleanup" in c[-1] else "test" if "Invoke-AtomicTest" in c[-1]
            else "verify" for c in spy.calls]


# --- AUDITED (human sign-off 2026-06-09, proven LIVE closed=True), non-planter ---- #
def test_unix_shell_is_audited_and_non_planter():
    assert build_default_registry().get("linux.execution.unix_shell") is not None  # audited
    assert UNIX_SHELL.technique_id == "T1059.004"
    assert UNIX_SHELL.attack_type is AttackType.EXECUTION
    assert UNIX_SHELL.plants_artifact is False        # transient — no artifact
    assert not UNIX_SHELL.cleanup_verify              # and so NO cleanup_verify (not vacant)


# --- the verify machinery must NOT engage for a non-planter ----------------- #
def test_non_planter_runs_without_verify_machinery():
    spy = _SpyRunner()
    res = AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    # only the atomic test + its cleanup ran — NO verify existence-check at all
    assert _kinds(spy) == ["test", "cleanup"]
    assert res.artifact_confirmed_present is None     # non-vacancy proof is N/A here
    assert res.success is True


def test_non_planter_cleanup_still_runs_on_atomic_failure():
    spy = _SpyRunner(fail_test=True)
    AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    assert any("-Cleanup" in c[-1] for c in spy.calls)   # cleanup ALWAYS runs


# --- standing invariants still hold ----------------------------------------- #
def test_scope_guard_refuses_out_of_scope_and_runs_nothing():
    spy = _SpyRunner()
    inv = AttackInvocation("linux.execution.unix_shell", _TTP, "prod-db-01", {"test_numbers": "9"})
    with pytest.raises(ScopeViolation):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(inv, _scope(hosts=("lab-ssh-01",)))
    assert spy.calls == []


def test_command_is_pure_art():
    script = AtomicRedTeamFramework(_ART, _TARGET, runner=_SpyRunner()).build_command(_INV)[-1]
    assert "Invoke-AtomicTest T1059.004" in script and "-TestNumbers 9" in script
    for forbidden in ("base64", "/bin/bash", "echo ", "| sh", "decode", "eval"):
        assert forbidden not in script   # no home-grown shell payload alongside ART


# ============================ PHASE B: telemetry gap ======================== #
from rampart_engine.core.meta import Trace
from rampart_engine.core.models import ExecutionResult, GapDiagnosis, GapKind, Measurement, Verdict
from rampart_engine.gaps.analyzer import GapAnalyzer
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.telemetry.controller import (KIND_AUDITD, KIND_NONE, KIND_SNOOPY,
                                                 LabCommandTelemetryController,
                                                 RecommendOnlyTelemetryController)


class _TeleRunner:
    """Mock target-exec: returns the marker the controller parses, per enable mode."""
    def __init__(self, auditd="RAMPART_AUDITD_UNAVAILABLE", snoopy="RAMPART_SNOOPY_OK"):
        self.auditd, self.snoopy = auditd, snoopy
        self.scripts = []
    def run(self, args, timeout=120):
        script = args[-1] if args else ""
        self.scripts.append(script)
        out = self.auditd if "auditctl" in script else self.snoopy if "ld.so.preload" in script else ""
        return RunResult(ok=True, stdout=out)


def test_telemetry_auditd_succeeds_reports_auditd():
    ctrl = LabCommandTelemetryController("docker exec tgt bash -lc",
                                         runner=_TeleRunner(auditd="RAMPART_AUDITD_OK"))
    r = ctrl.ensure_command_telemetry("lab-ssh-01")
    assert r.ok and r.kind == KIND_AUDITD


def test_telemetry_falls_back_to_snoopy_when_auditd_blocked():
    # container kernel rejects the execve rule -> honest fallback to snoopy
    ctrl = LabCommandTelemetryController("docker exec tgt bash -lc",
        runner=_TeleRunner(auditd="RAMPART_AUDITD_KERNEL_REJECTED", snoopy="RAMPART_SNOOPY_OK"))
    r = ctrl.ensure_command_telemetry("lab-ssh-01")
    assert r.ok and r.kind == KIND_SNOOPY
    assert "snoopy" in r.detail and "auditd" in r.detail   # honest attribution kept


def test_telemetry_fails_when_neither_available():
    ctrl = LabCommandTelemetryController("docker exec tgt bash -lc",
        runner=_TeleRunner(auditd="RAMPART_AUDITD_UNAVAILABLE", snoopy="RAMPART_SNOOPY_UNAVAILABLE"))
    r = ctrl.ensure_command_telemetry("lab-ssh-01")
    assert not r.ok and r.kind == KIND_NONE


def test_prod_controller_recommends_never_auto_enables():
    r = RecommendOnlyTelemetryController().ensure_command_telemetry("prod-01")
    assert not r.ok and r.kind == KIND_NONE
    assert "human-approved" in r.detail.lower() or "host" in r.detail.lower()


# --- gap-analyzer: NO_TELEMETRY only for telemetry-dependent techniques ----- #
def _analyze(technique_id, host_event_count, observed=1):
    ttp = TTP(technique_id, "x", Platform.LINUX,
              AttackType.EXECUTION if technique_id == "T1059.004" else AttackType.CREDENTIAL_ACCESS)
    meas = Measurement(ttp=ttp, verdict=Verdict.MISSED, matched_alerts=[],
                       observed_events=0, reason="no alert", host_event_count=host_event_count)
    execution = ExecutionResult(invocation=None, host="lab-ssh-01", started_at=0.0, ended_at=1.0,
                                events=[], success=True, attempts=observed)
    return GapAnalyzer(DeterministicMockProvider()).analyze(
        ttp, [], meas, execution, build_ssh_schema("standard"), Trace())


def test_no_telemetry_for_unix_shell_with_zero_host_events():
    # confirmed execution (attempts=1) + zero host events + telemetry-dependent technique
    assert _analyze("T1059.004", host_event_count=0).kind is GapKind.NO_TELEMETRY


def test_unix_shell_with_host_events_is_absent_rule_not_telemetry():
    # the host DID report (events present) -> it's a missing rule, not a blind host
    assert _analyze("T1059.004", host_event_count=4).kind is GapKind.ABSENT_RULE


def test_non_telemetry_technique_zero_events_is_not_telemetry_gap():
    # brute force going silent is NOT a telemetry gap (auth always logs) -> absent_rule
    assert _analyze("T1110.001", host_event_count=0).kind is GapKind.ABSENT_RULE


# ===================== PHASE C: process_exec detection shape ================ #
from rampart_engine.llm.base import GenerateResult
from rampart_engine.rulegen.generator import RuleGenerator, RuleGenerationError
from rampart_engine.rules.emit_wazuh import emit_wazuh
from rampart_engine.rules.ir import ProcessExec, RuleIR


def test_ir_process_exec_roundtrip():
    ir = RuleIR("t", "T1059.004", {}, {},
                process_exec=ProcessExec(command_contains=("base64 -d",), telemetry_source="snoopy"))
    back = RuleIR.from_dict(ir.to_dict())
    assert back.process_exec.command_contains == ("base64 -d",)
    assert back.process_exec.telemetry_source == "snoopy"
    assert ir.validate()[0]


# process_exec command_contains now carries GROUNDED tokens (binary + distinctive args)
# derived from the OBSERVED command; emit renders an ordered AND pcre2.
def test_emit_process_exec_snoopy_renders_and_pcre2():
    ir = RuleIR("base64 -> shell (T1059.004)", "T1059.004", {}, {}, level="high",
                process_exec=ProcessExec(("base64", "-d"), telemetry_source="snoopy"))
    xml = emit_wazuh(ir, build_ssh_schema("standard"))
    assert "<program_name>snoopy</program_name>" in xml
    assert '<match type="pcre2">\\bbase64\\b.*?\\-d</match>' in xml
    assert 'level="12"' in xml and "<id>T1059.004</id>" in xml
    assert "syscheck" not in xml and "if_group>audit" not in xml


def test_emit_process_exec_auditd_uses_audit_group():
    ir = RuleIR("x", "T1059.004", {}, {}, level="high",
                process_exec=ProcessExec(("base64", "-d"), telemetry_source="auditd"))
    xml = emit_wazuh(ir, build_ssh_schema("standard"))
    assert "<if_group>audit</if_group>" in xml and 'type="pcre2"' in xml


class _ProcGenProvider(DeterministicMockProvider):
    """Returns a process_exec rule whose command_contains the generator IGNORES — the
    match is GROUNDED on the observed command, not the LLM (which re-anchors on the
    canonical IOC). Here the LLM even returns the WRONG canonical IOC on purpose."""
    def generate(self, prompt, context=None):
        if (context or {}).get("intent") == "generate_rule":
            return GenerateResult(structured={"rule": {
                "title": "Suspicious command (T1059.004)", "technique_id": "T1059.004",
                "logsource": {"product": "linux", "service": "sh"},
                "process_exec": {"command_contains": ["history -c", "WRONG_CANONICAL_IOC"]},
                "level": "high", "description": "..."}}, provider=self.name, raw="proc")
        return super().generate(prompt, context)


def _gen(observed, telemetry_source="snoopy"):
    ttp = TTP("T1059.004", "Unix Shell", Platform.LINUX, AttackType.EXECUTION)
    return RuleGenerator(_ProcGenProvider()).generate(
        ttp, GapDiagnosis(GapKind.NO_TELEMETRY, "no execve telemetry"),
        build_ssh_schema("standard"), 1, Trace(),
        telemetry_source=telemetry_source, observed_commands=observed)


def test_generator_grounds_on_observed_not_llm():
    # the LLM returned `history -c` (wrong); RAMPART grounds on the OBSERVED `rm` command
    ir = _gen(["rm /root/.bash_history"], telemetry_source="snoopy")
    assert ir.process_exec.command_contains == ("rm", ".bash_history")   # from observed, NOT LLM
    assert ir.process_exec.telemetry_source == "snoopy"
    assert ir.correlation is None and ir.file_integrity is None and ir.log_match is None
    assert 'type="pcre2"' in emit_wazuh(ir, build_ssh_schema("standard"))


def test_generator_skips_shell_line_grounds_real_command():
    # the snoopy wrapper line `sh -c ...` is shell-mode (skipped); ground the real `rm`
    ir = _gen(["sh -c rm ~/.bash_history", "rm /root/.bash_history"])
    assert ir.process_exec.command_contains == ("rm", ".bash_history")


def test_generator_refuses_when_no_groundable_observation():
    # only a shell-mode line -> nothing groundable -> refuse (no closure without a match)
    with pytest.raises(RuleGenerationError):
        _gen(["sh -c rm ~/.bash_history"])
    with pytest.raises(RuleGenerationError):
        _gen([])   # no observation at all


def test_generator_refuses_too_broad_observation():
    # an observed command with NO distinctive argument -> cannot ground precisely -> refuse
    with pytest.raises(RuleGenerationError):
        _gen(["ls -la /tmp"])


def test_generator_refuses_process_exec_without_determined_telemetry_source():
    with pytest.raises(RuleGenerationError, match="telemetry_source"):
        _gen(["rm /root/.bash_history"], telemetry_source=None)
