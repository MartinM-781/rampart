"""Helper #1 (T1053.003 Cron) — offline guards for the unhappy paths.

Locks the three review properties that set the standard for every later helper:
  1. scope guard runs BEFORE any execute — an OUT-OF-SCOPE target is REFUSED;
  2. cleanup ALWAYS runs (try/finally), even when the atomic fails, + verify
     catches a lingering artifact (no backdoor left behind);
  3. only established ART is invoked (the command delegates to Invoke-AtomicTest,
     no side-channel attack code) — and the new TTP is NOT in the audited registry.
Plus the IR/emit/generator FIM extension that lets the persistence gap be closed.
"""
import pytest

from rampart_engine.audit.log import AuditLog
from rampart_engine.config import ArtConfig, TargetConfig
from rampart_engine.core.meta import Trace
from rampart_engine.core.models import (AttackInvocation, AttackType, GapDiagnosis,
                                        GapKind, Platform, Scope, TTP)
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework, RunResult
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.helpers.linux import (build_default_registry, build_review_registry,
                                          CRON_PERSISTENCE)
from rampart_engine.llm.base import GenerateResult
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.rulegen.generator import RuleGenerator
from rampart_engine.rules.emit_wazuh import emit_wazuh
from rampart_engine.rules.ir import FileIntegrity, RuleIR
from rampart_engine.scope.guard import ScopeGuard, ScopeViolation

_TTP = TTP("T1053.003", "Scheduled Task/Job: Cron", Platform.LINUX, AttackType.PERSISTENCE)
_ART = ArtConfig(invoke_cmd="docker exec tgt pwsh -NoProfile -Command",
                 atomics_path="/opt/AtomicRedTeam/atomics",
                 module_path="/opt/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1")
_TARGET = TargetConfig(host="lab-ssh-01", ssh_port=2222, ssh_user="root")
_VERIFY = "if (Test-Path '/etc/cron.d/persistevil') { exit 0 } else { exit 1 }"
_INV = AttackInvocation("linux.persistence.cron", _TTP, "lab-ssh-01", {"test_numbers": "3"},
                        plants_artifact=True, cleanup_verify=_VERIFY)


def _scope(hosts=("lab-ssh-01",)):
    return Scope(tenant_id="t", allowed_hosts=frozenset(hosts),
                 forbidden_actions=frozenset({"exfiltrate"}), max_attempts=50)


# --- (3) the new TTP is NOT audited until reviewed -------------------------- #
def test_audit_state_of_registries():
    # cron is AUDITED (human sign-off 2026-06-09): now in the default/product registry
    assert build_default_registry().get("linux.persistence.cron") is not None
    assert CRON_PERSISTENCE.technique_id == "T1053.003"
    # an audited artifact-planting helper MUST carry a cleanup_verify (fail-closed)
    assert CRON_PERSISTENCE.plants_artifact and CRON_PERSISTENCE.cleanup_verify
    # the dropped dud must not linger anywhere
    assert build_review_registry().get("linux.persistence.ssh_authorized_keys") is None


# --- (3) command delegates to ART only, no attack code ---------------------- #
def test_command_is_pure_art():
    fw = AtomicRedTeamFramework(_ART, _TARGET, runner=_SpyRunner())
    script = fw.build_command(_INV)[-1]
    assert "Invoke-AtomicTest T1053.003" in script
    assert "-PathToAtomicsFolder" in script and "-TestNumbers 3" in script and "-Confirm:$false" in script
    for forbidden in ("echo", ">>", "/etc/cron.d", "crontab", "ssh-keygen", "curl", "bash -c"):
        assert forbidden not in script   # no home-grown attack verbs alongside ART


class _SpyRunner:
    def __init__(self, fail_test=False, dirty=False, verify_unrunnable=False,
                 cleanup_fails=False, verify_vacant=False):
        self.calls = []
        self.fail_test = fail_test
        self.dirty = dirty                  # cleanup ineffective: artifact lingers after cleanup
        self.verify_unrunnable = verify_unrunnable
        self.cleanup_fails = cleanup_fails
        self.verify_vacant = verify_vacant  # verify pattern never matches, even when present
        self._cleaned = False

    def run(self, args, timeout=180):
        self.calls.append(args)
        script = args[-1] if args else ""
        if "Invoke-AtomicTest" in script:        # the ART test / its cleanup
            if "-Cleanup" in script:
                self._cleaned = True
                return RunResult(ok=not self.cleanup_fails, returncode=1 if self.cleanup_fails else 0)
            return RunResult(ok=not self.fail_test)
        # else: the per-helper verify existence-check (run via invoke_cmd). Reality
        # model: the artifact is PRESENT before cleanup (rc 0) and ABSENT after (rc 1)
        # -- unless cleanup was ineffective (dirty -> lingers) or the verify is vacant
        # (never matches, even while present). This lets us exercise BOTH the
        # non-vacancy proof (pre-cleanup) and the clean proof (post-cleanup).
        if self.verify_unrunnable:
            return RunResult(ok=False, returncode=-1, stderr="cannot run")
        if self.verify_vacant:
            return RunResult(ok=False, returncode=1)  # never detects the artifact
        present = (not self._cleaned) or self.dirty
        return RunResult(ok=present, returncode=0 if present else 1)  # 0 == present


# --- (1) scope guard refuses an OUT-OF-SCOPE target ------------------------- #
def test_scope_guard_refuses_out_of_scope_target():
    inv = AttackInvocation("linux.persistence.cron", _TTP, "prod-db-01", {"test_numbers": "3"})
    with pytest.raises(ScopeViolation):
        ScopeGuard().authorize_invocation(inv, _scope(hosts=("lab-ssh-01",)), AuditLog(), Trace())


def test_scope_guard_allows_in_scope_target():
    audit = AuditLog()
    ScopeGuard().authorize_invocation(_INV, _scope(), audit, Trace())
    assert any(e.get("decision") == "allow" for e in audit.to_list())


# --- (2) cleanup ALWAYS runs (even on failure) + verify catches dirt -------- #
def test_cleanup_runs_even_on_test_failure():
    spy = _SpyRunner(fail_test=True)
    AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    cleanups = [c for c in spy.calls if c and "-Cleanup" in c[-1]]
    assert cleanups, "cleanup must run even after a failed atomic"


def test_verify_clean_raises_if_artifact_remains():
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_SpyRunner(dirty=True)).execute(_INV, _scope())


def test_verify_clean_fails_loud_when_check_cannot_run():
    # An un-runnable verification is NOT evidence of a clean lab -> hard failure.
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET,
                               runner=_SpyRunner(verify_unrunnable=True)).execute(_INV, _scope())


def test_cleanup_command_failure_is_loud():
    # A silently-failed cleanup command must surface, not be discarded.
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET,
                               runner=_SpyRunner(cleanup_fails=True)).execute(_INV, _scope())


# --- audit conditions: input allow-list + fail-closed verify ---------------- #
def test_input_allow_list_rejects_injection():
    # a crafted test_numbers must never reach the string-built pwsh command
    spy = _SpyRunner()
    inv = AttackInvocation("linux.persistence.cron", _TTP, "lab-ssh-01",
                           {"test_numbers": "3; Remove-Item -Recurse /"},
                           plants_artifact=True, cleanup_verify=_VERIFY)
    with pytest.raises(ValueError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(inv, _scope())
    assert spy.calls == []  # rejected before any ART invocation


def test_fail_closed_when_planting_helper_has_no_verify():
    # an artifact-planting invocation with NO cleanup_verify must refuse to claim clean
    inv = AttackInvocation("linux.persistence.cron", _TTP, "lab-ssh-01",
                           {"test_numbers": "3"}, plants_artifact=True, cleanup_verify="")
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_SpyRunner()).execute(inv, _scope())


# --- audit condition (standing): the verify must be proven NON-VACANT ------- #
def test_verify_present_catches_a_vacant_verify():
    # If the verify pattern never matches what the atomic plants, a post-cleanup
    # "clean" verdict is meaningless (it would pass even on a failed cleanup). The
    # pre-cleanup non-vacancy proof must catch it and FAIL LOUD — and cleanup still
    # runs (try/finally), so a vacant verify never leaves the lab dirty silently.
    spy = _SpyRunner(verify_vacant=True)
    with pytest.raises(RuntimeError, match="VACANT|did NOT detect"):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    assert any("-Cleanup" in c[-1] for c in spy.calls)


def test_healthy_run_proves_non_vacant_then_clean_in_order():
    # The whole flow, exact order: atomic -> verify DETECTS artifact (non-vacant)
    # -> cleanup -> verify confirms GONE. artifact_confirmed_present records the proof.
    spy = _SpyRunner()
    res = AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    assert res.artifact_confirmed_present is True
    kinds = ["cleanup" if "-Cleanup" in c[-1] else "test" if "Invoke-AtomicTest" in c[-1]
             else "verify" for c in spy.calls]
    assert kinds == ["test", "verify", "cleanup", "verify"]


# --- (1, hardened) execute() SELF-GUARDS — no bypass via a direct call ------ #
def test_execute_self_guards_against_out_of_scope_caller():
    spy = _SpyRunner()
    inv = AttackInvocation("linux.persistence.cron", _TTP, "prod-db-01", {"test_numbers": "3"})
    # direct execute() with an out-of-scope target must raise BEFORE any ART call
    with pytest.raises(ScopeViolation):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(inv, _scope(hosts=("lab-ssh-01",)))
    assert spy.calls == []  # no Invoke-AtomicTest, no cleanup — nothing ran


def test_ssh_brute_execute_also_self_guards():
    from rampart_engine.frameworks.ssh_brute import SshBruteFramework
    inv = AttackInvocation("linux.credential_access.ssh_password_guessing", _TTP, "prod-db-01", {})
    with pytest.raises(ScopeViolation):
        SshBruteFramework(_TARGET).execute(inv, _scope(hosts=("lab-ssh-01",)))


# --- IR / emit / generator FIM extension ------------------------------------ #
def test_ir_file_integrity_roundtrip():
    ir = RuleIR("t", "T1053.003", {}, {}, file_integrity=FileIntegrity("cron.d"))
    assert RuleIR.from_dict(ir.to_dict()).file_integrity.path_contains == "cron.d"
    assert ir.validate()[0]


def test_emit_wazuh_renders_fim_syscheck_rule():
    ir = RuleIR("cron.d persistence", "T1053.003", {}, {}, level="high",
                file_integrity=FileIntegrity("cron.d"))
    xml = emit_wazuh(ir, build_ssh_schema("standard"))
    assert "<if_group>syscheck</if_group>" in xml
    assert '<field name="file">cron.d</field>' in xml
    assert "T1053.003" in xml and "same_source_ip" not in xml


class _FimGenProvider(DeterministicMockProvider):
    def generate(self, prompt, context=None):
        if (context or {}).get("intent") == "generate_rule":
            return GenerateResult(structured={"rule": {
                "title": "cron.d job created (persistence)", "technique_id": "T1053.003",
                "logsource": {"product": "linux", "service": "sshd"},
                "file_integrity": {"path_contains": "cron.d", "events": ["added", "modified"]},
                "level": "high", "description": "new file in /etc/cron.d"}},
                provider=self.name, raw="fim")
        return super().generate(prompt, context)


def test_generator_produces_a_fim_rule_for_persistence():
    ir = RuleGenerator(_FimGenProvider()).generate(
        _TTP, GapDiagnosis(GapKind.ABSENT_RULE, "no rule"), build_ssh_schema("standard"), 1, Trace())
    assert ir.file_integrity is not None and ir.file_integrity.path_contains == "cron.d"
    assert ir.correlation is None  # FIM rule drops correlation
    assert "syscheck" in emit_wazuh(ir, build_ssh_schema("standard"))
