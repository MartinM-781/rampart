"""Helper #2 (T1136.001 Create Local Account) — the two audit proofs, cron-rigor.

Mirrors the cron helper's unhappy-path guards for the create-account helper:
  1. scope guard refuses an OUT-OF-SCOPE target AND execute() self-guards so the
     runner is never called (spy.calls == []) — not just "an exception is raised";
  2. cleanup runs in try/finally even if the atomic fails, and the per-helper verify
     is FAIL-CLOSED (artifact-planting helper with no verify is refused);
plus ART-only (delegates to Invoke-AtomicTest, no useradd/userdel of our own) and
the new TTP is UNDER REVIEW, not audited.
"""
import pytest

from rampart_engine.config import ArtConfig, TargetConfig
from rampart_engine.core.meta import Trace
from rampart_engine.core.models import (AttackInvocation, AttackType, GapDiagnosis,
                                        GapKind, Platform, Scope, TTP)
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework, RunResult
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.helpers.linux import build_default_registry, CREATE_ACCOUNT
from rampart_engine.llm.base import GenerateResult
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.rulegen.generator import RuleGenerator
from rampart_engine.rules.emit_wazuh import emit_wazuh
from rampart_engine.rules.ir import LogMatch, RuleIR
from rampart_engine.scope.guard import ScopeGuard, ScopeViolation

_TTP = TTP("T1136.001", "Create Account: Local Account", Platform.LINUX, AttackType.PERSISTENCE)
_ART = ArtConfig(invoke_cmd="docker exec tgt pwsh -NoProfile -Command",
                 atomics_path="/opt/AtomicRedTeam/atomics",
                 module_path="/opt/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1")
_TARGET = TargetConfig(host="lab-ssh-01", ssh_port=2222, ssh_user="root")
_INV = AttackInvocation("linux.persistence.create_account", _TTP, "lab-ssh-01",
                        {"test_numbers": "1"}, plants_artifact=CREATE_ACCOUNT.plants_artifact,
                        cleanup_verify=CREATE_ACCOUNT.cleanup_verify)


def _scope(hosts=("lab-ssh-01",)):
    return Scope(tenant_id="t", allowed_hosts=frozenset(hosts),
                 forbidden_actions=frozenset({"exfiltrate"}), max_attempts=50)


class _SpyRunner:
    def __init__(self, fail_test=False, dirty=False, verify_vacant=False):
        self.calls = []
        self.fail_test = fail_test
        self.dirty = dirty                  # cleanup ineffective: account lingers after userdel
        self.verify_vacant = verify_vacant  # verify pattern never matches the created name
        self._cleaned = False

    def run(self, args, timeout=180):
        self.calls.append(args)
        script = args[-1] if args else ""
        if "Invoke-AtomicTest" in script:
            if "-Cleanup" in script:
                self._cleaned = True
                return RunResult(ok=True)
            return RunResult(ok=not self.fail_test)
        # verify existence-check: PRESENT before cleanup (rc 0), ABSENT after (rc 1),
        # unless cleanup was ineffective (dirty) or the verify pattern is vacant.
        if self.verify_vacant:
            return RunResult(ok=False, returncode=1)  # never detects the account
        present = (not self._cleaned) or self.dirty
        return RunResult(ok=present, returncode=0 if present else 1)  # 0 == present


# --- AUDITED (human sign-off 2026-06-09, proven LIVE closed=True) ----------- #
def test_create_account_is_audited():
    # promoted to the default/product registry after the live proof + non-vacancy
    assert build_default_registry().get("linux.persistence.create_account") is not None
    assert CREATE_ACCOUNT.technique_id == "T1136.001"
    # an audited artifact-planting helper MUST carry a non-empty cleanup_verify (fail-closed)
    assert CREATE_ACCOUNT.plants_artifact and CREATE_ACCOUNT.cleanup_verify


# --- proof 1: scope guard refuses out-of-scope (+ execute self-guards) ------ #
def test_scope_guard_refuses_out_of_scope_target():
    inv = AttackInvocation("linux.persistence.create_account", _TTP, "prod-db-01", {"test_numbers": "1"})
    with pytest.raises(ScopeViolation):
        ScopeGuard().assert_in_scope(inv, _scope(hosts=("lab-ssh-01",)))


def test_execute_self_guards_and_runs_nothing_out_of_scope():
    spy = _SpyRunner()
    inv = AttackInvocation("linux.persistence.create_account", _TTP, "prod-db-01", {"test_numbers": "1"})
    with pytest.raises(ScopeViolation):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(inv, _scope(hosts=("lab-ssh-01",)))
    assert spy.calls == []   # useradd is NEVER launched on an out-of-scope host


# --- proof 2: cleanup try/finally + fail-closed verify ---------------------- #
def test_cleanup_runs_even_on_atomic_failure():
    spy = _SpyRunner(fail_test=True)
    AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    assert any("-Cleanup" in c[-1] for c in spy.calls), "userdel cleanup must run even on failure"


def test_verify_fail_closed_if_account_remains():
    # verify (Select-String /etc/passwd) exits 0 == user present -> hard failure
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_SpyRunner(dirty=True)).execute(_INV, _scope())


def test_verify_fail_closed_without_cleanup_verify():
    inv = AttackInvocation("linux.persistence.create_account", _TTP, "lab-ssh-01",
                           {"test_numbers": "1"}, plants_artifact=True, cleanup_verify="")
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_SpyRunner()).execute(inv, _scope())


# --- audit condition (standing): the verify must be proven NON-VACANT ------- #
# Closes the advisor gap (2026-06-09): if ART T1136.001-1 creates a name other
# than 'evil_user', the verify greps a user that never exists -> always "clean",
# even on a failed cleanup. The pre-cleanup non-vacancy proof catches exactly that.
def test_verify_present_catches_a_vacant_verify():
    spy = _SpyRunner(verify_vacant=True)
    with pytest.raises(RuntimeError, match="VACANT|did NOT detect"):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    assert any("-Cleanup" in c[-1] for c in spy.calls)   # cleanup still ran (try/finally)


def test_healthy_run_proves_non_vacant_then_clean_in_order():
    # atomic -> verify DETECTS account (non-vacant, exit 0) -> userdel -> verify GONE.
    spy = _SpyRunner()
    res = AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_INV, _scope())
    assert res.artifact_confirmed_present is True
    kinds = ["cleanup" if "-Cleanup" in c[-1] else "test" if "Invoke-AtomicTest" in c[-1]
             else "verify" for c in spy.calls]
    assert kinds == ["test", "verify", "cleanup", "verify"]


# --- ART only --------------------------------------------------------------- #
def test_command_is_pure_art():
    script = AtomicRedTeamFramework(_ART, _TARGET, runner=_SpyRunner()).build_command(_INV)[-1]
    assert "Invoke-AtomicTest T1136.001" in script and "-TestNumbers 1" in script
    for forbidden in ("useradd", "userdel", "echo", ">>", "/etc/passwd", "adduser", "bash -c"):
        assert forbidden not in script   # no home-grown account-creation alongside ART


# --- IR / emit / generator LOG-MATCH extension ------------------------------ #
# Why log-match and not FIM: useradd replaces /etc/passwd by rename, which Wazuh's
# realtime FIM catches unreliably (a manager restart re-arms realtime, and the 550
# rename event doesn't carry the path substring). The reliable signal is the
# useradd syslog line -> Wazuh rule 5902 "New user added". We chain on it.
def test_ir_log_match_roundtrip():
    ir = RuleIR("t", "T1136.001", {}, {}, log_match=LogMatch(program="useradd", match="new user"))
    back = RuleIR.from_dict(ir.to_dict())
    assert back.log_match.program == "useradd" and back.log_match.match == "new user"
    assert ir.validate()[0]


def test_emit_wazuh_chains_log_match_on_native_useradd_rule():
    ir = RuleIR("local account created (persistence)", "T1136.001", {}, {}, level="high",
                log_match=LogMatch(program="useradd", match="new user"))
    xml = emit_wazuh(ir, build_ssh_schema("standard"))
    # chain on Wazuh-native 5902 ("New user added") — reliable, no redundant <match>
    assert "<if_sid>5902</if_sid>" in xml
    assert 'level="12"' in xml and "<id>T1136.001</id>" in xml
    assert "syscheck" not in xml and "same_source_ip" not in xml  # not FIM, not correlation


def test_emit_wazuh_log_match_falls_back_to_program_and_message():
    # an unknown program (no native parent SID) -> match program_name + message text
    ir = RuleIR("odd persistence", "T9999", {}, {}, level="medium",
                log_match=LogMatch(program="weirdtool", match="planted marker"))
    xml = emit_wazuh(ir, build_ssh_schema("standard"))
    assert "<if_sid>" not in xml
    assert "<program_name>weirdtool</program_name>" in xml
    assert "<match>planted marker</match>" in xml


class _LogMatchGenProvider(DeterministicMockProvider):
    def generate(self, prompt, context=None):
        if (context or {}).get("intent") == "generate_rule":
            return GenerateResult(structured={"rule": {
                "title": "local user account created (useradd)", "technique_id": "T1136.001",
                "logsource": {"product": "linux", "service": "useradd"},
                "log_match": {"program": "useradd", "match": "new user"},
                "level": "high", "description": "a new local account was created"}},
                provider=self.name, raw="logmatch")
        return super().generate(prompt, context)


def test_generator_produces_a_log_match_rule_for_create_account():
    ir = RuleGenerator(_LogMatchGenProvider()).generate(
        _TTP, GapDiagnosis(GapKind.ABSENT_RULE, "no rule"), build_ssh_schema("standard"), 1, Trace())
    assert ir.log_match is not None and ir.log_match.match == "new user"
    assert ir.correlation is None and ir.file_integrity is None  # exclusive shape
    assert "<if_sid>5902</if_sid>" in emit_wazuh(ir, build_ssh_schema("standard"))
