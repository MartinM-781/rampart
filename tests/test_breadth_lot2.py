"""Breadth lot 2 (T1070.003 / T1548.001 / T1003.008) — audit-standard guards.

Applies docs/BACKLOG.md "Politique d'audit des helpers offensifs" to the 3 new
helpers. The 2 NON-PLANTERS (history-clear, setuid-recon) exercise the conditions
that apply to a transient command (scope-guard, cleanup-always, ART-only, input
allow-list) and prove the planter verify machinery does NOT engage. The 1 PLANTER
(/etc/passwd access — writes a temp file) gets the FULL set incl. fail-closed +
non-vacancy verify. All in build_review_registry ONLY (never default).
"""
import pytest

from rampart_engine.config import ArtConfig, TargetConfig
from rampart_engine.core.models import (AttackInvocation, AttackType, Platform, Scope, TTP)
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework, RunResult
from rampart_engine.helpers.linux import (build_default_registry, build_review_registry,
                                          CLEAR_BASH_HISTORY, SETUID_RECON, ETC_PASSWD_ACCESS)
from rampart_engine.scope.guard import ScopeGuard, ScopeViolation

_ART = ArtConfig(invoke_cmd="docker exec tgt pwsh -NoProfile -Command",
                 atomics_path="/opt/AtomicRedTeam/atomics",
                 module_path="/opt/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1")
_TARGET = TargetConfig(host="lab-ssh-01", ssh_port=2222, ssh_user="root")


def _scope(hosts=("lab-ssh-01",)):
    return Scope(tenant_id="t", allowed_hosts=frozenset(hosts),
                 forbidden_actions=frozenset({"exfiltrate"}), max_attempts=50)


def _inv(helper, host="lab-ssh-01", tests=None):
    return AttackInvocation(helper.id, TTP(helper.technique_id, helper.technique_name,
                            Platform.LINUX, helper.attack_type), host,
                            {"test_numbers": tests or helper.params[1].default},
                            plants_artifact=helper.plants_artifact,
                            cleanup_verify=helper.cleanup_verify)


class _Spy:
    """present-before-cleanup / absent-after model (covers planter verify); for a
    non-planter no verify call happens at all."""
    def __init__(self, fail_test=False, dirty=False, vacant=False):
        self.calls = []; self.fail_test = fail_test; self.dirty = dirty
        self.vacant = vacant; self._cleaned = False
    def run(self, args, timeout=180):
        self.calls.append(args); script = args[-1] if args else ""
        if "Invoke-AtomicTest" in script:
            if "-Cleanup" in script:
                self._cleaned = True; return RunResult(ok=True)
            return RunResult(ok=not self.fail_test)
        if self.vacant:
            return RunResult(ok=False, returncode=1)
        present = (not self._cleaned) or self.dirty
        return RunResult(ok=present, returncode=0 if present else 1)


def _kinds(spy):
    return ["cleanup" if "-Cleanup" in c[-1] else "test" if "Invoke-AtomicTest" in c[-1]
            else "verify" for c in spy.calls]


_ALL = [CLEAR_BASH_HISTORY, SETUID_RECON, ETC_PASSWD_ACCESS]
_NONPLANTERS = [CLEAR_BASH_HISTORY, SETUID_RECON]
# T1070.003 (clear bash history) promoted to build_default_registry 2026-06-14 (human audit);
# the other two stay under review (low-sev recon / weakest — not standalone).
_PROMOTED = [CLEAR_BASH_HISTORY]
_REVIEW_ONLY = [SETUID_RECON, ETC_PASSWD_ACCESS]


# --- registry: review-only stays OUT of audited default; promoted is IN ----- #
@pytest.mark.parametrize("h", _REVIEW_ONLY)
def test_lot2_under_review_not_audited(h):
    assert build_default_registry().get(h.id) is None          # NOT in product registry
    assert build_review_registry().get(h.id) is not None        # in review registry
    assert h.attack_type in (AttackType.DEFENSE_EVASION, AttackType.PRIVILEGE_ESCALATION,
                             AttackType.CREDENTIAL_ACCESS)


@pytest.mark.parametrize("h", _PROMOTED)
def test_lot2_promoted_in_default(h):
    assert build_default_registry().get(h.id) is not None       # promoted 2026-06-14 (human audit)


# --- (1) scope-guard BEFORE execute, imbypassable --------------------------- #
@pytest.mark.parametrize("h", _ALL)
def test_scope_guard_refuses_out_of_scope_and_runs_nothing(h):
    spy = _Spy()
    with pytest.raises(ScopeViolation):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(
            _inv(h, host="prod-db-01"), _scope(hosts=("lab-ssh-01",)))
    assert spy.calls == []   # the atomic is NEVER launched out-of-scope


# --- (6) ART-only + (4) input allow-list ------------------------------------ #
@pytest.mark.parametrize("h", _ALL)
def test_command_is_pure_art(h):
    script = AtomicRedTeamFramework(_ART, _TARGET, runner=_Spy()).build_command(_inv(h))[-1]
    assert f"Invoke-AtomicTest {h.technique_id}" in script
    for forbidden in ("rm ", "cat ", "find ", "chmod", "echo ", ">>", "| sh", "bash -c"):
        assert forbidden not in script   # no home-grown attack verbs alongside ART


@pytest.mark.parametrize("h", _ALL)
def test_input_allow_list_rejects_injection(h):
    spy = _Spy()
    inv = _inv(h, tests="3; rm -rf /")
    with pytest.raises(ValueError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(inv, _scope())
    assert spy.calls == []   # rejected before any ART invocation


# --- (2) cleanup ALWAYS runs (even on a failed atomic) ---------------------- #
@pytest.mark.parametrize("h", _ALL)
def test_cleanup_runs_even_on_atomic_failure(h):
    spy = _Spy(fail_test=True)
    AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_inv(h), _scope())
    assert any("-Cleanup" in c[-1] for c in spy.calls)


# --- non-planters: the verify machinery must NOT engage --------------------- #
@pytest.mark.parametrize("h", _NONPLANTERS)
def test_nonplanter_no_verify_machinery(h):
    assert h.plants_artifact is False and not h.cleanup_verify
    spy = _Spy()
    res = AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_inv(h), _scope())
    assert _kinds(spy) == ["test", "cleanup"]          # NO verify existence-check
    assert res.artifact_confirmed_present is None       # non-vacancy proof N/A


# --- planter (T1003.008): full verify standard ------------------------------ #
def test_passwd_planter_has_mandatory_verify():
    # (3) verify_clean_cmd obligatoire + non-vide
    assert ETC_PASSWD_ACCESS.plants_artifact and ETC_PASSWD_ACCESS.cleanup_verify.strip()


def test_passwd_planter_non_vacancy_and_clean_order():
    # (5) non-vacance: verify DETECTS the temp file while present (exit 0) BEFORE cleanup,
    # then confirms gone after -> exact order test->verify->cleanup->verify, confirmed=True
    spy = _Spy()
    res = AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_inv(ETC_PASSWD_ACCESS), _scope())
    assert res.artifact_confirmed_present is True
    assert _kinds(spy) == ["test", "verify", "cleanup", "verify"]


def test_passwd_planter_fail_closed_if_artifact_remains():
    # (2) verify fail-closed: temp file still present after cleanup -> hard failure
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_Spy(dirty=True)).execute(
            _inv(ETC_PASSWD_ACCESS), _scope())


def test_passwd_planter_fail_loud_on_vacant_verify():
    # (5) a verify that never detects the planted file -> fail loud (not vacant-clean)
    with pytest.raises(RuntimeError, match="VACANT|did NOT detect"):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_Spy(vacant=True)).execute(
            _inv(ETC_PASSWD_ACCESS), _scope())
