"""AD/Windows breadth helpers — audit-standard guards (docs/BACKLOG.md), no exception.

Applies the same offensive-helper audit standard as test_breadth_lot2 to every AD/Windows
review helper: scope-guard BEFORE execute (spy.calls == []), ART-only command, input
allow-list, cleanup ALWAYS (try/finally), non-planter verify machinery off, planter verify
mandatory + non-vacant + fail-closed. Plus the scheduled-task (Kerberos-context) runner's
own discipline: the task is ALWAYS removed (finally) and only ever runs the ART script.
All helpers are build_review_registry ONLY — never the audited product default.
"""
import pytest

from rampart_engine.config import ArtConfig, TargetConfig
from rampart_engine.core.models import AttackInvocation, Platform, Scope, TTP
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework, RunResult
from rampart_engine.frameworks.winrm_runner import WinRmScheduledTaskRunner
from rampart_engine.helpers.linux import build_default_registry, build_review_registry
from rampart_engine.helpers.windows_ad import (
    AD_ACCOUNT_DISCOVERY, AD_CREATE_DOMAIN_ACCOUNT, AD_ACCOUNT_MANIPULATION,
    AD_KERBEROAST, AD_ASREP_ROAST, AD_DCSYNC, AD_SERVICE_INSTALL, AD_WMI_EXEC, AD_PASSWORD_SPRAY, AD_SCHEDULED_TASK, AD_RUNDLL32_PROXY, AD_CERTUTIL_DECODE, AD_MODIFY_REGISTRY, AD_CREDS_IN_FILES, AD_SECURITY_SW_DISCOVERY, AD_REGSVR32_PROXY, AD_PASSWORD_POLICY_DISCOVERY, AD_REGISTRY_RUNKEY, AD_RECON_HELPERS)
from rampart_engine.scope.guard import ScopeViolation

_ART = ArtConfig(invoke_cmd="", atomics_path=r"C:\AtomicRedTeam\atomics",
                 module_path=r"C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1")
_TARGET = TargetConfig(host="dc01-lab", ssh_port=0, ssh_user="")

_PLANTERS = [AD_CREATE_DOMAIN_ACCOUNT, AD_ACCOUNT_MANIPULATION, AD_SERVICE_INSTALL, AD_SCHEDULED_TASK, AD_MODIFY_REGISTRY, AD_REGISTRY_RUNKEY]
_NONPLANTERS = [AD_ACCOUNT_DISCOVERY, AD_KERBEROAST, AD_ASREP_ROAST, AD_DCSYNC, AD_WMI_EXEC, AD_PASSWORD_SPRAY, AD_RUNDLL32_PROXY, AD_CERTUTIL_DECODE, AD_CREDS_IN_FILES, AD_SECURITY_SW_DISCOVERY, AD_REGSVR32_PROXY, AD_PASSWORD_POLICY_DISCOVERY, *AD_RECON_HELPERS]
_ALL = _PLANTERS + _NONPLANTERS

# Promoted to build_default_registry on 2026-06-14 after INDIVIDUAL human audit (each proven
# LIVE closed=True). Discipline tests below still apply to them (promotion ≠ exemption); only
# the registry-isolation invariant flips (now audited/default, not review-only).
_PROMOTED = [AD_CREATE_DOMAIN_ACCOUNT, AD_ACCOUNT_MANIPULATION, AD_SERVICE_INSTALL,
             AD_PASSWORD_SPRAY, AD_REGSVR32_PROXY, AD_KERBEROAST, AD_CREDS_IN_FILES,
             AD_SCHEDULED_TASK, AD_REGISTRY_RUNKEY, AD_WMI_EXEC]
_REVIEW_ONLY = [h for h in _ALL if h not in _PROMOTED]


def _scope(hosts=("dc01-lab",)):
    return Scope(tenant_id="t", allowed_hosts=frozenset(hosts),
                 forbidden_actions=frozenset({"exfiltrate"}), max_attempts=50)


def _inv(helper, host="dc01-lab", tests=None):
    return AttackInvocation(helper.id, TTP(helper.technique_id, helper.technique_name,
                            Platform.WINDOWS, helper.attack_type), host,
                            {"test_numbers": tests or helper.params[1].default},
                            plants_artifact=helper.plants_artifact,
                            cleanup_verify=helper.cleanup_verify)


class _Spy:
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


# --- registry: review-only helpers stay OUT of the audited default ---------- #
@pytest.mark.parametrize("h", _REVIEW_ONLY, ids=lambda h: h.technique_id)
def test_ad_under_review_not_audited(h):
    assert build_default_registry().get(h.id) is None
    assert build_review_registry().get(h.id) is not None
    assert h.platform is Platform.WINDOWS


# --- registry: promoted helpers ARE in the audited default (post human audit) #
@pytest.mark.parametrize("h", _PROMOTED, ids=lambda h: h.technique_id)
def test_ad_promoted_in_default(h):
    assert build_default_registry().get(h.id) is not None   # promoted 2026-06-14 (human audit)
    assert build_review_registry().get(h.id) is not None    # review includes the default
    assert h.platform is Platform.WINDOWS


# --- (1) scope-guard BEFORE execute, imbypassable --------------------------- #
@pytest.mark.parametrize("h", _ALL, ids=lambda h: h.technique_id)
def test_scope_guard_refuses_out_of_scope_and_runs_nothing(h):
    spy = _Spy()
    with pytest.raises(ScopeViolation):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(
            _inv(h, host="prod-dc-01"), _scope(hosts=("dc01-lab",)))
    assert spy.calls == []   # never launched out-of-scope


# --- (6) ART-only + (4) input allow-list ------------------------------------ #
@pytest.mark.parametrize("h", _ALL, ids=lambda h: h.technique_id)
def test_command_is_pure_art(h):
    script = AtomicRedTeamFramework(_ART, _TARGET, runner=_Spy()).build_command(_inv(h))[-1]
    assert "Import-Module" in script and f"Invoke-AtomicTest {h.technique_id}" in script
    for forbidden in ("New-ADUser", "Add-ADGroupMember", "net user", "Remove-", "Invoke-Expression",
                      "DownloadString", "iex(", "; rm", "&&"):
        assert forbidden not in script   # no home-grown attack verbs alongside ART


@pytest.mark.parametrize("h", _ALL, ids=lambda h: h.technique_id)
def test_input_allow_list_rejects_injection(h):
    spy = _Spy()
    with pytest.raises(ValueError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(
            _inv(h, tests="2; Remove-ADUser evil"), _scope())
    assert spy.calls == []   # rejected before any ART invocation


# --- (2) cleanup ALWAYS runs (even on a failed atomic) ---------------------- #
@pytest.mark.parametrize("h", _ALL, ids=lambda h: h.technique_id)
def test_cleanup_runs_even_on_atomic_failure(h):
    spy = _Spy(fail_test=True)
    AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_inv(h), _scope())
    assert any("-Cleanup" in c[-1] for c in spy.calls)


# --- non-planters: verify machinery must NOT engage ------------------------- #
@pytest.mark.parametrize("h", _NONPLANTERS, ids=lambda h: h.technique_id)
def test_nonplanter_no_verify_machinery(h):
    assert h.plants_artifact is False and not h.cleanup_verify
    res = AtomicRedTeamFramework(_ART, _TARGET, runner=(spy := _Spy())).execute(_inv(h), _scope())
    assert _kinds(spy) == ["test", "cleanup"]
    assert res.artifact_confirmed_present is None


# --- planters: full verify standard ----------------------------------------- #
@pytest.mark.parametrize("h", _PLANTERS, ids=lambda h: h.technique_id)
def test_planter_has_mandatory_verify(h):
    assert h.plants_artifact and h.cleanup_verify.strip()


@pytest.mark.parametrize("h", _PLANTERS, ids=lambda h: h.technique_id)
def test_planter_non_vacancy_and_clean_order(h):
    spy = _Spy()
    res = AtomicRedTeamFramework(_ART, _TARGET, runner=spy).execute(_inv(h), _scope())
    assert res.artifact_confirmed_present is True
    assert _kinds(spy) == ["test", "verify", "cleanup", "verify"]


@pytest.mark.parametrize("h", _PLANTERS, ids=lambda h: h.technique_id)
def test_planter_fail_closed_if_artifact_remains(h):
    with pytest.raises(RuntimeError):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_Spy(dirty=True)).execute(_inv(h), _scope())


@pytest.mark.parametrize("h", _PLANTERS, ids=lambda h: h.technique_id)
def test_planter_fail_loud_on_vacant_verify(h):
    with pytest.raises(RuntimeError, match="VACANT|did NOT detect"):
        AtomicRedTeamFramework(_ART, _TARGET, runner=_Spy(vacant=True)).execute(_inv(h), _scope())


# --- scheduled-task (Kerberos-context) runner discipline -------------------- #
def test_scheduled_task_runner_always_removes_task_and_runs_only_art():
    # The outer script that registers/runs the task ALWAYS unregisters it in a finally
    # block (no lingering trigger), and the task action only runs the ART script we passed
    # (carried verbatim as an -EncodedCommand), never home-grown verbs.
    captured = {}

    class _Cap:
        def run(self, args, timeout=180):
            captured["outer"] = args[-1]
            return RunResult(ok=True, stdout="TASK_RESULT=0")

    r = WinRmScheduledTaskRunner("h", "u@d", "pw")
    r._winrm = _Cap()
    art_script = "Import-Module X; Invoke-AtomicTest T1558.003 -TestNumbers 5"
    res = r.run([art_script], timeout=60)
    assert res.ok and res.returncode == 0
    outer = captured["outer"]
    assert "finally" in outer and "Unregister-ScheduledTask" in outer   # always-remove
    assert "-EncodedCommand" in outer                                   # ART carried verbatim
    # the raw ART verbs are NOT inlined in the outer script (they live inside the b64 blob)
    assert "Invoke-AtomicTest" not in outer
