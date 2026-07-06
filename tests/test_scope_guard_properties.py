"""Property tests for the deterministic scope guard (security garde-fou).

The guard runs BEFORE any execution, so its invariants are safety-critical:
  * any host not in scope is ALWAYS denied (whatever the other params)
  * the attempt budget is enforced at the exact boundary (max ok, max+1 denied)
  * a forbidden action is denied
  * a denial is audited as "deny" AND raised before any "allow" is recorded
We sweep many generated values (deterministic seed) to assert these hold broadly,
not just on a happy example.
"""
import random

import pytest

from rampart_engine.audit.log import AuditLog
from rampart_engine.core.models import AttackInvocation, AttackType, Platform, Scope, TTP
from rampart_engine.core.meta import Trace
from rampart_engine.scope.guard import ScopeGuard, ScopeViolation

_TTP = TTP("T1110.001", "SSH brute", Platform.LINUX, AttackType.CREDENTIAL_ACCESS)


def _scope(max_attempts=50):
    return Scope(tenant_id="tenant__DEMO", allowed_hosts=frozenset({"lab-ssh-01"}),
                 forbidden_actions=frozenset({"exfiltration"}), max_attempts=max_attempts,
                 window_seconds=300, name="scope")


def _inv(host="lab-ssh-01", helper="linux.credential_access.ssh_password_guessing", attempts=5):
    return AttackInvocation(helper_id=helper, ttp=_TTP, target_host=host,
                            params={"attempts": attempts})


def _authorize(inv, scope):
    audit = AuditLog()
    ScopeGuard().authorize_invocation(inv, scope, audit, Trace())
    return audit


# --- host scope ------------------------------------------------------------- #
def test_out_of_scope_host_always_denied():
    rng = random.Random(20260608)
    scope = _scope()
    for _ in range(200):
        host = "host-%d.%s" % (rng.randint(0, 9999), rng.choice(["evil", "corp", "lab", "10.0.0"]))
        if host in scope.allowed_hosts:
            continue
        with pytest.raises(ScopeViolation):
            _authorize(_inv(host=host), scope)


def test_in_scope_host_allowed():
    audit = _authorize(_inv(host="lab-ssh-01"), _scope())
    assert any(e.get("decision") == "allow" for e in audit.to_list())


# --- attempt budget (boundary) ---------------------------------------------- #
@pytest.mark.parametrize("max_attempts", [1, 5, 50, 100])
def test_attempt_budget_boundary(max_attempts):
    scope = _scope(max_attempts)
    # at or under the budget -> allowed
    for attempts in range(0, max_attempts + 1):
        audit = _authorize(_inv(attempts=attempts), scope)
        assert any(e.get("decision") == "allow" for e in audit.to_list())
    # strictly over the budget -> denied
    for attempts in range(max_attempts + 1, max_attempts + 25):
        with pytest.raises(ScopeViolation):
            _authorize(_inv(attempts=attempts), scope)


def test_missing_attempts_treated_as_zero_and_allowed():
    inv = AttackInvocation(helper_id="linux.credential_access.x", ttp=_TTP,
                           target_host="lab-ssh-01", params={})  # no "attempts"
    audit = _authorize(inv, _scope())
    assert any(e.get("decision") == "allow" for e in audit.to_list())


# --- forbidden action ------------------------------------------------------- #
def test_forbidden_action_denied():
    scope = _scope()
    inv = _inv(helper="linux.exfiltration.copy_secrets")  # action = "exfiltration"
    with pytest.raises(ScopeViolation):
        _authorize(inv, scope)


# --- denial is audited and pre-empts allow ---------------------------------- #
def test_denial_audited_and_no_allow_recorded():
    scope = _scope()
    audit = AuditLog()
    with pytest.raises(ScopeViolation):
        ScopeGuard().authorize_invocation(_inv(host="out-of-scope"), scope, audit, Trace())
    decisions = [e.get("decision") for e in audit.to_list()]
    assert "deny" in decisions
    assert "allow" not in decisions  # never authorizes after a violation


# --- defence-in-depth: the audit-free structural gate and the audited gate MUST agree --- #
# The whole point of assert_in_scope (called by the frameworks at the top of execute) is that
# NO caller can run an attack the orchestrator would have denied. That guarantee only holds if
# assert_in_scope and authorize_invocation make the EXACT same allow/deny decision on every
# input. We sweep a broad space and assert the three gates (check / assert_in_scope /
# authorize_invocation) never diverge.
def test_structural_and_audited_gates_never_diverge():
    rng = random.Random(20260616)
    guard = ScopeGuard()
    hosts = ["lab-ssh-01", "out", "evil", "lab-ssh-02", "LAB-SSH-01"]
    actions = ["credential_access", "exfiltration", "persistence", "execution"]
    for _ in range(600):
        scope = _scope(max_attempts=rng.choice([1, 5, 50]))
        inv = AttackInvocation(
            helper_id=f"linux.{rng.choice(actions)}.x", ttp=_TTP,
            target_host=rng.choice(hosts), params={"attempts": rng.randint(-3, 80)})
        reason = guard.check(inv, scope)
        # assert_in_scope raises IFF check returned a reason
        if reason is None:
            guard.assert_in_scope(inv, scope)                       # must not raise
            assert any(e.get("decision") == "allow" for e in _authorize(inv, scope).to_list())
        else:
            with pytest.raises(ScopeViolation):
                guard.assert_in_scope(inv, scope)
            audit = AuditLog()
            with pytest.raises(ScopeViolation):
                guard.authorize_invocation(inv, scope, audit, Trace())
            decisions = [e.get("decision") for e in audit.to_list()]
            assert "deny" in decisions and "allow" not in decisions


# --- empty scope: nothing is ever allowed ----------------------------------- #
def test_empty_allowed_hosts_denies_everything():
    empty = Scope(tenant_id="t", allowed_hosts=frozenset(), forbidden_actions=frozenset(),
                  max_attempts=50, window_seconds=300, name="scope")
    rng = random.Random(7)
    for _ in range(100):
        inv = _inv(host=f"h{rng.randint(0, 999)}")
        assert ScopeGuard().check(inv, empty) is not None           # always a violation
        with pytest.raises(ScopeViolation):
            ScopeGuard().assert_in_scope(inv, empty)


# --- totality: the guard ONLY ever raises ScopeViolation (never a raw exception) --- #
# A malformed attempt budget must DENY, not crash the pre-execution gate (we cannot prove an
# un-parseable value is within scope -> fail closed as a violation).
@pytest.mark.parametrize("attempts", ["5", "abc", None, 5.9, -3, [1, 2], {}, "  ", float("nan")])
def test_guard_is_total_on_malformed_attempts(attempts):
    inv = AttackInvocation(helper_id="linux.credential_access.x", ttp=_TTP,
                           target_host="lab-ssh-01", params={"attempts": attempts})
    guard = ScopeGuard()
    reason = guard.check(inv, _scope())          # must NOT raise a raw ValueError/TypeError
    if reason is None:
        guard.assert_in_scope(inv, _scope())     # consistent: parseable & in-budget -> allowed
    else:
        with pytest.raises(ScopeViolation):      # un-parseable / over budget -> clean denial
            guard.assert_in_scope(inv, _scope())


# --- a forbidden action is denied regardless of host/budget ----------------- #
def test_forbidden_action_dominates_even_in_scope_host():
    scope = _scope()
    rng = random.Random(99)
    for _ in range(50):
        inv = _inv(helper="linux.exfiltration.x", attempts=rng.randint(0, 40))  # in-scope host
        assert ScopeGuard().check(inv, scope) is not None
        with pytest.raises(ScopeViolation):
            ScopeGuard().assert_in_scope(inv, scope)
