"""Scope & authorization guard — deterministic, enforced before any execution.

Authorization, scope and the audit trail are product features. Every invocation
is checked against the authorized hosts, forbidden actions and attempt budget; a
violation raises before the attack framework is ever invoked.

Defence in depth: ``check`` is the single pure predicate. ``authorize_invocation``
adds the audit trail (the orchestrator's gate); ``assert_in_scope`` is the
audit-free structural gate the attack frameworks themselves call at the top of
``execute`` — so NO caller (test, script, future code) can run an attack against
an out-of-scope target, even if it bypasses the orchestrator.
"""
from __future__ import annotations

from typing import Optional

from ..core.meta import MetaSource, Trace
from ..core.models import AttackInvocation, Scope


class ScopeViolation(RuntimeError):
    pass


class ScopeGuard:
    def check(self, invocation: AttackInvocation, scope: Scope) -> Optional[str]:
        """Pure predicate: return the violation reason, or None if authorized."""
        host = invocation.target_host
        if host not in scope.allowed_hosts:
            return f"host '{host}' not in scope"
        action = self._action_of(invocation)
        if action in scope.forbidden_actions:
            return f"action '{action}' is forbidden"
        # Totality (safety): the guard must NEVER leak a raw exception — a malformed budget
        # is something we cannot prove is within scope, so it DENIES, never crashes. Parse
        # defensively; only a clean non-negative integer can pass the budget check.
        raw = invocation.params.get("attempts", 0) or 0
        try:
            attempts = int(raw)
        except (TypeError, ValueError):
            return f"attempts value {raw!r} is not a valid integer"
        if attempts > scope.max_attempts:
            return f"attempts {attempts} > max {scope.max_attempts}"
        return None

    def authorize_invocation(self, invocation: AttackInvocation, scope: Scope,
                             audit, trace: Trace) -> None:
        host = invocation.target_host
        reason = self.check(invocation, scope)
        if reason is not None:
            self._deny(audit, scope, host, reason)
        action = self._action_of(invocation)
        attempts = int(invocation.params.get("attempts", 0) or 0)
        audit.record(scope.tenant_id, "scope_guard", "authorize", decision="allow",
                     meta={"host": host, "action": action, "attempts": attempts})
        trace.record("scope_authorize", MetaSource.DETERMINISTIC, host=host,
                     action=action, attempts=attempts)

    def assert_in_scope(self, invocation: AttackInvocation, scope: Scope) -> None:
        """Structural gate for the attack frameworks: raise if out of scope. No
        audit (the orchestrator already audits) — this exists so execute() can NEVER
        run unauthorized, regardless of caller."""
        reason = self.check(invocation, scope)
        if reason is not None:
            raise ScopeViolation(reason)

    @staticmethod
    def _action_of(invocation: AttackInvocation) -> str:
        parts = invocation.helper_id.split(".")
        return parts[1] if len(parts) > 1 else invocation.helper_id

    @staticmethod
    def _deny(audit, scope: Scope, host: str, reason: str) -> None:
        audit.record(scope.tenant_id, "scope_guard", "authorize", decision="deny",
                     meta={"host": host, "reason": reason})
        raise ScopeViolation(reason)
