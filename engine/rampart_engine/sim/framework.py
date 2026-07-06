"""FixtureFramework — simulates an Atomic Red Team SSH password-guessing run.

Deterministic: emits ``attempts`` failed-login events from one attacker IP to the
target host, onto the LabBus, and returns an ExecutionResult. A monotonic clock
keeps initial vs re-test events in distinct time windows.
"""
from __future__ import annotations

from ..core.models import AttackInvocation, ExecutionResult, LogEvent, Scope
from ..frameworks.base import Ability, AttackFramework
from .bus import LabBus

ATTACKER_IP = "10.0.66.66"


class FixtureFramework(AttackFramework):
    name = "atomic_red_team__sim"

    def __init__(self, bus: LabBus, start_time: float = 1000.0) -> None:
        self.bus = bus
        self._t = start_time

    def list_abilities(self) -> list[Ability]:
        return [Ability(id="ssh_password_guessing", technique_id="T1110.001",
                        description="ART T1110.001 SSH password guessing (simulated)")]

    def execute(self, invocation: AttackInvocation, scope: Scope,
                label: str = "initial") -> ExecutionResult:
        attempts = int(invocation.params.get("attempts", 5))
        user = invocation.params.get("username", "root")
        host = invocation.target_host
        started = self._t
        events: list[LogEvent] = []
        for i in range(attempts):
            t = self._t
            self._t += 1.0
            msg = f"authentication failure for {user} from {ATTACKER_IP}"
            events.append(LogEvent(
                timestamp=t, host=host, program="sshd", message=msg,
                fields={"src_ip": ATTACKER_IP, "user": user},
                raw=f"sshd[{1000 + i}]: {msg}",
            ))
        self.bus.emit(events)
        return ExecutionResult(invocation=invocation, host=host, started_at=started,
                               ended_at=self._t, events=events, success=True,
                               framework=self.name, label=label, attempts=attempts)
