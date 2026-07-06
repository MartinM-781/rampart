"""Detection correlator — did the SIEM see the attack?

Deterministic by design (correlate executed TTP vs SIEM alerts). The AI only
enters afterwards, to *explain* a gap, never to decide whether one exists.

Verdict honesty (the whole point — a wrong verdict either hides a gap or invents
one):
  * SEEN    — a correlation-grade alert fired AND is attributed to this TTP.
  * PARTIAL — something fired but is not a clean attribution: either only
              low-level events, OR a high-level alert tagged with a different/absent
              technique (mis-correlation). NOT a closure, NOT a clean gap.
  * MISSED  — nothing fired on the host at all.
A high-level alert with the wrong/absent technique must NEVER be dropped into
MISSED (a false negative -> a false gap -> a needless generated rule), and must
NEVER be counted as SEEN (a false closure).
"""
from __future__ import annotations

from ..core.models import Alert, ExecutionResult, Measurement, TTP, Verdict

_CORRELATION_LEVEL = 10  # >= this == a correlation/alert-grade detection


class DetectionCorrelator:
    def __init__(self, correlation_level: int = _CORRELATION_LEVEL) -> None:
        # A tuning threshold, not a deployment value; injectable for tests/config.
        self.correlation_level = correlation_level

    def correlate(self, ttp: TTP, execution: ExecutionResult, alerts: list[Alert]) -> Measurement:
        same_host = [a for a in alerts if a.host == execution.host]
        corr = [a for a in same_host
                if a.level >= self.correlation_level and a.technique_id == ttp.technique_id]
        high_other = [a for a in same_host
                      if a.level >= self.correlation_level and a.technique_id != ttp.technique_id]
        base = [a for a in same_host if a.level < self.correlation_level]

        if corr:
            verdict, reason, matched = (
                Verdict.SEEN, "correlation alert fired for the technique", corr)
        elif high_other:
            verdict, reason, matched = (
                Verdict.PARTIAL,
                "high-level alert fired but attributed to a different/absent technique "
                "(mis-correlation, not a clean gap)", high_other)
        elif base:
            verdict, reason, matched = (
                Verdict.PARTIAL, "only low-level events logged, no correlation", base)
        else:
            verdict, reason, matched = (
                Verdict.MISSED, "no alert for the technique", [])

        return Measurement(ttp=ttp, verdict=verdict, matched_alerts=matched,
                           observed_events=execution.event_count, reason=reason,
                           host_event_count=len(same_host))
