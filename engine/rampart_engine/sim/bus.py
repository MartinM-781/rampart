"""LabBus — in-memory stand-in for the lab's log pipeline.

The simulated attack emits LogEvents here; the simulated SIEM reads them back.
This makes per-config detection logic operate over the *same* event stream,
which is what lets four configs produce four different, correct verdicts.
"""
from __future__ import annotations

from typing import Optional

from ..core.models import LogEvent


class LabBus:
    def __init__(self) -> None:
        self.events: list[LogEvent] = []

    def emit(self, events: list[LogEvent]) -> None:
        self.events.extend(events)

    def query(self, host: str, since: float, until: Optional[float] = None) -> list[LogEvent]:
        return [
            e for e in self.events
            if e.host == host and e.timestamp >= since
            and (until is None or e.timestamp <= until)
        ]

    def clear(self) -> None:
        self.events = []
