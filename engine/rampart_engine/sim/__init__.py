"""Offline lab simulation (no Docker, no network) used for tests and the demo.

Models the lab faithfully enough to prove the loop: a shared in-memory log bus
(LabBus) that the simulated attack writes to and the simulated SIEM reads from,
plus four distinct Wazuh-like configs (A/B/C/D) whose verdicts emerge from their
own rule logic over the same event stream. Real adapters (wazuh.py,
atomic_red_team.py) replace these on the user's host.
"""
from .bus import LabBus  # noqa: F401
from .framework import FixtureFramework  # noqa: F401
from .siem import (FixtureSiem, config_A, config_B, config_C, config_D)  # noqa: F401
from .scenarios import make_rule_under_test, make_scope, make_tenant  # noqa: F401
