"""State machine of the validation loop (see docs/architecture.md §2.5).

The orchestrator drives these transitions; `assert_transition` makes illegal
jumps impossible, which keeps the audit trail coherent.
"""
from __future__ import annotations

from enum import Enum


class CampaignState(str, Enum):
    SCOPED = "scoped"
    PLANNED = "planned"
    SYNTHESIZED = "synthesized"
    EXECUTED = "executed"
    MEASURED = "measured"
    GAP_ANALYZED = "gap_analyzed"
    RULE_GENERATED = "rule_generated"
    RULE_DEPLOYED = "rule_deployed"
    RETESTED = "retested"
    REPORTED = "reported"


# Allowed forward transitions. The loop may close (MEASURED -> REPORTED on SEEN)
# or remediate (MEASURED -> GAP_ANALYZED -> ... -> RETESTED -> MEASURED).
# Failure exits are explicit: generation failure (GAP_ANALYZED -> REPORTED) and
# failed deploy (RULE_DEPLOYED -> REPORTED) terminate WITHOUT a re-test, so no
# closure can ever be claimed on a rule that was never generated or deployed.
TRANSITIONS: dict[CampaignState, set[CampaignState]] = {
    CampaignState.SCOPED: {CampaignState.PLANNED},
    CampaignState.PLANNED: {CampaignState.SYNTHESIZED},
    CampaignState.SYNTHESIZED: {CampaignState.EXECUTED},
    CampaignState.EXECUTED: {CampaignState.MEASURED},
    CampaignState.MEASURED: {CampaignState.GAP_ANALYZED, CampaignState.REPORTED},
    CampaignState.GAP_ANALYZED: {CampaignState.RULE_GENERATED, CampaignState.REPORTED},
    CampaignState.RULE_GENERATED: {CampaignState.RULE_DEPLOYED, CampaignState.REPORTED},
    CampaignState.RULE_DEPLOYED: {CampaignState.RETESTED, CampaignState.REPORTED},
    CampaignState.RETESTED: {CampaignState.MEASURED},
    CampaignState.REPORTED: set(),
}


class IllegalTransition(RuntimeError):
    pass


def assert_transition(current: CampaignState, nxt: CampaignState) -> CampaignState:
    if nxt not in TRANSITIONS.get(current, set()):
        raise IllegalTransition(f"{current.value} -> {nxt.value} is not allowed")
    return nxt
