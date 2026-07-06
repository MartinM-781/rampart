"""Domain models shared across the engine.

Kept dependency-free (stdlib dataclasses) so the core stays portable and the
reasoning path is testable offline.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


# --------------------------------------------------------------------------- #
# Taxonomy
# --------------------------------------------------------------------------- #
class Platform(str, Enum):
    LINUX = "linux"
    WINDOWS = "windows"
    CLOUD = "cloud"


class AttackType(str, Enum):
    """ATT&CK tactic family — the *family*, not the rule. Drives helper selection."""
    CREDENTIAL_ACCESS = "credential_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    DISCOVERY = "discovery"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"


class Verdict(str, Enum):
    SEEN = "seen"
    PARTIAL = "partial"
    MISSED = "missed"


class GapKind(str, Enum):
    ABSENT_RULE = "absent_rule"        # no detection rule covers the technique
    HIGH_THRESHOLD = "high_threshold"  # rule exists but threshold/level too high
    SCHEMA_MISMATCH = "schema_mismatch"  # rule keys on a field the decoder doesn't emit
    NO_TELEMETRY = "no_telemetry"      # the host emits NO telemetry for the technique at
                                       # all (e.g. no execve/command-line capture) — not a
                                       # missing rule but a missing DATA SOURCE. Heavier
                                       # remediation: deploy host telemetry, not just a rule.
    UNKNOWN = "unknown"


# --------------------------------------------------------------------------- #
# Tenancy & scope (multi-tenant + authorization are product features, not options)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Tenant:
    id: str
    name: str = ""


@dataclass(frozen=True)
class Scope:
    """Authorized blast radius for a campaign. Enforced deterministically."""
    tenant_id: str
    allowed_hosts: frozenset[str]
    forbidden_actions: frozenset[str] = frozenset()
    max_attempts: int = 50
    window_seconds: int = 300
    name: str = "scope__DEMO"


# --------------------------------------------------------------------------- #
# Attack side
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class TTP:
    technique_id: str          # e.g. "T1110.001"
    name: str
    platform: Platform
    attack_type: AttackType


@dataclass(frozen=True)
class AttackInvocation:
    helper_id: str
    ttp: TTP
    target_host: str
    params: dict[str, Any] = field(default_factory=dict)
    # Set from the resolved (audited) helper, never from LLM output. plants_artifact
    # marks an attack that leaves something on the target (a cron job, an account):
    # such an invocation MUST carry a cleanup_verify (an existence check that exits 0
    # iff the artifact REMAINS), or an audited framework refuses to claim a clean lab.
    plants_artifact: bool = False
    cleanup_verify: str = ""
    # For a process_exec (command-line) technique: a stable token of the attack command
    # (e.g. ".bash_history", "-perm", "/etc/passwd"). RAMPART uses it to FIND the real
    # snoopy execve line after a probe run, then GROUNDS the match pattern on that
    # observed command — never on the LLM's canonical IOC. Set from the helper, not LLM.
    ioc_hint: str = ""


@dataclass
class LogEvent:
    """A log line produced in the lab by the (simulated) attack and ingested by the SIEM."""
    timestamp: float
    host: str
    program: str
    message: str
    fields: dict[str, Any] = field(default_factory=dict)  # canonical fields, e.g. {"src_ip": "..."}
    raw: str = ""


@dataclass
class ExecutionResult:
    invocation: AttackInvocation
    host: str
    started_at: float
    ended_at: float
    events: list[LogEvent] = field(default_factory=list)
    success: bool = True
    framework: str = "atomic_red_team"
    label: str = "initial"  # "initial" | "retest"
    attempts: int = 0  # how many attack actions were launched (known even when
                       # the real SIEM, not us, holds the resulting raw events)
    # For an artifact-planting helper: True once the per-helper cleanup_verify was
    # proven to DETECT the planted artifact while present (non-vacancy proof, run
    # before cleanup). None when not applicable (non-planting helper / atomic failed).
    artifact_confirmed_present: Optional[bool] = None

    @property
    def event_count(self) -> int:
        return len(self.events)

    @property
    def observed(self) -> int:
        """Best-known count of attack actions: explicit attempts, else emitted events."""
        return self.attempts or len(self.events)


# --------------------------------------------------------------------------- #
# Defense side
# --------------------------------------------------------------------------- #
@dataclass
class DetectionRule:
    """A rule read from the SIEM (SIEM-agnostic shape)."""
    id: str
    siem: str
    raw: str
    technique_id: Optional[str] = None
    level: Optional[int] = None
    frequency: Optional[int] = None
    timeframe: Optional[int] = None
    key_field: Optional[str] = None  # canonical field the correlation keys on


@dataclass
class Alert:
    id: str
    rule_id: str
    level: int
    timestamp: float
    host: str
    technique_id: Optional[str] = None
    fields: dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass
class Measurement:
    ttp: TTP
    verdict: Verdict
    matched_alerts: list[Alert] = field(default_factory=list)
    observed_events: int = 0
    reason: str = ""
    host_event_count: int = 0   # total alerts the SIEM produced from the host in the
                                # window (any rule/level). 0 for a CONFIRMED execution
                                # means the host is blind = telemetry gap, not just unruled.


@dataclass
class GapDiagnosis:
    kind: GapKind
    explanation: str
    evidence: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
@dataclass
class DefensibilityCard:
    ttp: TTP
    breached: bool
    initial_verdict: Verdict
    gap: Optional[GapDiagnosis] = None
    generated_rule_ir: Any = None       # RuleIR (avoid import cycle)
    generated_rule_native: Optional[str] = None  # rendered Wazuh XML
    retest_verdict: Optional[Verdict] = None
    remediation_status: str = "none"    # none|generated|deployed|generation_failed|
                                        # deploy_failed|telemetry_required
    deploy_ok: Optional[bool] = None
    # For a NO_TELEMETRY gap: what data-source remediation happened (kind, ok, detail).
    # None when not applicable. Surfaces the honest "closing this needed host telemetry,
    # not just a rule" story — and WHICH telemetry kind actually ran (auditd vs snoopy).
    telemetry_remediation: Optional[dict[str, Any]] = None
    trace: Any = None                   # core.meta.Trace
    audit_excerpt: list[dict[str, Any]] = field(default_factory=list)

    @property
    def closed(self) -> bool:
        """A gap is *closed* ONLY when the re-test verdict is SEEN.

        Never inferred from "a rule was generated" or "a rule was deployed": if
        the re-test did not run, or did not detect, the gap is not closed.
        """
        return self.initial_verdict is not Verdict.SEEN and self.retest_verdict is Verdict.SEEN
