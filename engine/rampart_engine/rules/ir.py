"""RuleIR — the internal, SIEM-agnostic representation of a detection rule.

Decision (validated): the Rule Generator produces **RuleIR**, never SIEM-native
syntax directly. Emitters render RuleIR to a target SIEM (Wazuh first). This is
what lets Sigma slot in *later* as a canonical layer above the IR without
rewriting the generator — and it avoids the Sigma->Wazuh weakness on
correlation/frequency rules by keeping that mapping in a native emitter.

RuleIR references **canonical** field names (e.g. ``src_ip``); the emitter maps
them to each client's actual field via the LogSchema (schema grounding).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Correlation:
    type: str          # "event_count"
    field: str         # canonical field the correlation groups by, e.g. "src_ip"
    count: int
    timeframe_sec: int

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "field": self.field,
                "count": self.count, "timeframe_sec": self.timeframe_sec}


@dataclass
class FileIntegrity:
    """File-integrity (FIM) detection — fires when a monitored file changes. Used
    for persistence TTPs (e.g. T1098.004 modifying ~/.ssh/authorized_keys) where
    the signal is a file change, not an event-count correlation."""
    path_contains: str             # substring the changed file path must contain
    events: tuple[str, ...] = ("modified", "added")  # FIM change types to alert on

    def to_dict(self) -> dict[str, Any]:
        return {"path_contains": self.path_contains, "events": list(self.events)}


@dataclass
class LogMatch:
    """Log-based detection — fires on a single decoded log event (no correlation,
    no file change). Used for techniques whose signal is a log line, e.g. T1136.001
    (useradd -> 'new user' syslog). The emitter chains on the SIEM-native parent rule
    for the technique when known (reliable), else matches program + message."""
    program: str = ""              # program that logs the event, e.g. "useradd"
    match: str = ""                # substring of the log message, e.g. "new user"
    # Windows FIELD-NARROWED log-match (e.g. Kerberoasting T1558.003): a native Windows
    # event whose Event ID alone is too broad (4769 fires on every Kerberos ticket), so
    # the rule narrows on distinctive eventdata fields (RC4 encryption 0x17). event_id is
    # win.system.eventID; win_fields are (win.eventdata.<name>, value) pairs.
    event_id: str = ""
    win_fields: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"program": self.program, "match": self.match,
                "event_id": self.event_id, "win_fields": [list(p) for p in self.win_fields]}


@dataclass
class ProcessExec:
    """Process/command-line detection — fires on a command-execution telemetry event
    whose command line matches a PRECISE pattern (e.g. ``base64 -d``), NOT "a shell
    ran" (that would be unmanageable noise). Requires command-line telemetry (execve /
    command logging); ``telemetry_source`` fixes the log FORMAT the emitter targets —
    the snoopy syslog line vs auditd execve fields are different rules. The patterns
    come from the LLM; ``telemetry_source`` is set by RAMPART (the telemetry it
    actually provisioned), never the LLM."""
    command_contains: tuple[str, ...] = ()   # precise command substrings (the IOC)
    telemetry_source: str = "snoopy"          # "auditd" | "snoopy" | "windows_eventchannel"

    def to_dict(self) -> dict[str, Any]:
        return {"command_contains": list(self.command_contains),
                "telemetry_source": self.telemetry_source}


@dataclass
class RuleIR:
    title: str
    technique_id: str
    logsource: dict[str, Any]
    detection: dict[str, Any]
    level: str = "high"
    correlation: Optional[Correlation] = None
    file_integrity: Optional[FileIntegrity] = None
    log_match: Optional[LogMatch] = None
    process_exec: Optional[ProcessExec] = None
    fields_ref: list[str] = field(default_factory=list)
    description: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RuleIR":
        corr = d.get("correlation")
        correlation = (
            Correlation(type=corr.get("type", "event_count"), field=corr["field"],
                        count=int(corr["count"]), timeframe_sec=int(corr["timeframe_sec"]))
            if corr else None
        )
        fim_d = d.get("file_integrity")
        file_integrity = (
            FileIntegrity(path_contains=fim_d["path_contains"],
                          events=tuple(fim_d.get("events", ("modified", "added"))))
            if fim_d else None
        )
        lm_d = d.get("log_match")
        log_match = (LogMatch(
            program=lm_d.get("program", ""), match=lm_d.get("match", ""),
            event_id=str(lm_d.get("event_id", "") or ""),
            win_fields=tuple((str(k), str(v)) for k, v in (
                (lm_d.get("win_fields") or {}).items() if isinstance(lm_d.get("win_fields"), dict)
                else [tuple(p) for p in (lm_d.get("win_fields") or [])])))
                     if lm_d else None)
        pe_d = d.get("process_exec")
        process_exec = (
            ProcessExec(command_contains=tuple(pe_d.get("command_contains", ())),
                        telemetry_source=pe_d.get("telemetry_source", "snoopy"))
            if pe_d else None
        )
        return cls(
            title=d.get("title", ""),
            technique_id=d.get("technique_id", ""),
            logsource=dict(d.get("logsource", {})),
            detection=dict(d.get("detection", {})),
            level=d.get("level", "high"),
            correlation=correlation,
            file_integrity=file_integrity,
            log_match=log_match,
            process_exec=process_exec,
            fields_ref=list(d.get("fields_ref", [])),
            description=d.get("description", ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "technique_id": self.technique_id,
            "logsource": self.logsource,
            "detection": self.detection,
            "level": self.level,
            "correlation": self.correlation.to_dict() if self.correlation else None,
            "file_integrity": self.file_integrity.to_dict() if self.file_integrity else None,
            "log_match": self.log_match.to_dict() if self.log_match else None,
            "process_exec": self.process_exec.to_dict() if self.process_exec else None,
            "fields_ref": self.fields_ref,
            "description": self.description,
        }

    def validate(self) -> tuple[bool, list[str]]:
        errors: list[str] = []
        if not self.title:
            errors.append("missing title")
        if not self.technique_id:
            errors.append("missing technique_id")
        # A rule must carry at least one detection mechanism: correlation, file
        # integrity, log match, process exec, or a plain detection selection.
        if not (self.correlation or self.file_integrity or self.log_match
                or self.process_exec or self.detection):
            errors.append("no detection (correlation, file_integrity, log_match, "
                          "process_exec, or selection)")
        if self.correlation and (self.correlation.count <= 0 or self.correlation.timeframe_sec <= 0):
            errors.append("invalid correlation count/timeframe")
        if self.file_integrity and not self.file_integrity.path_contains:
            errors.append("file_integrity missing path_contains")
        if self.process_exec and not self.process_exec.command_contains:
            errors.append("process_exec missing command_contains")
        return (len(errors) == 0, errors)
