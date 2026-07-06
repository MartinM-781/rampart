"""Client schema grounding.

Each client decodes logs with its own field conventions. Attacks and generated
rules must be anchored on *that* client's fields — this is the wedge that makes
config D (custom decoder) produce a correct, different rule rather than a broken
copy of the baseline.

``field_map`` maps RAMPART canonical fields -> the client's actual field names.
``available_fields`` is what the client's decoder actually emits.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class LogSchema:
    product: str
    service: str
    field_map: dict[str, str]            # canonical -> client field
    available_fields: frozenset[str]     # fields the decoder emits
    program_token: str                   # how the program appears to the decoder
    sample_log: str = ""

    def client_field(self, canonical: str) -> str:
        return self.field_map.get(canonical, canonical)

    def canonical_of(self, client_field: str) -> str | None:
        for canon, client in self.field_map.items():
            if client == client_field:
                return canon
        return None


def build_ssh_schema(variant: str = "standard") -> LogSchema:
    if variant == "standard":
        return LogSchema(
            product="linux", service="sshd",
            field_map={"src_ip": "srcip", "user": "dstuser"},
            available_fields=frozenset({"srcip", "dstuser", "program_name"}),
            program_token="sshd",
            sample_log=("Jun  5 10:00:00 host sshd[2211]: Failed publickey for root "
                        "from 10.0.66.66 port 34567 ssh2"),
        )
    if variant == "custom":
        # config D — bespoke decoder, different field names, different program token.
        return LogSchema(
            product="linux", service="ssh",
            field_map={"src_ip": "source_address", "user": "account"},
            available_fields=frozenset({"source_address", "account", "app"}),
            program_token="ssh-authd",
            sample_log="ts=... app=ssh-authd event=AUTH_FAIL account=root source_address=10.0.66.66",
        )
    raise ValueError(f"unknown schema variant '{variant}'")


def build_windows_security_schema() -> LogSchema:
    """Windows Security event log as decoded by Wazuh (eventchannel). Models the 4688
    process-creation fields used for AD command-line detection (T1087.002): the command
    line is ``win.eventdata.commandLine``, the actor is ``win.eventdata.subjectUserName``.
    For a process_exec rule the match is grounded on the observed command line, so the
    field_map is informational (the emitter chains on the native 4688 rule + commandLine)."""
    return LogSchema(
        product="windows", service="Microsoft-Windows-Security-Auditing",
        field_map={"user": "win.eventdata.subjectUserName",
                   "command_line": "win.eventdata.commandLine",
                   "process": "win.eventdata.newProcessName",
                   # source of an authentication attempt (4625) — for correlating a
                   # password-spray burst (T1110.003) from one source.
                   "src_ip": "win.eventdata.ipAddress",
                   "workstation": "win.eventdata.workstationName"},
        available_fields=frozenset({"win.eventdata.commandLine", "win.eventdata.newProcessName",
                                    "win.eventdata.subjectUserName", "win.system.eventID",
                                    "win.eventdata.ipAddress", "win.eventdata.workstationName",
                                    "win.eventdata.targetUserName"}),
        program_token="Microsoft-Windows-Security-Auditing",
        sample_log=('{"win":{"system":{"eventID":"4688"},"eventdata":{'
                    '"newProcessName":"C:\\\\Windows\\\\System32\\\\net.exe",'
                    '"commandLine":"net user /domain"}}}'),
    )
