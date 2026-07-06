"""Telemetry provisioning — close a NO_TELEMETRY gap by deploying the missing data
source (command-line / execve capture) on the host.

This is the heavier half of remediating T1059.004: a SIEM rule is useless if the
host never reports the command line. The loop therefore has TWO remediation modes:

  * LAB (closed-loop, owned target): ``LabCommandTelemetryController`` enables
    command-line telemetry on the target. ONE honest try at auditd (kernel execve
    auditing); if the container kernel can't, fall back to ``snoopy`` (an established
    LD_PRELOAD execve logger -> syslog). It reports WHICH kind became active so the
    generated rule and the report are honestly attributed to that source — never
    presenting auditd as proven when snoopy actually ran.

  * PROD (default): ``RecommendOnlyTelemetryController`` never touches host config —
    deploying telemetry is a human-approved host change, not an automatic SIEM rule.
    It reports the recommendation and ok=False, so the loop does NOT claim closure.

The host-side actions go through a configured exec prefix (``exec_cmd``, e.g.
``docker exec <target> bash -lc`` in the lab / an SSH command in prod) — no host,
path, or container name is hardcoded in the engine.
"""
from __future__ import annotations

import shlex
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from ..frameworks.atomic_red_team import RunResult, SubprocessRunner

# Telemetry kinds. The KIND drives the rule emitter (auditd execve fields vs the
# snoopy syslog line vs the Windows eventchannel are different formats -> different rules).
KIND_AUDITD = "auditd"
KIND_SNOOPY = "snoopy"
KIND_WINDOWS_EVENTCHANNEL = "windows_eventchannel"
KIND_NONE = "none"


@dataclass
class TelemetryResult:
    ok: bool
    kind: str           # KIND_AUDITD | KIND_SNOOPY | KIND_NONE
    detail: str = ""


class TelemetryController(ABC):
    @abstractmethod
    def ensure_command_telemetry(self, host: str) -> TelemetryResult:
        """Ensure the host captures command-line/execve telemetry. Returns the kind
        that is active (auditd/snoopy) with ok=True, or ok=False if it could not / must
        not be auto-provisioned (prod)."""
        ...

    def observe_commands(self, host: str, ioc_hint: str,
                         since: Optional[float] = None) -> list[str]:
        """Return command lines the host's command-line telemetry captured that contain
        ``ioc_hint`` (the attack-command anchor) — newest first — so RAMPART can GROUND a
        rule on the REAL executed command. ``since`` (epoch) optionally scopes the lookup
        to events after a given time (used by SIEM-backed sources). Default [] (prod
        controllers don't read hosts); the lab controller reads the target's snoopy log."""
        return []


class RecommendOnlyTelemetryController(TelemetryController):
    """PROD-safe default: never changes host config; reports the recommendation."""

    def ensure_command_telemetry(self, host: str) -> TelemetryResult:
        return TelemetryResult(
            ok=False, kind=KIND_NONE,
            detail="command-line telemetry (auditd execve, or equivalent) must be "
                   "deployed on the host — a human-approved host-level change, not an "
                   "automatic SIEM rule. Closure withheld until telemetry is in place.")


# --- LAB closed-loop ------------------------------------------------------- #
# Honest-try auditd first: load an execve audit rule and confirm the kernel accepted
# it. b64 + b32 so the rule matches regardless of process arch. Marker-based so the
# caller can parse the outcome deterministically.
_AUDITD_ENABLE = r'''
command -v auditctl >/dev/null 2>&1 || { echo RAMPART_AUDITD_UNAVAILABLE; exit 0; }
auditctl -a exit,always -F arch=b64 -S execve -k rampart_exec 2>/dev/null
auditctl -a exit,always -F arch=b32 -S execve -k rampart_exec 2>/dev/null
if auditctl -l 2>/dev/null | grep -q rampart_exec; then echo RAMPART_AUDITD_OK; else echo RAMPART_AUDITD_KERNEL_REJECTED; fi
'''

# Fallback snoopy: an established LD_PRELOAD execve logger. Enabling = add its lib to
# /etc/ld.so.preload; it then logs every execve (full command line) to authpriv ->
# /var/log/auth.log, which the Wazuh agent already tails. (The lib is baked into the
# image but NOT preloaded by default, so the initial state is genuinely no-telemetry.)
_SNOOPY_ENABLE = r'''
LIB=$(ls /usr/local/lib/snoopy/libsnoopy.so /usr/local/lib/libsnoopy.so /usr/lib/*/libsnoopy.so 2>/dev/null | head -1)
[ -n "$LIB" ] || { echo RAMPART_SNOOPY_UNAVAILABLE; exit 0; }
grep -q libsnoopy /etc/ld.so.preload 2>/dev/null || echo "$LIB" >> /etc/ld.so.preload
if grep -q libsnoopy /etc/ld.so.preload 2>/dev/null; then echo RAMPART_SNOOPY_OK; else echo RAMPART_SNOOPY_FAILED; fi
'''


class LabCommandTelemetryController(TelemetryController):
    """LAB ONLY closed-loop telemetry provisioning on an owned target."""

    def __init__(self, exec_cmd: str, runner: Optional[SubprocessRunner] = None) -> None:
        # exec_cmd: bash exec prefix into the target (config-driven, e.g.
        # "docker exec <target> bash -lc"). The script is ONE trailing argument.
        self.exec_cmd = exec_cmd
        self.runner = runner or SubprocessRunner()

    def _sh(self, script: str) -> RunResult:
        return self.runner.run(self.exec_cmd.split() + [script], timeout=120)

    def ensure_command_telemetry(self, host: str) -> TelemetryResult:
        # 1) One honest auditd try.
        res = self._sh(_AUDITD_ENABLE)
        out = (res.stdout or "")
        if "RAMPART_AUDITD_OK" in out:
            return TelemetryResult(ok=True, kind=KIND_AUDITD,
                                   detail="auditd execve auditing enabled (kernel accepted the rule)")
        # 2) Fall back to snoopy (don't grind on auditd).
        snoop = self._sh(_SNOOPY_ENABLE)
        sout = (snoop.stdout or "")
        if "RAMPART_SNOOPY_OK" in sout:
            why = ("auditd unavailable in container" if "AUDITD_UNAVAILABLE" in out
                   else "auditd present but kernel audit unavailable" if "KERNEL_REJECTED" in out
                   else "auditd not usable")
            return TelemetryResult(
                ok=True, kind=KIND_SNOOPY,
                detail=f"snoopy execve logging enabled ({why}); proven on snoopy telemetry — "
                       f"auditd remains the recommended (analogous, source-specific) prod source")
        return TelemetryResult(
            ok=False, kind=KIND_NONE,
            detail=f"could not enable command-line telemetry (auditd: {out.strip()[:60]}; "
                   f"snoopy: {sout.strip()[:60]})")

    def observe_commands(self, host: str, ioc_hint: str, since: Optional[float] = None,
                         max_lines: int = 40) -> list[str]:
        """Read the target's snoopy execve lines containing ``ioc_hint``, newest first.
        ``since`` is unused here (the auth.log tail is already recent); it keeps the
        signature uniform with SIEM-backed controllers.
        snoopy logs '... snoopy[PID]: [uid:… filename:/usr/bin/rm]: rm /root/.bash_history'
        — the command is after the last '] :'. Excludes RAMPART's own reads (auth.log /
        ld.so.preload) so we never ground on the observation/telemetry plumbing itself."""
        if not ioc_hint:
            return []
        script = (f"grep -F -- {shlex.quote(ioc_hint)} /var/log/auth.log 2>/dev/null "
                  f"| grep -F snoopy | tail -{int(max_lines)}")
        res = self._sh(script)
        cmds: list[str] = []
        for line in reversed((res.stdout or "").splitlines()):   # newest first
            if "]: " not in line:
                continue
            cmd = line.rsplit("]: ", 1)[-1].strip()
            if not cmd or "auth.log" in cmd or "ld.so.preload" in cmd:
                continue   # RAMPART's own observe/telemetry commands — not the attack
            if cmd not in cmds:
                cmds.append(cmd)
        return cmds


# --- Windows / AD: command telemetry is the Security event log (4688) ------- #
class WindowsEventChannelTelemetryController(TelemetryController):
    """The Windows analog of the Linux lab controller, but READ-ONLY: on a Windows
    host the command-line telemetry is the Security event log (Event ID 4688,
    ``win.eventdata.commandLine``) collected by the Wazuh agent — RAMPART does NOT
    provision it. ``ensure_command_telemetry`` therefore CONFIRMS the source is live
    (recent 4688 command lines are present in the SIEM) rather than enabling it;
    ``observe_commands`` reads the captured command lines back through the SIEM.

    Honest by construction: it only reports ok=True when it actually observes 4688
    command lines for the host — it never asserts a source it can't see. The command
    lines come from the SIEM (``command_line_source`` exposes ``fetch_command_lines``),
    so no host access / WinRM is needed for the observation."""

    def __init__(self, command_line_source, confirm_window_sec: int = 86400) -> None:
        # command_line_source: an object with fetch_command_lines(host, contains, since)
        # — the live Wazuh connector in the lab. confirm_window_sec bounds the "is the
        # source live?" look-back. No host/endpoint hardcoded (the connector is config-driven).
        self.src = command_line_source
        self.confirm_window_sec = confirm_window_sec

    def _now(self) -> float:
        import time as _t
        return _t.time()

    def ensure_command_telemetry(self, host: str) -> TelemetryResult:
        # CONFIRM (don't provision): any 4688 command line seen recently for the host
        # proves the eventchannel source is live and the command line is being captured.
        try:
            seen = self.src.fetch_command_lines(host, "", self._now() - self.confirm_window_sec)
        except Exception as exc:  # noqa: BLE001 — surface as "not confirmed", never fake ok
            return TelemetryResult(ok=False, kind=KIND_NONE,
                                   detail=f"could not confirm Windows command-line telemetry: {exc}")
        if seen:
            return TelemetryResult(
                ok=True, kind=KIND_WINDOWS_EVENTCHANNEL,
                detail="Windows Security event log (4688 process-creation, command-line "
                       "auditing) is live and ingested by the SIEM")
        return TelemetryResult(
            ok=False, kind=KIND_NONE,
            detail="no 4688 command-line events present for the host — process-creation "
                   "command-line auditing is not (yet) collected; closure withheld")

    def observe_commands(self, host: str, ioc_hint: str,
                         since: Optional[float] = None) -> list[str]:
        """Read the command lines the SIEM ingested for the host (4688) that contain
        ``ioc_hint``, newest first — the REAL executed command, for grounding."""
        if not ioc_hint:
            return []
        lookback = since if since is not None else (self._now() - self.confirm_window_sec)
        return self.src.fetch_command_lines(host, ioc_hint, lookback)
