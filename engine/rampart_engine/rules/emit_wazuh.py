"""RuleIR -> Wazuh native local rule (XML).

This is deliberately a *native* emitter, not a Sigma->Wazuh compilation: the
slice-1 scenario is a correlation/frequency rule (N failures / window from the
same source), which is exactly where Sigma backends map poorly to Wazuh's
``<frequency>`` / ``<if_matched_sid>`` / ``<same_source_ip>``. We keep that
mapping explicit and correct here, anchored on the client schema.
"""
from __future__ import annotations

from typing import TYPE_CHECKING
from xml.sax.saxutils import escape

from .process_grounding import to_pcre2

if TYPE_CHECKING:  # avoid a hard import cycle; only attributes are used at runtime
    from ..grounding.schema import LogSchema

# Wazuh's stock Windows ruleset rule for Event ID 4688 ("A process was created"); it
# fires on every process-creation event, so a child rule can chain on it and narrow by
# command line. Like _WAZUH_PARENT_SID, this is the SIEM's OWN ruleset convention
# (0575-win-security_rules.xml), not a client/deployment value.
_WIN_PROCESS_CREATION_SID = 67027


# Wazuh-native parent SID per (service, technique). The emitter is SIEM-specific,
# so it legitimately knows the Wazuh ruleset's well-known auth-failure rule ids.
# This is NOT a hardcoded client config: it's the SIEM's own ruleset convention.
_WAZUH_PARENT_SID: dict[tuple[str, str], int] = {
    ("sshd", "T1110.001"): 5716,  # "sshd: authentication failed"
    ("sshd", "T1110.003"): 5716,
    ("useradd", "T1136.001"): 5902,  # "New user added to the system"
}


def _parent_sid_for(service: str, technique_id: str) -> int | None:
    return (_WAZUH_PARENT_SID.get((service, technique_id))
            or _WAZUH_PARENT_SID.get((service, technique_id.split(".")[0])))


# Windows log-match: the native Wazuh Windows-security rule that classifies a given
# technique's Event ID, to chain a tagged child on (the analog of 5902 for useradd on
# Linux). The signal is a native Windows Security event, not a syslog program. SIEM
# ruleset convention (0575-win-security_rules.xml), not a deployment value.
_WAZUH_WIN_PARENT_SID: dict[str, int] = {
    "T1136.002": 60109,  # "User account enabled or created" (Event ID 4720) — domain account
    "T1098": 60159,      # "Domain Admins Group Changed" (Event ID 4728) — privileged group add
    "T1543.003": 61138,  # "New Windows Service Created" (Event ID 7045) — service install (PsExec-style)
}


def _win_parent_sid_for(technique_id: str) -> int | None:
    return (_WAZUH_WIN_PARENT_SID.get(technique_id)
            or _WAZUH_WIN_PARENT_SID.get(technique_id.split(".")[0]))


# Windows CORRELATION parent: the native rule whose repeated firing (from one source) is the
# correlated signal — Wazuh rule 60122 (Event 4625 "logon failure") for password spraying.
# Keyed by technique (robust to the LLM's logsource.service), SIEM ruleset convention.
_WAZUH_WIN_CORR_SID: dict[str, int] = {
    "T1110.003": 60122,  # "Logon Failure - Unknown user or bad password" (4625) — spray burst
}


def _win_corr_sid_for(technique_id: str) -> int | None:
    return (_WAZUH_WIN_CORR_SID.get(technique_id)
            or _WAZUH_WIN_CORR_SID.get(technique_id.split(".")[0]))


def _emit_fim(ir, base_id: int) -> str:
    """Render a Wazuh syscheck (FIM) rule: alert when a monitored file whose path
    contains a marker changes. Chains on the syscheck group (rules 550/554),
    SIEM-agnostic at the IR level; this emitter knows Wazuh's syscheck convention."""
    fim = ir.file_integrity
    level = {"low": 7, "medium": 10, "high": 12}.get(ir.level, 10)
    group = f"rampart,syscheck,attack.{ir.technique_id.lower()},"
    return (
        f'<group name="{escape(group)}">\n'
        f'  <rule id="{base_id}" level="{level}">\n'
        f"    <if_group>syscheck</if_group>\n"
        f'    <field name="file">{escape(fim.path_contains)}</field>\n'
        f"    <description>{escape(ir.title)}</description>\n"
        f"    <mitre><id>{escape(ir.technique_id)}</id></mitre>\n"
        f"  </rule>\n"
        f"</group>\n"
    )


def _emit_log_match(ir, base_id: int) -> str:
    """Render a Wazuh log-match rule: alert on a single decoded log event (no
    correlation, no file change). When a Wazuh-native rule already classifies the
    event (e.g. 5902 "New user added" for useradd -> T1136.001), chain on it with
    ``<if_sid>`` — the most reliable form, since the parent has already matched the
    signal and Wazuh fires the most specific child. If no parent SID is known, match
    ``program_name`` + message text directly. SIEM-agnostic at the IR level; this
    emitter knows Wazuh's rule-id conventions."""
    lm = ir.log_match
    level = {"low": 7, "medium": 10, "high": 12}.get(ir.level, 10)
    # Windows FIELD-NARROWED log-match (e.g. Kerberoasting T1558.003): the Event ID alone
    # is too broad (4769 fires on every Kerberos service ticket = noise, the log-match
    # analog of "a process ran"), so narrow on distinctive eventdata fields (RC4 0x17).
    # Chain on the generic Windows group, match the Event ID exactly + each win field.
    if lm is not None and lm.event_id:
        group = f"rampart,windows,attack.{ir.technique_id.lower()},"
        fields = (f'    <field name="win.system.eventID">^{escape(lm.event_id)}$</field>\n')
        for name, value in lm.win_fields:
            fname = name if name.startswith("win.") else f"win.eventdata.{name}"
            fields += f'    <field name="{escape(fname)}">{escape(value)}</field>\n'
        return (
            f'<group name="{escape(group)}">\n'
            f'  <rule id="{base_id}" level="{level}">\n'
            f"    <if_group>windows</if_group>\n"
            f"{fields}"
            f"    <description>{escape(ir.title)}</description>\n"
            f"    <mitre><id>{escape(ir.technique_id)}</id></mitre>\n"
            f"  </rule>\n"
            f"</group>\n"
        )
    # Windows log-match (AD): the signal is a native Windows Security event (e.g. 4720
    # "account created" for T1136.002). Chain a tagged child on the native Windows rule
    # that already classifies it — most reliable (the parent matched the event; we raise
    # the level and attribute the technique). No syslog program_name (that's the Linux
    # form). Mirrors the Linux log-match (chaining on 5902 for useradd / T1136.001).
    win_sid = _win_parent_sid_for(ir.technique_id)
    if win_sid is not None:
        group = f"rampart,windows,attack.{ir.technique_id.lower()},"
        body = f"    <if_sid>{win_sid}</if_sid>\n"
        return (
            f'<group name="{escape(group)}">\n'
            f'  <rule id="{base_id}" level="{level}">\n'
            f"{body}"
            f"    <description>{escape(ir.title)}</description>\n"
            f"    <mitre><id>{escape(ir.technique_id)}</id></mitre>\n"
            f"  </rule>\n"
            f"</group>\n"
        )
    group = f"rampart,syslog,attack.{ir.technique_id.lower()},"
    parent_sid = _parent_sid_for(lm.program, ir.technique_id)
    if parent_sid is not None:
        # Chain on the native parent — it already matched the event; we only raise
        # the level and tag the technique. No redundant <match> (that would risk a
        # miss if the decoded full_log differs — the whole point is reliability).
        body = f"    <if_sid>{parent_sid}</if_sid>\n"
    else:
        body = ""
        if lm.program:
            body += f"    <program_name>{escape(lm.program)}</program_name>\n"
        body += f"    <match>{escape(lm.match)}</match>\n"
    return (
        f'<group name="{escape(group)}">\n'
        f'  <rule id="{base_id}" level="{level}">\n'
        f"{body}"
        f"    <description>{escape(ir.title)}</description>\n"
        f"    <mitre><id>{escape(ir.technique_id)}</id></mitre>\n"
        f"  </rule>\n"
        f"</group>\n"
    )


def _emit_process_exec(ir, base_id: int) -> str:
    """Render a Wazuh process/command-line rule. command_contains carries the GROUNDED
    tokens (binary + distinctive args) derived from the OBSERVED command; they are
    rendered as an ordered AND pcre2 (`\\bbinary\\b.*?arg1.*?arg2`) so the rule provably
    matches the executed command and its real variants, without over-fitting. The
    telemetry_source fixes the log format: ``snoopy`` -> program_name 'snoopy'; ``auditd``
    -> chain on the Wazuh ``audit`` rule group."""
    pe = ir.process_exec
    level = {"low": 7, "medium": 10, "high": 12}.get(ir.level, 10)
    group = f"rampart,process_exec,attack.{ir.technique_id.lower()},"
    tokens = tuple(p for p in pe.command_contains if p)
    if pe.telemetry_source == "windows_eventchannel":
        # AD / Windows: the command line arrives in the 4688 event (win.eventdata.commandLine).
        # Chain on Wazuh's native process-creation rule and narrow on the grounded pattern,
        # case-insensitive (Windows command/switch casing varies). group tagged 'windows'.
        group = f"rampart,windows,process_exec,attack.{ir.technique_id.lower()},"
        body = (
            f"    <if_sid>{_WIN_PROCESS_CREATION_SID}</if_sid>\n"
            f'    <field name="win.eventdata.commandLine" type="pcre2">'
            f"{escape(to_pcre2(tokens, ci=True))}</field>\n"
        )
    else:
        match_line = f'    <match type="pcre2">{escape(to_pcre2(tokens))}</match>\n'
        if pe.telemetry_source == "auditd":
            src = "    <if_group>audit</if_group>\n"
        else:  # snoopy
            src = "    <program_name>snoopy</program_name>\n"
        body = f"{src}{match_line}"
    return (
        f'<group name="{escape(group)}">\n'
        f'  <rule id="{base_id}" level="{level}">\n'
        f"{body}"
        f"    <description>{escape(ir.title)}</description>\n"
        f"    <mitre><id>{escape(ir.technique_id)}</id></mitre>\n"
        f"  </rule>\n"
        f"</group>\n"
    )


_RECON_BURST_GROUP = "rampart_recon"


def emit_recon_burst(grounded_patterns, *, threshold: int, timeframe_sec: int = 120,
                     base_id: int = 100200, technique_id: str = "T1087",
                     same_field: str = "win.system.computer", level: int = 12) -> str:
    """DETERMINISTIC 'reconnaissance burst' correlation — plumbing, NOT LLM synthesis (per
    CLAUDE.md: a deterministic script composes proven recon IOCs into a frequency rule, so it
    stays plumbing). Each GROUNDED recon command pattern becomes a LOW-level feeder rule in a
    shared group (``rampart_recon``); ONE frequency parent fires HIGH when the group matches
    ``threshold`` times from the SAME host within ``timeframe_sec``. A single recon command
    never trips it — that's the whole point: one is benign, a burst is attacker behaviour.
    Feeders are GROUNDED on real observed commands (reuses :func:`to_pcre2`); nothing hardcoded.
    Volume-based (Wazuh's proven ``frequency`` idiom); distinct-type dedup is a future refinement."""
    patterns = [tuple(p for p in pat if p) for pat in (grounded_patterns or []) if pat]
    if not patterns:
        raise ValueError("emit_recon_burst: no grounded recon patterns (refuse to emit a vacant rule)")
    feeders = []
    for i, toks in enumerate(patterns):
        feeders.append(
            f'  <rule id="{base_id + i}" level="2">\n'
            f"    <if_sid>{_WIN_PROCESS_CREATION_SID}</if_sid>\n"
            f'    <field name="win.eventdata.commandLine" type="pcre2">'
            f"{escape(to_pcre2(toks, ci=True))}</field>\n"
            f"    <description>RAMPART recon feeder: {escape(' '.join(toks))}</description>\n"
            f"    <group>{_RECON_BURST_GROUP},</group>\n"
            f"  </rule>"
        )
    # Wazuh frequency semantics mirror the proven spray path (count = max(2, n-1)): fire on the
    # threshold-th match within the window. floor 2 = Wazuh's minimum frequency.
    frequency = max(2, threshold - 1)
    parent_id = base_id + len(patterns)
    same = f"    <same_field>{escape(same_field)}</same_field>\n" if same_field else ""
    parent = (
        f'  <rule id="{parent_id}" level="{level}" frequency="{frequency}" timeframe="{timeframe_sec}">\n'
        f"    <if_matched_group>{_RECON_BURST_GROUP}</if_matched_group>\n"
        f"{same}"
        f"    <description>RAMPART {escape(technique_id)}: reconnaissance burst — "
        f"multiple discovery commands from one host</description>\n"
        f"    <mitre><id>{escape(technique_id)}</id></mitre>\n"
        f"    <group>{_RECON_BURST_GROUP}_burst,</group>\n"
        f"  </rule>"
    )
    group_name = f"rampart,windows,recon_burst,attack.{technique_id.lower()},"
    return (f'<group name="{escape(group_name)}">\n'
            + "\n".join(feeders + [parent]) + "\n</group>\n")


def emit_aws_recon_burst(event_names, *, threshold: int, timeframe_sec: int = 300,
                         base_id: int = 100200, same_field: str = "aws.userIdentity.arn",
                         technique_id: str = "T1087.004", level: int = 12) -> str:
    """DETERMINISTIC 'AWS reconnaissance burst' correlation (cloud analog of the AD recon-burst).
    Routine recon reads (ListGroups/DescribeInstances/…) are noise standalone; a burst from ONE
    principal (``same_field`` = userIdentity.arn) in a window is attacker behaviour. Low-level
    feeders (chain 80200 + aws.source + each eventName) + one frequency parent. Each feeder works
    even for eventNames absent from Wazuh's aws-eventnames list (chains on the base 80200)."""
    names = [e for e in (event_names or []) if e]
    if not names:
        raise ValueError("emit_aws_recon_burst: no recon eventNames")
    feeders = []
    for i, ev in enumerate(names):
        feeders.append(
            f'  <rule id="{base_id + i}" level="2">\n'
            f"    <if_sid>80200</if_sid>\n"
            f'    <field name="aws.source">cloudtrail</field>\n'
            f'    <field name="aws.eventName">^{escape(ev)}$</field>\n'
            f"    <description>RAMPART AWS recon feeder: {escape(ev)}</description>\n"
            f"    <group>rampart_aws_recon,</group>\n"
            f"  </rule>"
        )
    frequency = max(2, threshold - 1)
    parent_id = base_id + len(names)
    parent = (
        f'  <rule id="{parent_id}" level="{level}" frequency="{frequency}" timeframe="{timeframe_sec}">\n'
        f"    <if_matched_group>rampart_aws_recon</if_matched_group>\n"
        f"    <same_field>{escape(same_field)}</same_field>\n"
        f"    <description>RAMPART {escape(technique_id)}: AWS reconnaissance burst — one principal, "
        f"many discovery calls</description>\n"
        f"    <mitre><id>{escape(technique_id)}</id></mitre>\n"
        f"    <group>rampart_aws_recon_burst,</group>\n"
        f"  </rule>"
    )
    group_name = f"rampart,aws,recon_burst,attack.{technique_id.lower()},"
    return f'<group name="{escape(group_name)}">\n' + "\n".join(feeders + [parent]) + "\n</group>\n"


def emit_aws_cloudtrail(event_name: str, technique_id: str, *, level: int = 12,
                        base_id: int = 100100, narrow: "tuple | None" = None) -> str:
    """Render a Wazuh rule for an AWS CloudTrail IOC. Chains on the SIEM's generic CloudTrail rule
    (80202: 'AWS Cloudtrail: <source> - <eventName>', level 3 — fires on every event = noise) and
    narrows on the specific dangerous ``aws.eventName`` -> a high-severity, MITRE-attributed alert.
    Same gap→close shape as the Windows process_exec path (generic 67027 -> specific rule). The
    eventName is GROUNDED on the OBSERVED CloudTrail event (the action), generalising over the
    target user/policy — the pattern, not the test value. SIEM ruleset convention: 80202 is Wazuh's
    own (0350-amazon_rules.xml), not a deployment value."""
    # Chain on the BASE AWS rule (80200: decoded_as json + integration=aws — fires for EVERY aws
    # event) + narrow on aws.source=cloudtrail + the specific eventName. This is robust for ANY
    # eventName, including those absent from Wazuh's `aws-eventnames` lookup (so 80202 never fires
    # for them). The eventName is GROUNDED on the OBSERVED event (the action, generalising over the
    # target). SIEM ruleset convention: 80200 is Wazuh's own (0350-amazon_rules.xml).
    group = f"rampart,aws,aws_cloudtrail,attack.{technique_id.lower()},"
    # Optional PRIVILEGED narrow: a 2nd field on a request parameter (e.g. policyArn matching an
    # admin policy) so the rule fires only on the PRIVILEGE-GRANT variant, not every attach/put.
    narrow_field = ""
    desc_suffix = ""
    if narrow:
        nf, nre = narrow
        narrow_field = f'    <field name="{escape(nf)}" type="pcre2">{escape(nre)}</field>\n'
        desc_suffix = " (privileged)"
    return (
        f'<group name="{escape(group)}">\n'
        f'  <rule id="{base_id}" level="{level}">\n'
        f"    <if_sid>80200</if_sid>\n"
        f'    <field name="aws.source">cloudtrail</field>\n'
        f'    <field name="aws.eventName">^{escape(event_name)}$</field>\n'
        f"{narrow_field}"
        f"    <description>RAMPART {escape(technique_id)}: AWS CloudTrail {escape(event_name)}"
        f"{desc_suffix}</description>\n"
        f"    <mitre><id>{escape(technique_id)}</id></mitre>\n"
        f"  </rule>\n"
        f"</group>\n"
    )


def emit_kerberoast_burst(*, threshold: int, timeframe_sec: int = 600, base_id: int = 100200,
                          technique_id: str = "T1558.003",
                          same_field: str = "win.eventdata.targetUserName",
                          tgs_sid: int = 60106, level: int = 12) -> str:
    """DETERMINISTIC behavioural Kerberoasting detection — the AES-coverage complement to the RC4
    single-event rule. The RC4 narrowing (ticketEncryptionType 0x17) catches the explicit
    downgrade, but a modern AES-only DC issues AES (0x12) for everything, so RC4 alone misses
    roasting there. Behaviour catches it ETYPE-INDEPENDENTLY: ONE account (``same_field`` =
    requestor ``targetUserName``) requesting MANY service tickets (Event 4769) in a window =
    roasting enumeration; a normal client requests a handful. A low-level feeder (4769, chained
    on the native ``tgs_sid``) + one frequency parent. ``tgs_sid`` is the SIEM's own ruleset
    convention (the rule that classifies 4769), not a deployment value."""
    frequency = max(2, threshold - 1)
    parent_id = base_id + 1
    feeder = (
        f'  <rule id="{base_id}" level="2">\n'
        f"    <if_sid>{tgs_sid}</if_sid>\n"
        f'    <field name="win.system.eventID">^4769$</field>\n'
        f"    <description>RAMPART: Kerberos service-ticket request (TGS) — correlation feeder</description>\n"
        f"    <group>rampart_kerberoast,</group>\n"
        f"  </rule>"
    )
    parent = (
        f'  <rule id="{parent_id}" level="{level}" frequency="{frequency}" timeframe="{timeframe_sec}">\n'
        f"    <if_matched_group>rampart_kerberoast</if_matched_group>\n"
        f"    <same_field>{escape(same_field)}</same_field>\n"
        f"    <description>RAMPART {escape(technique_id)}: Kerberoasting — one account requested many "
        f"service tickets (behavioural; covers AES, not just RC4)</description>\n"
        f"    <mitre><id>{escape(technique_id)}</id></mitre>\n"
        f"    <group>rampart_kerberoast_burst,</group>\n"
        f"  </rule>"
    )
    group_name = f"rampart,windows,kerberoast_burst,attack.{technique_id.lower()},"
    return f'<group name="{escape(group_name)}">\n' + feeder + "\n" + parent + "\n</group>\n"


def emit_wazuh(ir, schema: "LogSchema", base_id: int = 100100) -> str:
    """Render a Wazuh ``<group>`` chaining a frequency rule on a Wazuh-native parent.

    Strategy: when a Wazuh-native rule already matches the per-event signal (e.g.
    rule 5716 for ``Failed publickey`` on sshd), Wazuh deduplicates and fires only
    the most specific match — so introducing our own base rule at the same level
    is shadowed and never feeds an ``if_matched_sid``. Instead we chain the
    frequency rule directly on the native parent SID, matching the proven
    config-A baseline pattern. If no parent SID is known for (service, technique),
    we fall back to emitting our own base + correlation.
    """
    # File-integrity (FIM) detection: structurally a syscheck rule, not a
    # frequency chain. Emitted on its own (persistence TTPs like T1053.003 cron).
    if getattr(ir, "file_integrity", None) is not None:
        return _emit_fim(ir, base_id)
    # Log-match detection: a single decoded log event (e.g. useradd -> T1136.001).
    # Chains on a Wazuh-native parent SID when known; no frequency, no file change.
    if getattr(ir, "log_match", None) is not None:
        return _emit_log_match(ir, base_id)
    # Process/command-line detection (e.g. T1059.004 base64 -> shell). Needs command
    # telemetry; matches a precise command pattern on the provisioned source.
    if getattr(ir, "process_exec", None) is not None:
        return _emit_process_exec(ir, base_id)

    service = ir.logsource.get("service", getattr(schema, "service", "sshd"))
    program = getattr(schema, "program_token", None) or service
    selection = ir.detection.get("selection", {})
    _sample = getattr(schema, "sample_log", "")
    _sample_phrase = ""
    for _candidate in ("Failed publickey", "Failed password", "authentication failure",
                       "invalid user", "illegal user"):
        if _candidate.lower() in _sample.lower():
            _sample_phrase = _candidate
            break
    match_text = selection.get("message|contains") or selection.get("message") or \
        _sample_phrase or "authentication failure"

    tactic_tag = f"attack.{ir.technique_id.lower()}"
    group_name = f"rampart,{service}_auth,{tactic_tag},"
    level_base = 5
    level_corr = {"low": 7, "medium": 10, "high": 12}.get(ir.level, 10)

    # Windows tagging: a Windows correlation parent (e.g. 4625/60122 for spray) makes the
    # group a 'windows' group and chains on the native rule, no syslog base rule.
    win_corr_sid = _win_corr_sid_for(ir.technique_id)
    if win_corr_sid is not None:
        group_name = f"rampart,windows,{tactic_tag},"
    parts = [f'<group name="{escape(group_name)}">']
    parent_sid = win_corr_sid or _parent_sid_for(service, ir.technique_id)

    if parent_sid is None:
        # Fallback: emit our own base rule, then chain on it.
        base = (
            f'  <rule id="{base_id}" level="{level_base}">\n'
            f"    <program_name>{escape(program)}</program_name>\n"
            f"    <match>{escape(match_text)}</match>\n"
            f"    <description>RAMPART: {escape(service)} authentication failure (base)</description>\n"
            f"  </rule>"
        )
        parts.append(base)
        chain_sid = base_id
    else:
        chain_sid = parent_sid

    if ir.correlation is not None:
        field_map = getattr(schema, "field_map", {}) or {}
        client_field = field_map.get(ir.correlation.field, ir.correlation.field)
        if client_field in ("srcip", "src_ip", "source_ip"):
            same = "    <same_source_ip />"
        else:
            same = f"    <same_field>{escape(client_field)}</same_field>"
        corr_id = base_id + 1 if parent_sid is None else base_id
        corr = (
            f'  <rule id="{corr_id}" level="{level_corr}" '
            f'frequency="{ir.correlation.count}" timeframe="{ir.correlation.timeframe_sec}">\n'
            f"    <if_matched_sid>{chain_sid}</if_matched_sid>\n"
            f"{same}\n"
            f"    <description>{escape(ir.title)}</description>\n"
            f"    <mitre><id>{escape(ir.technique_id)}</id></mitre>\n"
            f"  </rule>"
        )
        parts.append(corr)

    parts.append("</group>")
    return "\n".join(parts) + "\n"
