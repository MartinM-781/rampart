"""Technique -> detection SHAPE — the single source of truth shared by the rule
generator (which shape to emit) and the gap analyzer (whether a 'no events' result
is a telemetry gap or just a missing rule).

Constraining the shape per technique is the anti-hallucination anchor (CLAUDE.md:
"contraindre par mapping + prompts stricts") — the LLM writes the rule CONTENT, never
chooses the mechanism. A technique with no explicit shape falls back to the tactic
default (persistence -> file_integrity, else correlation), resolved by ``shape_for``.
"""
from __future__ import annotations

# Explicit per-technique detection shapes. Keys are ATT&CK technique ids.
TECHNIQUE_SHAPE: dict[str, str] = {
    "T1053.003": "file_integrity",  # cron persistence -> /etc/cron.d file change
    "T1136.001": "log_match",       # local account creation -> useradd syslog event
    "T1136.002": "log_match",       # domain account creation -> Windows 4720 event (native)
    "T1098": "log_match",           # account manipulation (add to Domain Admins) -> 4728 (native)
    "T1543.003": "log_match",       # windows service install -> 7045 (native rule 61138)
    "T1047": "log_match",           # WMI execution -> 4688 child of WmiPrvSE (field-narrowed)
    "T1558.003": "log_match",       # kerberoasting -> 4769 + service account (field-narrowed)
    "T1558.004": "log_match",       # AS-REP roasting -> 4768 + preAuthType 0 (field-narrowed)
    "T1003.006": "log_match",       # DCSync -> 4662 + replication GUID (field-narrowed)
    "T1059.004": "process_exec",    # unix shell -> process/command-line pattern (needs
                                    # execve/command-line telemetry, often ABSENT by default)
    # Breadth lot 2 — all command-line IOCs (process/execve telemetry, ABSENT by default):
    "T1070.003": "process_exec",    # clear command history -> `rm ~/.bash_history`
    "T1548.001": "process_exec",    # setuid abuse (recon) -> `find ... -perm -4000`
    "T1003.008": "process_exec",    # /etc/passwd+shadow access -> `cat /etc/passwd`
    # AD breadth (Windows) — command-line IOC from the 4688 event (win.eventdata.commandLine):
    "T1053.005": "process_exec",    # scheduled task -> `schtasks /create` (4698 audit-gated; 4688 reliable)
    "T1218.011": "process_exec",    # signed-binary proxy -> `rundll32 <dll>,<func>` LOLBin (4688)
    "T1140": "process_exec",        # deobfuscate/decode -> `certutil -decode` LOLBin (4688)
    "T1112": "process_exec",        # modify registry -> `reg add … /d` write (4688)
    "T1552.001": "process_exec",    # creds in files -> `findstr /si pass` search (4688)
    "T1518.001": "process_exec",    # security software discovery -> `wmic /namespace … path` (4688)
    "T1218.010": "process_exec",    # signed-binary proxy -> `regsvr32 /u /i` scriptlet (squiblydoo) (4688)
    "T1547.001": "process_exec",    # registry run-key persistence -> `reg add …\Run…` (4688, scoped)
    "T1201": "process_exec",        # password policy discovery -> `net accounts /domain` (4688)
    "T1087.002": "process_exec",    # account discovery (domain) -> `net user /domain`
    "T1087.001": "process_exec",    # account discovery (local) -> `net user`
    "T1018": "process_exec",        # remote system discovery -> `net view /domain`
    "T1482": "process_exec",        # domain trust discovery -> `nltest /domain_trusts`
    "T1016": "process_exec",        # network config discovery -> `ipconfig /all`
    "T1007": "process_exec",        # service discovery -> `tasklist /svc`
    "T1049": "process_exec",        # network connections discovery -> `netstat -ano`
    "T1069.002": "process_exec",    # permission groups discovery -> `net localgroup`
}

# Shapes whose detection depends on a host telemetry source that is frequently NOT
# collected by default (command-line / execve capture). For these, a confirmed
# execution that produced ZERO host events means the DATA SOURCE is missing
# (GapKind.NO_TELEMETRY), not merely that a rule is absent.
_TELEMETRY_DEPENDENT_SHAPES = {"process_exec"}

# Windows log-match techniques whose native Event ID is too broad to key on alone, so the
# rule must NARROW on distinctive win.eventdata fields (the log-match analog of a precise
# process_exec IOC). Kerberoasting (4769 fires on every TGS -> narrow on RC4 0x17); DCSync
# (4662 fires on many directory ops -> narrow on the replication control-access GUID).
_WIN_FIELD_NARROWED_LOGMATCH = {"T1558.003", "T1558.004", "T1003.006", "T1047"}


def is_field_narrowed_logmatch(technique_id: str) -> bool:
    """True if a log_match technique needs win.eventdata field-narrowing (not just an Event
    ID / native-rule chain) to be precise rather than noise."""
    return (technique_id in _WIN_FIELD_NARROWED_LOGMATCH
            or technique_id.split(".")[0] in _WIN_FIELD_NARROWED_LOGMATCH)


# GROUNDING spec for field-narrowed log-match: per technique, the Event ID to observe, the
# eventdata fields whose OBSERVED values become the rule's narrowing (never the LLM), and a
# deployment-AGNOSTIC rule to pick the SALIENT event among many of the same Event ID. Same
# split as process_exec: the shape/field-names are technique knowledge, the VALUES (IOC) are
# grounded on the real observed event. ``key`` is the field that identifies the salient event;
# ``exclude`` (regex) / ``exclude_values`` drop benign events (kerberoasting: a 4769 whose
# service is a machine '$' account or krbtgt is normal Kerberos, not a roastable SPN);
# ``equals`` keeps only the matching value (AS-REP: 4768 with preAuthType 0 = no pre-auth);
# ``contains`` keeps events whose key holds a substring (WMI exec: a 4688 whose parent is
# WmiPrvSE). ``ground_as`` normalises a grounded value so it GENERALISES (basename: a path
# field -> its file name, so the rule matches the WMI signature regardless of the full path
# and regardless of the specific child process — "the pattern, not the exact test value").
import re as _re
import json as _json

# SCOPING set for WMI execution (T1047): a WmiPrvSE-spawned child is only a lateral-movement
# signal when the child is a COMMAND INTERPRETER / LOLBin (cmd/powershell/script host/proxy
# binary) — legit WMI management spawns plenty of other (benign) processes, so "any WMI child"
# was FP-prone. Universally-suspicious interpreter set (not deployment-specific), lowercased.
_WIN_SUSPICIOUS_CHILD = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe"})

_WIN_LOGMATCH_GROUNDING: dict[str, dict] = {
    "T1558.003": {"event_id": "4769", "fields": ("serviceName", "ticketEncryptionType"),
                  "key": "serviceName", "exclude": r"\$$", "exclude_values": ("krbtgt",)},
    "T1558.004": {"event_id": "4768", "fields": ("targetUserName", "preAuthType"),
                  "key": "preAuthType", "equals": "0"},
    # T1047 SCOPED: parent = WmiPrvSE AND child ∈ suspicious interpreter set (refuse otherwise →
    # no closed=True on a benign WMI-spawned process). Both grounded to basename so the rule
    # generalises over the install path.
    "T1047":     {"event_id": "4688", "fields": ("parentProcessName", "newProcessName"),
                  "key": "parentProcessName", "contains": "WmiPrvSE",
                  "ground_as": {"parentProcessName": "basename", "newProcessName": "basename"},
                  "require_field_in": {"newProcessName": _WIN_SUSPICIOUS_CHILD}},
}


def _ground_value(value: str, how: str) -> str:
    if how == "basename":
        return value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return value


def logmatch_event_id(technique_id: str):
    spec = (_WIN_LOGMATCH_GROUNDING.get(technique_id)
            or _WIN_LOGMATCH_GROUNDING.get(technique_id.split(".")[0]))
    return spec["event_id"] if spec else None


def ground_logmatch(technique_id: str, observed_events: list):
    """Ground a field-narrowed log-match on the OBSERVED event. Returns (event_id, win_fields)
    where win_fields are (name, observed_value) pairs — or None when no SALIENT event is
    present (caller must then refuse: no closed=True without a provable match). Deployment-
    agnostic: it never hardcodes an account name; it selects by event SHAPE and grounds the
    real values."""
    spec = (_WIN_LOGMATCH_GROUNDING.get(technique_id)
            or _WIN_LOGMATCH_GROUNDING.get(technique_id.split(".")[0]))
    if not spec:
        return None
    for ev in observed_events:                      # newest first
        val = str(ev.get(spec["key"], "") or "")
        if not val:
            continue
        if "equals" in spec and val != spec["equals"]:
            continue
        if spec.get("contains") and spec["contains"].lower() not in val.lower():
            continue
        if spec.get("exclude") and _re.search(spec["exclude"], val):
            continue
        if val in spec.get("exclude_values", ()):
            continue
        # SCOPING constraint: a required field's BASENAME must be in an allow-set (e.g. WMI's
        # child must be a suspicious interpreter), else this event is not a salient match.
        rfi = spec.get("require_field_in", {})
        if any(_ground_value(str(ev.get(f, "") or ""), "basename").lower() not in allowed
               for f, allowed in rfi.items()):
            continue
        ground_as = spec.get("ground_as", {})
        fields = tuple((f, _ground_value(str(ev[f]), ground_as.get(f, "")))
                       for f in spec["fields"] if ev.get(f) not in (None, ""))
        if fields:
            return spec["event_id"], fields
    return None


# CORRELATION grounding: per technique, the native Event ID whose REPEATED firing is the
# correlated signal, the field whose DISTINCT values measure the breadth (spray = many target
# accounts from one source), and the minimum breadth to count as a real burst (not a single
# bad password). The threshold is GROUNDED on the observed breadth — never the LLM.
_WIN_CORRELATION: dict[str, dict] = {
    "T1110.003": {"event_id": "4625", "distinct_field": "targetUserName", "min_distinct": 3,
                  "correlate_field": "src_ip"},   # spray = many accounts from ONE source
}


def correlation_event_id(technique_id: str):
    spec = (_WIN_CORRELATION.get(technique_id)
            or _WIN_CORRELATION.get(technique_id.split(".")[0]))
    return spec["event_id"] if spec else None


def correlation_field(technique_id: str):
    """The canonical field to correlate on for a correlated technique — RAMPART fixes it (the
    spray pattern is many accounts from ONE source, so correlate on the source, never the
    user, regardless of what the LLM guessed)."""
    spec = (_WIN_CORRELATION.get(technique_id)
            or _WIN_CORRELATION.get(technique_id.split(".")[0]))
    return spec.get("correlate_field") if spec else None


def ground_correlation_count(technique_id: str, observed_events: list):
    """Ground a correlation threshold on the OBSERVED burst: the number of DISTINCT target
    accounts that failed (spray breadth). Returns the frequency count (breadth minus 1, for
    Wazuh's frequency semantics + a 1-account generality margin) or None when no real burst
    was observed (< min_distinct -> refuse: no closed=True without a provable burst)."""
    spec = (_WIN_CORRELATION.get(technique_id)
            or _WIN_CORRELATION.get(technique_id.split(".")[0]))
    if not spec:
        return None
    distinct = {str(ev.get(spec["distinct_field"], "") or "") for ev in observed_events}
    distinct.discard("")
    n = len(distinct)
    if n < spec["min_distinct"]:
        return None
    return max(2, n - 1)


# AWS / CloudTrail grounding (2nd specialization). Kept SEPARATE from TECHNIQUE_SHAPE: a cloud
# technique id can collide with a host one (T1098 = AD 4728 log-match AND AWS AttachUserPolicy),
# so the cloud detection path is resolved by platform/framework, never the shared host map.
def ground_cloudtrail(expected_event: str, observed_events: list) -> "str | None":
    """Ground an AWS detection on the OBSERVED CloudTrail event. ``observed_events`` are decoded
    ``data.aws`` dicts (newest first). Returns the eventName to key the rule on when the salient
    event (matching the technique's expected eventName, no errorCode) was really observed — else
    None (HARD INVARIANT: no closed=True without a provable CloudTrail event). The grounded value
    is the ACTION (eventName), generalising over the target user/policy — the pattern, not the
    test value."""
    want = (expected_event or "").lower()
    for ev in observed_events:
        name = str(ev.get("eventName", "") or "")
        if name.lower() != want:
            continue
        if ev.get("errorCode"):           # a denied/failed call is not a successful detonation
            continue
        return name
    return None


# AWS PRIVILEGED-scope narrowing: the bare eventName fires on ANY attach/put (admins do this
# daily = FP). Narrow on the request parameter that makes it a PRIVILEGE GRANT — an admin/full-
# access managed policy (policyArn) or a permissive inline doc (Action:* + Resource:*). The
# pattern is the privileged CLASS (generalises), confirmed by the OBSERVED value matching it.
_AWS_NARROW: dict[str, tuple] = {
    "AttachUserPolicy": ("aws.requestParameters.policyArn",
                         r"(?i)(AdministratorAccess|PowerUserAccess|IAMFullAccess|.*FullAccess)"),
    "PutUserPolicy": ("aws.requestParameters.policyDocument",
                      r'(?i)"action"\s*:\s*\[?\s*"\*".*?"resource"\s*:\s*\[?\s*"\*"'),
}


def aws_narrow_for(event_name: str):
    return _AWS_NARROW.get(event_name)


def _dig(d: dict, dotted: str):
    cur = d
    for k in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def ground_cloudtrail_narrowed(expected_event: str, observed_events: list):
    """Ground a PRIVILEGED-scoped AWS rule on the OBSERVED event: the salient event must match the
    eventName AND its narrow field must match the privileged pattern (admin policy / permissive
    inline doc). Returns (eventName, field, regex) — or None (HARD INVARIANT: no closed=True without
    a provably PRIVILEGED observed event, so the rule never claims closure on a benign attach)."""
    spec = _AWS_NARROW.get(expected_event)
    if not spec:
        return None
    field, regex = spec
    subpath = field.split("aws.", 1)[-1]            # requestParameters.policyArn / policyDocument
    for ev in observed_events:
        if str(ev.get("eventName", "") or "").lower() != expected_event.lower():
            continue
        val = _dig(ev, subpath)
        if val is None:
            continue
        valstr = val if isinstance(val, str) else _json.dumps(val)
        if _re.search(regex, valstr):
            return expected_event, field, regex
    return None


def shape_for(technique_id: str, tactic_default: str) -> str:
    """Detection shape for a technique: explicit map first, else the tactic default."""
    return TECHNIQUE_SHAPE.get(technique_id, tactic_default)


def requires_command_telemetry(technique_id: str) -> bool:
    """True if the technique is detected via a telemetry source that may be absent
    on a default host (command-line/execve) — so 'no events' can be a telemetry gap."""
    return TECHNIQUE_SHAPE.get(technique_id) in _TELEMETRY_DEPENDENT_SHAPES
