"""Deterministic process_exec grounding — the core fix (2026-06-09).

Locks the three properties Martin required:
  1. GENERALITY — a pattern grounded on one observed command matches its real VARIANTS;
  2. PRECISION  — a too-broad / shell-mode / token-less command is REJECTED (not "a
     process ran");
  3. INVARIANT  — the grounded pattern provably MATCHES the command it was derived from.
"""
import re

import pytest

from rampart_engine.rules.process_grounding import ground_pattern, to_pcre2, matches


# --- (1) GENERALITY: ground once, match real variants ----------------------- #
@pytest.mark.parametrize("observed,variants", [
    ("rm /root/.bash_history", ["rm ~/.bash_history", "rm /root/.bash_history", "rm -f /home/u/.bash_history"]),
    ("find /usr/bin -perm -4000", ["find /usr/bin -perm -4000", "find / -perm -4000 -type f"]),
    ("cat /etc/passwd", ["cat /etc/passwd", "cat /etc/passwd | grep root"]),
])
def test_grounded_pattern_matches_variants(observed, variants):
    toks = ground_pattern(observed)
    assert toks is not None
    for v in variants:
        assert matches(toks, v), f"{toks} should match variant {v!r}"


# --- (2) PRECISION: too-broad / shell-mode / token-less -> rejected --------- #
@pytest.mark.parametrize("broad", [
    "ls -la /tmp",            # no distinctive argument
    "sh -c rm ~/.bash_history",  # shell-interpreter binary (shell-mode noise)
    "bash -i",                # interactive shell
    "cat",                    # bare binary, no arg
    "",                       # empty
])
def test_too_broad_is_rejected(broad):
    assert ground_pattern(broad) is None


def test_grounded_pattern_does_not_match_unrelated_commands():
    # `rm .bash_history` must NOT fire on a benign `cat /etc/hosts` or a different rm
    toks = ground_pattern("rm /root/.bash_history")
    assert not matches(toks, "cat /etc/hosts")
    assert not matches(toks, "rm /tmp/scratch.txt")     # rm, but not the history file


# --- (3) INVARIANT: grounded pattern matches the observed command ----------- #
@pytest.mark.parametrize("observed", [
    "rm /root/.bash_history", "find /usr/bin -perm -4000", "cat /etc/passwd", "base64 -d",
])
def test_match_invariant_holds(observed):
    toks = ground_pattern(observed)
    assert toks is not None
    assert matches(toks, observed)            # the hard invariant
    # and the rendered pcre2 is a valid regex that matches too
    assert re.search(to_pcre2(toks), observed) is not None


def test_binary_is_word_bounded():
    # `\brm\b` must not match `rm` inside another token (e.g. `chrm`, `form`)
    toks = ground_pattern("rm /root/.bash_history")
    assert not matches(toks, "perform /root/.bash_history")   # 'rm' only as substring of 'perform'


# --- WINDOWS (2026-06-10, AD breadth) --------------------------------------- #
# AD process_exec grounds on the 4688 command line; salience is Windows-shaped
# (net.exe + sub-command verb + /switch), values are dropped so the rule generalises.

@pytest.mark.parametrize("observed,variants", [
    # ground once on the bare command, match the real 4688 full-path + spacing variants,
    # and the quoted-group-name variant (the group VALUE is dropped -> generalises).
    ("net user /domain", [
        "net user /domain",
        r"C:\Windows\System32\net.exe user /domain",
        "net  user  /domain",
    ]),
    ("net group /domain", [
        "net group /domain",
        'net group "Domain Admins" /domain',
        r"C:\Windows\System32\net.exe group /domain",
    ]),
])
def test_windows_grounded_pattern_matches_variants(observed, variants):
    toks = ground_pattern(observed, platform="windows")
    assert toks is not None
    for v in variants:
        assert matches(toks, v, ci=True), f"{toks} should match variant {v!r}"


@pytest.mark.parametrize("broad", [
    "whoami",                      # bare binary, no distinctive token
    "net",                         # bare binary
    "powershell -enc AAAAAA",      # interpreter-led -> shell-mode noise (ground the child)
    "cmd /c dir",                  # interpreter-led
    "",                            # empty
])
def test_windows_too_broad_is_rejected(broad):
    assert ground_pattern(broad, platform="windows") is None


def test_windows_switch_value_is_stripped():
    # /SERVER:DC01 carries a deployment-specific host -> the rule must key on the switch
    # NAME only, never the value (CLAUDE.md: zero hardcoded host/value).
    toks = ground_pattern("query user /SERVER:DC01", platform="windows")
    assert toks is not None
    assert "DC01" not in to_pcre2(toks, ci=True) and "dc01" not in to_pcre2(toks, ci=True)
    # generalises across the deployment-specific server name
    assert matches(toks, "query user /SERVER:OTHERDC", ci=True)


def test_windows_grounded_does_not_match_sibling_subcommand():
    # `net user /domain` must NOT fire on `net accounts /domain` (different recon verb)
    toks = ground_pattern("net user /domain", platform="windows")
    assert not matches(toks, "net accounts /domain", ci=True)


def test_windows_match_invariant_holds():
    for observed in ("net user /domain", "net group /domain", "whoami /all"):
        toks = ground_pattern(observed, platform="windows")
        assert toks is not None
        assert matches(toks, observed, ci=True)              # the hard invariant
        assert re.search(to_pcre2(toks, ci=True), observed, re.IGNORECASE) is not None


def test_windows_quoted_image_path_grounds_on_tool_name():
    # A 4688 command line from ART's PowerShell executor wraps the FULL image path in
    # (backslash-escaped) quotes: "C:\Windows\System32\findstr.exe" /si pass *.xml.
    # Grounding must reduce the binary to the tool NAME (findstr), not a stray quote, and
    # the hard invariant must hold against the raw observed (escaped-quote) command line.
    for observed in (
        r'"C:\Windows\System32\findstr.exe" /si pass *.xml *.doc',   # plain quotes
        r'\"C:\Windows\System32\findstr.exe\" /si pass *.xml *.doc',  # escaped quotes (4688)
    ):
        toks = ground_pattern(observed, platform="windows")
        assert toks is not None
        assert toks[0] == "findstr", toks
        assert "/si" in toks and "pass" in toks
        assert matches(toks, observed, ci=True)                      # hard invariant
    # a quoted shell interpreter is still rejected (ground the child, not the shell)
    assert ground_pattern(r'"C:\Windows\System32\cmd.exe" /c whoami', platform="windows") is None


def test_windows_persistence_key_scopes_reg_add():
    # A reg add to an autostart key (Run) must SCOPE the rule to the persistence write — the
    # grounded pattern includes the key, so it does NOT fire on every benign reg add.
    toks = ground_pattern(
        r'reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "AtomicRedTeam" '
        r'/t REG_SZ /d cmd.exe /f', platform="windows")
    assert toks is not None and "run" in toks and "reg" == toks[0]
    assert matches(toks, r'REG ADD "HKLM\...\CurrentVersion\Run" /v x /d y /f', ci=True)
    # RunOnceEx wins over Run (longest-first); the env-specific value name never enters.
    t2 = ground_pattern(r'reg add HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx\0001 '
                        r'/v 1 /d payload', platform="windows")
    assert "runonceex" in t2 and "AtomicRedTeam" not in to_pcre2(t2, ci=True)
    # a benign reg add to a NON-persistence key stays generic (no 'run' token) — unchanged.
    g = ground_pattern(r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced '
                       r'/v HideFileExt /d 1 /f', platform="windows")
    assert "run" not in g


def test_linux_grounding_unchanged_by_default_platform():
    # default platform stays Linux — the existing helpers' patterns are untouched.
    assert ground_pattern("find /usr/bin -perm -4000") == ("find", "-perm", "-4000")
    assert ground_pattern("net user /domain") is None        # Linux rules: no '-flag'/dotted file


# --- LOG-MATCH field grounding (AD jewels, 2026-06-14) ---------------------- #
# Ground a field-narrowed Windows log-match on the OBSERVED event, selecting the SALIENT
# event deployment-agnostically, with the same "no closure without a provable match" rule.
from rampart_engine.rules.shapes import ground_logmatch, logmatch_event_id


def test_kerberoasting_grounds_on_roastable_spn_not_machine_accounts():
    # Among many 4769, pick the USER SPN account (svc-test), excluding machine '$' + krbtgt.
    events = [
        {"serviceName": "DC01$", "ticketEncryptionType": "0x12"},
        {"serviceName": "krbtgt", "ticketEncryptionType": "0x12"},
        {"serviceName": "svc-test", "ticketEncryptionType": "0x12"},
    ]
    assert logmatch_event_id("T1558.003") == "4769"
    eid, fields = ground_logmatch("T1558.003", events)
    assert eid == "4769"
    assert ("serviceName", "svc-test") in fields
    assert ("ticketEncryptionType", "0x12") in fields   # AES — the modern-DC insight


def test_kerberoasting_refuses_when_only_machine_accounts():
    # Only normal Kerberos (machine accounts) -> no salient roastable event -> None (refuse).
    assert ground_logmatch("T1558.003", [{"serviceName": "DC01$", "ticketEncryptionType": "0x12"}]) is None


def test_asrep_grounds_on_no_preauth_event():
    events = [
        {"targetUserName": "alice", "preAuthType": "2"},      # normal pre-auth
        {"targetUserName": "svc-noauth", "preAuthType": "0"},  # AS-REP roastable
    ]
    eid, fields = ground_logmatch("T1558.004", events)
    assert eid == "4768"
    assert ("preAuthType", "0") in fields
    assert ("targetUserName", "svc-noauth") in fields


def test_wmi_exec_scoped_to_suspicious_child_interpreter():
    # SCOPED: a WmiPrvSE-spawned SHELL (cmd.exe) is the lateral-movement signal -> ground BOTH
    # parent and child (basename); a benign WMI-spawned child (notepad) is NOT salient -> refuse.
    susp = [{"parentProcessName": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
             "newProcessName": r"C:\Windows\System32\cmd.exe"}]
    eid, fields = ground_logmatch("T1047", susp)
    assert eid == "4688"
    assert ("parentProcessName", "WmiPrvSE.exe") in fields
    assert ("newProcessName", "cmd.exe") in fields           # scoped to the interpreter child
    benign = [{"parentProcessName": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
               "newProcessName": r"C:\Windows\System32\notepad.exe"}]
    assert ground_logmatch("T1047", benign) is None          # benign child -> refuse (no false close)
