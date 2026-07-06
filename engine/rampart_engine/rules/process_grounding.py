"""Deterministic grounding of a process_exec match pattern on the OBSERVED command.

The finding (2026-06-09, breadth lot 2): the LLM generates a command pattern keyed on
the TECHNIQUE's canonical IOC, not the command actually executed — so the rule misses
the real telemetry (false MISSED). T1059.004 only closed because `base64 -d` happened to
coincide with the atomic command.

Fix: RAMPART derives the match pattern from the command it OBSERVED snoopy log (the real
execution), deterministically — never the LLM. The pattern is:
  * GROUNDED   — every token comes from the observed command line;
  * GENERALIZED — binary + distinctive arg, joined by `.*?`, so it catches real variants
                  (`rm ~/.bash_history` AND `rm /root/.bash_history`), not the exact string;
  * PRECISE    — requires a distinctive argument (a specific file / sensitive path /
                 non-trivial flag / numeric value); a command with no distinctive token,
                 or led by a bare shell interpreter, cannot be grounded -> None (caller
                 fails, never emits "a process ran").

This module is pure (string in -> tokens/regex out), unit-tested, no I/O.

PLATFORM-AWARE (2026-06-10, AD breadth): the same finding holds on Windows — a
process_exec rule for an AD technique (T1087.002 `net user /domain`) must be
grounded on the OBSERVED 4688 command line, not the LLM's canonical IOC. But the
salience rules differ by OS: Linux flags are `-x` and IOCs are dotted/sensitive
files; Windows uses `net.exe` + bare sub-command verbs (`user`, `group`) and
`/switch`-style flags, with NO leading `-` and no dotted file. So grounding is
parameterised by ``platform``; the Windows path keeps the same contract
(grounded / generalised / precise) with Windows-shaped salience. ``:value``
suffixes on switches (`/SERVER:DC01`) are stripped so the rule never hardcodes a
deployment-specific value (CLAUDE.md: config over code).
"""
from __future__ import annotations

import re
from typing import Optional

# Shell interpreters: a command LED by one is shell-mode noise, not a specific tool
# (the precision lesson from helper #3) — never ground on it.
_SHELL_BINS = {"sh", "bash", "dash", "zsh", "ash", "ksh"}

# Windows command interpreters: a line LED by one is shell-mode noise, same as the
# Linux shells above — the IOC is the child tool (net/whoami/...), not the shell.
_WIN_SHELL_BINS = {"cmd", "powershell", "pwsh", "wscript", "cscript"}

# Windows switches that are too common to be distinctive on their own (analogous to
# _COMMON_FLAGS). Kept short on purpose — only switches that carry no IOC by themselves.
_WIN_COMMON_SWITCHES = {"/c", "/q", "/y", "/s", "/k", "/v", "/t", "/b", "/a", "/n", "/w"}

# Windows autostart / persistence registry keys: when a command line references one (as a
# path segment, e.g. ``...\CurrentVersion\Run``), that key IS the distinctive IOC — it SCOPES a
# generic ``reg add`` to a persistence write (the FP-prone generic write to any key is exactly
# what we must NOT alert on). Universally distinctive (not deployment-specific), so this belongs
# in the generic Windows salience. Longest-first so ``RunOnceEx`` wins over ``Run``.
_WIN_PERSIST_KEYS = ("runonceex", "runservices", "runonce", "winlogon", "userinit",
                     "appinit_dlls", "run")


def _persist_key(token: str):
    """Canonical autostart-key name if the token references one as a path segment
    (``HKLM\\...\\CurrentVersion\\Run`` -> 'run'), else None. Matches ``\\<key>`` so a stray
    'run' substring elsewhere cannot trip it — it must look like a registry key segment."""
    low = token.lower()
    for k in _WIN_PERSIST_KEYS:
        if ("\\" + k) in low or low == k:
            return k
    return None

# Generic directories: a search/scratch location, not a distinctive "what".
_GENERIC_DIRS = {"/", "/usr/bin", "/bin", "/sbin", "/usr/sbin", "/usr", "/tmp", "/home",
                 "/var", "/etc", "/root", "/usr/local", "/usr/local/bin", "/opt", "/dev"}

# Ultra-common flags: present on countless benign commands -> not distinctive on their own.
_COMMON_FLAGS = {"-l", "-a", "-f", "-r", "-rf", "-la", "-al", "-v", "-n", "-e", "-p",
                 "-h", "-i", "-c", "-x", "-q", "-s", "-t"}

# Filenames whose mere basename is a strong IOC (sensitive even without the full path).
_SENSITIVE_NAMES = {"passwd", "shadow", "sudoers", "authorized_keys", "bash_history",
                    ".bash_history", "id_rsa", "gshadow"}


def _basename(path: str) -> str:
    """Last path component, splitting on BOTH separators so Windows absolute paths
    (``C:\\Windows\\System32\\net.exe``) and Unix paths both reduce to the tool name."""
    return path.rstrip("/\\").replace("\\", "/").rsplit("/", 1)[-1]


def _ground_linux(toks: list[str]) -> Optional[tuple[str, ...]]:
    binary = _basename(toks[0])
    if binary in _SHELL_BINS:
        return None  # shell-mode line ('sh -c ...') — not a specific tool; caller skips it
    salient: list[str] = []
    for t in toks[1:]:
        if t.startswith("-"):
            if t not in _COMMON_FLAGS:
                salient.append(t)                       # distinctive flag, e.g. -perm, -4000
        elif "/" in t:
            if t in _GENERIC_DIRS:
                continue                                # search/scratch dir, e.g. /usr/bin
            base = _basename(t)
            if base and ("." in base or base in _SENSITIVE_NAMES):
                salient.append(base)                    # specific file, e.g. .bash_history
            elif any(s in t for s in ("/etc/passwd", "/etc/shadow", "/etc/sudoers")):
                salient.append(t)                       # sensitive absolute path
        else:
            if t.isdigit() and len(t) >= 3:
                salient.append(t)                       # numeric value, e.g. 4000
        if len(salient) >= 2:
            break
    if not salient:
        return None  # nothing distinctive -> cannot make a precise rule
    return tuple([binary] + salient)


def _clean_win_token(t: str) -> str:
    """Strip surrounding quotes from a Windows command-line token, INCLUDING the
    backslash-escaped quotes (``\\"...\\"``) that wrap the quoted full image path in a
    4688 command line (``"C:\\Windows\\System32\\findstr.exe"``). Without this the binary
    token reduces to a lone ``"`` after path-separator normalisation, breaking grounding
    on any tool invoked by absolute quoted path (vs a bare name like ``schtasks``)."""
    t = t.strip()
    for q in ('\\"', '"', "'"):          # longest first: handle \" before bare "
        if t.startswith(q):
            t = t[len(q):]
        if t.endswith(q):
            t = t[:-len(q)]
    return t


def _ground_windows(toks: list[str]) -> Optional[tuple[str, ...]]:
    """Windows salience: the IOC is ``net.exe`` + sub-command verb (``user``/``group``)
    + ``/switch``. No leading ``-``; bare words after the verb are values (usernames,
    group names) and are dropped so the rule generalises; switch values (``/SERVER:DC01``)
    are stripped to the switch name so no deployment-specific value enters the rule.
    Tokens are quote-stripped first so a quoted absolute image path grounds on the tool
    name, not a stray quote."""
    binary = _basename(_clean_win_token(toks[0])).lower()
    if binary.endswith((".exe", ".com", ".bat", ".cmd")):
        binary = binary.rsplit(".", 1)[0]
    if binary in _WIN_SHELL_BINS:
        return None  # 'powershell -enc ...' / 'cmd /c ...' — shell-mode; ground the child
    salient: list[str] = []
    verb_taken = False
    for t in toks[1:]:
        tok = _clean_win_token(t)
        if not tok:
            continue
        if tok.startswith("/"):
            switch = tok.split(":", 1)[0].lower()       # drop env-specific value /SERVER:DC01
            if len(switch) > 1 and switch not in _WIN_COMMON_SWITCHES:
                salient.append(switch)                  # distinctive switch, e.g. /domain
        elif _persist_key(tok):
            salient.append(_persist_key(tok))           # autostart key, e.g. ...\Run -> scopes the write
        elif not verb_taken and not tok.isdigit():
            salient.append(tok.lower())                 # the sub-command verb, e.g. user
            verb_taken = True
        elif tok.isdigit() and len(tok) >= 3:
            salient.append(tok)
        if len(salient) >= 2:
            break
    if not salient:
        return None  # bare 'whoami' / 'net' with no distinctive token -> too broad
    return tuple([binary] + salient)


def ground_pattern(observed_command: str, platform: str = "linux") -> Optional[tuple[str, ...]]:
    """Derive the ordered IOC tokens (binary + up to 2 distinctive args) from an OBSERVED
    command line. Returns None when it cannot be grounded PRECISELY: empty input, a
    shell-interpreter binary, or no distinctive argument (would be too broad).

    ``platform`` selects the salience rules — "windows" for AD/Windows command lines
    (``net user /domain``), anything else uses the Linux rules. RAMPART passes the
    platform it determined from the telemetry source; the LLM never picks it."""
    toks = observed_command.split()
    if not toks:
        return None
    if platform == "windows":
        return _ground_windows(toks)
    return _ground_linux(toks)


def to_pcre2(tokens: tuple[str, ...], ci: bool = False) -> str:
    """Render grounded tokens as an ordered AND regex: `\\bbinary\\b.*?arg1.*?arg2`.
    Every token is regex-escaped; `.*?` between them generalises over paths/flags/spacing.
    ``ci`` prepends the pcre2 inline ``(?i)`` flag — used for Windows, where command and
    switch casing varies (`/domain` vs `/DOMAIN`, `net` vs `NET`) and the rule must match
    regardless. Wazuh's pcre2 engine honours the inline flag."""
    esc = [re.escape(t) for t in tokens]
    body = r"\b" + esc[0] + r"\b" + "".join(r".*?" + e for e in esc[1:])
    return ("(?i)" + body) if ci else body


def matches(tokens: tuple[str, ...], command: str, ci: bool = False) -> bool:
    """HARD INVARIANT check: does the grounded pattern provably match a command line?
    ``ci`` mirrors :func:`to_pcre2` so the Windows (case-insensitive) invariant holds."""
    flags = re.IGNORECASE if ci else 0
    # Strip the inline flag for Python's re (it honours `flags=` instead); the emitted
    # string keeps `(?i)` for Wazuh.
    return re.search(to_pcre2(tokens), command, flags) is not None
