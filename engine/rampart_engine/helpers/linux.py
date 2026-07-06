"""Linux helpers. Slice 1 ships one: SSH password guessing (T1110.001).

It wraps an Atomic Red Team test reference — RAMPART orchestrates the framework,
it never implements the attack itself.
"""
from __future__ import annotations

from ..core.models import AttackType, Platform
from .registry import Helper, HelperRegistry, ParamSpec

SSH_PASSWORD_GUESSING = Helper(
    id="linux.credential_access.ssh_password_guessing",
    platform=Platform.LINUX,
    attack_type=AttackType.CREDENTIAL_ACCESS,
    technique_id="T1110.001",
    technique_name="Brute Force: Password Guessing (SSH)",
    framework="atomic_red_team",
    framework_ref="ART/T1110.001 — SSH password guessing",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("username", "str", required=False, default="root"),
        ParamSpec("attempts", "int", required=False, default=5),
        ParamSpec("wordlist", "list[str]", required=False,
                  default=["123456", "password", "admin", "root", "toor"]),
    ),
    description="Repeated SSH password attempts from a single source against a lab host.",
)


# AUDITED (human sign-off 2026-06-09, proven LIVE real-measured + adversarially
# reviewed). Drives ART T1053.003-3; plants /etc/cron.d/persistevil, cleanup removes
# it, verified gone. Dropped: T1098.004 (benign atomic — see docs/BACKLOG.md).
CRON_PERSISTENCE = Helper(
    id="linux.persistence.cron",
    platform=Platform.LINUX,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1053.003",
    technique_name="Scheduled Task/Job: Cron",
    framework="atomic_red_team",
    framework_ref="ART/T1053.003-3 — Add script to /etc/cron.d folder",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="3"),  # /etc/cron.d test
    ),
    description="Drop a cron job in /etc/cron.d (persistence) via the audited ART "
                "test T1053.003-3. Cleanup removes the file (verified).",
    plants_artifact=True,
    cleanup_verify="if (Test-Path '/etc/cron.d/persistevil') { exit 0 } else { exit 1 }",
)


# AUDITED (human sign-off 2026-06-09, proven LIVE real-measured: initial=partial ->
# retest=seen closed=True; verify proven NON-VACANT on initial+retest; lab left clean).
# Drives the audited ART test T1136.001-1 (useradd); detection = log-match chaining on
# the Wazuh-native rule 5902 ("New user added"). RAMPART writes no attack code.
CREATE_ACCOUNT = Helper(
    id="linux.persistence.create_account",
    platform=Platform.LINUX,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1136.001",
    technique_name="Create Account: Local Account",
    framework="atomic_red_team",
    framework_ref="ART/T1136.001-1 — Create a user account on a Linux system",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="1"),  # Linux useradd test
    ),
    description="Create a local user (evil_user) via the audited ART test T1136.001-1 "
                "(useradd). Cleanup runs userdel; presence verified gone.",
    plants_artifact=True,
    cleanup_verify="if (Select-String -Quiet -Path /etc/passwd -Pattern '^evil_user:') "
                   "{ exit 0 } else { exit 1 }",
)


# AUDITED (human sign-off 2026-06-09, proven LIVE real-measured: initial=missed ->
# gap=NO_TELEMETRY -> telemetry provisioned (snoopy) -> retest=seen closed=True).
# NON-PLANTER (transient command execution): the planter machinery (verify-present /
# verify-clean) does NOT apply — "clean" = ART -Cleanup ran OK + the command exits.
# Detection is a process/command-line PATTERN, not FIM; on a default Wazuh the gap is
# TELEMETRY (no execve capture), not just a missing rule -> two-stage remediation.
# SCOPE (honest): the generated rule detects the base64-decode obfuscation IOC
# (`base64 -d`), NOT all unix-shell execution. Proven on SNOOPY telemetry; auditd is the
# recommended prod source, NOT proven here. Drives ART T1059.004-9 (base64 -> /bin/bash,
# benign `id`). No attack code.
UNIX_SHELL = Helper(
    id="linux.execution.unix_shell",
    platform=Platform.LINUX,
    attack_type=AttackType.EXECUTION,
    technique_id="T1059.004",
    technique_name="Command and Scripting Interpreter: Unix Shell",
    framework="atomic_red_team",
    framework_ref="ART/T1059.004-9 — Obfuscated command line scripts (base64 -d | /bin/bash, benign `id`)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="9"),  # base64->sh
    ),
    description="Execute a base64-obfuscated benign command via the audited ART test "
                "T1059.004-9 (echo <b64> | base64 -d | /bin/bash -> runs `id`). "
                "Non-planter: transient, no artifact; ART cleanup handles any temp.",
    plants_artifact=False, ioc_hint="base64",
)


# ===== Breadth lot 2 — UNDER REVIEW (not audited) — 3 SOC-signal tactics ===== #
# All NON-PLANTER command-line IOCs (transient), detected via command-line telemetry
# (snoopy -> process_exec), all sudo-free + benign ART atomics. SCOPE is honest per
# helper (a specific IOC, NOT "the whole technique"). In build_review_registry ONLY.

# T1070.003 (Defense Evasion) — clears bash history. NON-PLANTER (deletes; nothing to
# verify-clean). IOC = `.bash_history` removal on the command line.
CLEAR_BASH_HISTORY = Helper(
    id="linux.defense_evasion.clear_bash_history",
    platform=Platform.LINUX, attack_type=AttackType.DEFENSE_EVASION,
    technique_id="T1070.003", technique_name="Indicator Removal: Clear Command History",
    framework="atomic_red_team",
    framework_ref="ART/T1070.003-1 — Clear Bash history (rm ~/.bash_history)",
    params=(ParamSpec("target_host", "host", required=True),
            ParamSpec("test_numbers", "str", required=False, default="1")),
    description="Clear bash history via the audited ART test T1070.003-1 (rm ~/.bash_history). "
                "Non-planter: transient command; no artifact to verify. SCOPE: detects the "
                "`.bash_history` removal IOC on the command line, not all log/history tampering.",
    plants_artifact=False, ioc_hint=".bash_history",
)

# T1548.001 (Privilege Escalation) — SUID-binary enumeration (recon). NON-PLANTER
# (read-only find). IOC = `find ... -perm -4000`.
SETUID_RECON = Helper(
    id="linux.privilege_escalation.setuid_recon",
    platform=Platform.LINUX, attack_type=AttackType.PRIVILEGE_ESCALATION,
    technique_id="T1548.001", technique_name="Abuse Elevation Control Mechanism: Setuid and Setgid",
    framework="atomic_red_team",
    framework_ref="ART/T1548.001-9 — Setuid recon (find /usr/bin -perm -4000)",
    params=(ParamSpec("target_host", "host", required=True),
            ParamSpec("test_numbers", "str", required=False, default="9")),
    description="Enumerate SUID binaries via the audited ART test T1548.001-9 "
                "(find /usr/bin -perm -4000). Non-planter: read-only recon. SCOPE: detects "
                "the SUID-enumeration IOC (`-perm -4000`), i.e. privesc RECON, not a SUID-set/abuse.",
    plants_artifact=False, ioc_hint="-perm",
)

# T1003.008 (Credential Access) — reads /etc/passwd. PLANTER: the atomic writes a temp
# output file (/tmp/T1003.008.txt) that ART cleanup removes -> verify it is gone.
# IOC = `cat /etc/passwd` on the command line.
ETC_PASSWD_ACCESS = Helper(
    id="linux.credential_access.etc_passwd_access",
    platform=Platform.LINUX, attack_type=AttackType.CREDENTIAL_ACCESS,
    technique_id="T1003.008", technique_name="OS Credential Dumping: /etc/passwd and /etc/shadow",
    framework="atomic_red_team",
    framework_ref="ART/T1003.008-3 — Access /etc/passwd (cat, sudo-free)",
    params=(ParamSpec("target_host", "host", required=True),
            ParamSpec("test_numbers", "str", required=False, default="3")),
    description="Read /etc/passwd via the audited ART test T1003.008-3 (cat /etc/passwd). "
                "Planter: writes /tmp/T1003.008.txt (ART cleanup removes it; verified gone). "
                "SCOPE: detects the `cat /etc/passwd` enumeration IOC — the passwd-read HALF of "
                "T1003.008, NOT the /etc/shadow hash dump (that atomic needs sudo, absent in lab).",
    plants_artifact=True, ioc_hint="/etc/passwd",
    cleanup_verify="if (Test-Path '/tmp/T1003.008.txt') { exit 0 } else { exit 1 }",
)


# AWS eventNames PROMOTED to build_default_registry (2026-06-15 audit): FP-low defense-evasion +
# strong recon + FP-aware persistence/priv-esc. AttachUserPolicy stays review (privileged-narrow
# pending); PutUserPolicy/AddUserToGroup stay review (no clean generic narrow); ListGroups/
# DescribeInstances stay review (→ AWS recon-burst correlation, not standalone).
_AWS_PROMOTED_EVENTS = {"StopLogging", "UpdateTrail", "GetAccountAuthorizationDetails",
                        "CreateUser", "CreateLoginProfile", "CreatePolicyVersion",
                        # 2026-06-15 #2 — SCOPED to the privileged variant, proven LIVE:
                        "PutUserPolicy"}


def build_default_registry() -> HelperRegistry:
    """AUDITED helpers — the product anti-hallucination anchor. The Linux baseline
    (T1110.001, T1053.003, T1136.001, T1059.004) PLUS the AD/Windows + Linux helpers PROMOTED
    after INDIVIDUAL human audit (2026-06-14): high-value, low-FP, each proven LIVE closed=True
    real-measured. Promotion is config-of-registry only (branch); deploying any generated rule
    to a real SIEM still happens solely through the validation loop into WAZUH_RULES_FILENAME."""
    from .windows_ad import (AD_ACCOUNT_MANIPULATION, AD_CREATE_DOMAIN_ACCOUNT,
                             AD_SERVICE_INSTALL, AD_PASSWORD_SPRAY, AD_REGSVR32_PROXY,
                             AD_KERBEROAST, AD_CREDS_IN_FILES, AD_SCHEDULED_TASK,
                             AD_REGISTRY_RUNKEY, AD_WMI_EXEC)
    reg = HelperRegistry()
    reg.register(SSH_PASSWORD_GUESSING)
    reg.register(CRON_PERSISTENCE)   # audited 2026-06-09
    reg.register(CREATE_ACCOUNT)     # audited 2026-06-09 (proven LIVE closed=True)
    reg.register(UNIX_SHELL)         # audited 2026-06-09 (proven LIVE closed=True, snoopy)
    # --- PROMOTED 2026-06-14 after individual human audit (each proven LIVE closed=True) --- #
    reg.register(AD_ACCOUNT_MANIPULATION)   # T1098    — log-match 4728 (Domain Admins); fixes stock mis-attribution
    reg.register(AD_CREATE_DOMAIN_ACCOUNT)  # T1136.002 — log-match 4720
    reg.register(AD_SERVICE_INSTALL)        # T1543.003 — log-match 7045
    reg.register(AD_PASSWORD_SPRAY)         # T1110.003 — correlation 4625 burst (grounded)
    reg.register(AD_REGSVR32_PROXY)         # T1218.010 — process_exec regsvr32 /u /i (squiblydoo)
    reg.register(AD_KERBEROAST)             # T1558.003 — log-match 4769 RC4 (caveat RC4-only; AES = follow-up)
    reg.register(AD_CREDS_IN_FILES)         # T1552.001 — process_exec findstr /si pass
    reg.register(AD_SCHEDULED_TASK)         # T1053.005 — process_exec schtasks /create (FP-aware per SOC baseline)
    reg.register(AD_REGISTRY_RUNKEY)        # T1547.001 — process_exec reg add …\Run… (scoped persistence; 2026-06-14 #1)
    reg.register(AD_WMI_EXEC)               # T1047 — log-match 4688 WmiPrvSE -> interpreter child (scoped; 2026-06-14 #2)
    reg.register(CLEAR_BASH_HISTORY)        # T1070.003 — process_exec rm ~/.bash_history (Linux)
    # --- AWS PROMOTED 2026-06-15 after individual human audit (each proven LIVE closed=True) --- #
    from .aws import AWS_CREATE_ACCESS_KEY, AWS_ATTACH_USER_POLICY, AWS_BATCH_HELPERS
    reg.register(AWS_CREATE_ACCESS_KEY)     # T1098.001 — CloudTrail CreateAccessKey (persistence, FP-aware)
    reg.register(AWS_ATTACH_USER_POLICY)    # T1098 — SCOPED to admin policyArn (privileged), proven LIVE 2026-06-15 #2
    for _h in AWS_BATCH_HELPERS:            # FP-low + FP-aware + SCOPED PutUserPolicy (privileged inline doc)
        if _h.ioc_hint in _AWS_PROMOTED_EVENTS:
            reg.register(_h)
    return reg


def build_review_registry() -> HelperRegistry:
    """Default (incl. the 2026-06-14 promotions) + helpers STILL UNDER REVIEW. Used for the gated
    live proof. Under-review here = not promoted: either scope-or-drop pending (T1112 reg add,
    T1047 WMI — too generic standalone), recon kept as coverage-proof but drop-as-standalone
    (the 9 recon → a correlated 'recon burst' rule is the real follow-up), coverage-confirmed
    (T1140, T1518.001 — SIEM already detects; nothing to promote), or CONTROLLED-only (T1558.004
    AS-REP, T1003.006 DCSync — never autonomous)."""
    from .windows_ad import (AD_ACCOUNT_DISCOVERY, AD_ASREP_ROAST, AD_DCSYNC,
                             AD_RUNDLL32_PROXY, AD_CERTUTIL_DECODE, AD_MODIFY_REGISTRY,
                             AD_SECURITY_SW_DISCOVERY, AD_PASSWORD_POLICY_DISCOVERY,
                             AD_RECON_HELPERS)
    reg = build_default_registry()
    reg.register(SETUID_RECON)         # T1548.001 — review (low-sev recon, not standalone)
    reg.register(ETC_PASSWD_ACCESS)    # T1003.008 — review (weakest; do not promote / scope first)
    reg.register(AD_ACCOUNT_DISCOVERY) # T1087.002 — review (recon: drop-standalone, coverage-proof)
    reg.register(AD_RUNDLL32_PROXY)    # T1218.011 — review (marginal: narrow to pcwutl variant)
    reg.register(AD_CERTUTIL_DECODE)   # T1140 — review (coverage-confirmed: stock 92018, no rule to promote)
    reg.register(AD_MODIFY_REGISTRY)   # T1112 — review: generic reg add unpromoted (the 'drop' side; superseded by promoted T1547.001)
    reg.register(AD_SECURITY_SW_DISCOVERY)  # T1518.001 — review (coverage-confirmed: stock 92077)
    reg.register(AD_PASSWORD_POLICY_DISCOVERY)  # T1201 — review (recon: drop-standalone, coverage-proof)
    reg.register(AD_ASREP_ROAST)       # T1558.004 — review CONTROLLED only (Rubeus tooling)
    reg.register(AD_DCSYNC)            # T1003.006 — review CONTROLLED only (dumps real hashes)
    for _h in AD_RECON_HELPERS:        # 9 recon — drop-standalone; kept as coverage-proof (correlated-burst follow-up)
        reg.register(_h)
    from .aws import AWS_BATCH_HELPERS
    for _h in AWS_BATCH_HELPERS:          # AWS still under review (rest are promoted via default)
        if _h.ioc_hint not in _AWS_PROMOTED_EVENTS:   # AddUserToGroup (no clean narrow) +
            reg.register(_h)                           # ListGroups/DescribeInstances (→ recon-burst)
    return reg
