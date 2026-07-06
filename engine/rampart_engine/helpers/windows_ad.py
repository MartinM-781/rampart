"""Windows / Active Directory helpers — AD breadth (2026-06-10).

Clean-room reconstruction: each helper wraps an ESTABLISHED Atomic Red Team test
reference and RAMPART orchestrates the framework (Invoke-AtomicTest over WinRM on
the DC) — it never implements the attack itself. The detection telemetry is the
Windows Security event log (Event ID 4688, ``win.eventdata.commandLine``) already
ingested by Wazuh, so the process_exec grounding fix applies as-is, with
Windows-shaped salience and ``telemetry_source = "windows_eventchannel"``.

UNDER REVIEW (not audited) — registered in ``build_review_registry`` only, proven
LIVE on the DC behind the human checkpoint, never the product default.
"""
from __future__ import annotations

from ..core.models import AttackType, Platform
from .registry import Helper, ParamSpec

# T1087.002 (Discovery) — domain account/group enumeration. NON-PLANTER (read-only
# recon: `net user /domain`, `net group /domain`). The command line is captured by the
# DC's 4688 process-creation auditing (already flowing to Wazuh). IOC = the `net … /domain`
# enumeration on the command line; grounded deterministically from the OBSERVED 4688 line.
AD_ACCOUNT_DISCOVERY = Helper(
    id="windows.discovery.ad_account_discovery",
    platform=Platform.WINDOWS,
    attack_type=AttackType.DISCOVERY,
    technique_id="T1087.002",
    technique_name="Account Discovery: Domain Account",
    framework="atomic_red_team",
    framework_ref="ART/T1087.002-1 — Enumerate all accounts (Domain) (net user /domain; net group /domain)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="1"),  # 'Enumerate all accounts (Domain)'
    ),
    description="Enumerate domain accounts/groups via the established ART test T1087.002-1 "
                "(net user /domain; net group /domain) on the DC. Non-planter: read-only "
                "recon, no artifact (ART cleanup handles any temp). SCOPE (honest): detects "
                "the `net … /domain` enumeration IOC on the 4688 command line — domain account "
                "RECON, NOT all of T1087 (LDAP/PowerView/ADSI enumeration paths are out of scope "
                "for this helper). Proven on the Windows event-log command-line source (4688).",
    plants_artifact=False, ioc_hint="/domain",
)


# T1136.002 (Persistence) — domain account CREATION. PLANTER: the atomic creates a real
# domain user (T1136.002_Admin) via New-ADUser; ART cleanup deletes it (net user /del),
# verified gone. Detection = log-match on the NATIVE Windows Event 4720 ("user account
# created", Wazuh rule 60109) — the Windows analog of the audited Linux T1136.001 helper
# (useradd -> 5902). Proves the Windows log-match shape (native Event-ID), distinct from
# the T1087.002 process_exec/command-line shape. Clean-room: ART/established, no SiemV2.
AD_CREATE_DOMAIN_ACCOUNT = Helper(
    id="windows.persistence.create_domain_account",
    platform=Platform.WINDOWS,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1136.002",
    technique_name="Create Account: Domain Account",
    framework="atomic_red_team",
    framework_ref="ART/T1136.002-3 — Create a new Domain Account using PowerShell (New-ADUser)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="3"),  # New-ADUser test
    ),
    description="Create a domain user (T1136.002_Admin) on the DC via the established ART "
                "test T1136.002-3 (New-ADUser). Planter: ART cleanup deletes the user "
                "(net user /del); presence verified gone. Detection = native Windows "
                "log-match on Event 4720 (account created, Wazuh rule 60109) — the Windows "
                "counterpart of the audited Linux T1136.001. SCOPE (honest): detects the "
                "domain-account-CREATION event, not account modification/group changes (T1098).",
    plants_artifact=True,
    cleanup_verify="if (Get-ADUser -Filter \"SamAccountName -eq 'T1136.002_Admin'\" "
                   "-ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }",
)


# T1098 (Persistence/PrivEsc) — ACCOUNT MANIPULATION: add a domain account to a privileged
# group (Domain Admins). PLANTER: the atomic creates a disabled domain user (atr--<rand>)
# and adds it to the group; ART cleanup removes the user (and thus the membership), verified
# gone. Detection = native Windows log-match on Event 4728 "member added to a security-enabled
# global group" (Wazuh rule 60159 "Domain Admins Group Changed") — a top-signal AD detection.
# The privileged group name is LOCALE/deployment-specific (FR DC: "Admins du domaine") and is
# supplied via config (LAB_AD_PRIV_GROUP), never hardcoded. Clean-room: ART/established.
AD_ACCOUNT_MANIPULATION = Helper(
    id="windows.persistence.account_manipulation",
    platform=Platform.WINDOWS,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1098",
    technique_name="Account Manipulation",
    framework="atomic_red_team",
    framework_ref="ART/T1098-2 — Domain Account and Group Manipulate (add to privileged group)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="2"),
    ),
    description="Add a domain account to a privileged group (Domain Admins) via the "
                "established ART test T1098-2 (New-ADUser disabled + Add-ADGroupMember). "
                "Planter: ART cleanup deletes the atr--* user (and its membership); verified "
                "gone. Detection = native Windows log-match on Event 4728 (member added to "
                "Domain Admins, Wazuh rule 60159). SCOPE (honest): detects the privileged-group "
                "membership-add signal, not all account manipulation (password reset / attribute "
                "changes are out of scope for this helper). Priv-group name via config (no hardcode).",
    plants_artifact=True,
    cleanup_verify="if (Get-ADUser -LDAPFilter \"(&(samaccountname=atr--*)(givenName=Test))\" "
                   "-ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }",
)


# T1140 (Defense Evasion) — DEOBFUSCATE/DECODE via certutil. `certutil -decode` is the classic
# Windows deobfuscation LOLBin (the analog of the audited Linux base64-decode T1059.004): attackers
# stage a base64-encoded payload then decode it on-host to evade content inspection. NON-PLANTER
# (transient command; ART -Cleanup removes the temp files it wrote, like the Linux base64 helper).
# Detection = process_exec on the 4688 command line `certutil -decode` (grounded). ioc_hint targets
# -decode so grounding keys on the decode (not the -encode setup). Safe: local decode, no network.
AD_CERTUTIL_DECODE = Helper(
    id="windows.defense_evasion.certutil_decode",
    platform=Platform.WINDOWS,
    attack_type=AttackType.DEFENSE_EVASION,
    technique_id="T1140",
    technique_name="Deobfuscate/Decode Files or Information",
    framework="atomic_red_team",
    framework_ref="ART/T1140-1 — Deobfuscate/Decode with certutil (-encode then -decode)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="1"),
    ),
    description="Decode a base64 payload on-host via the established ART test T1140-1 "
                "(certutil -decode). Non-planter: transient; ART cleanup removes the temp files. "
                "Detection = process_exec on the 4688 command line `certutil -decode` (grounded on "
                "the observed command; ioc_hint=-decode keys on the decode, not the -encode setup). "
                "SCOPE (honest): detects the `certutil -decode` deobfuscation LOLBin, not all "
                "deobfuscation. Windows analog of the audited Linux base64-decode (T1059.004).",
    plants_artifact=False, ioc_hint="-decode",
)


# T1552.001 (Credential Access) — UNSECURED CREDENTIALS: CREDENTIALS IN FILES. Attackers hunt
# for plaintext secrets left in files (configs, docs) with the built-in findstr LOLBin. NON-PLANTER
# and READ-ONLY: it only SEARCHES file contents for the string "pass" and prints matching lines —
# it OBTAINS no credential, writes nothing, exfiltrates nothing (output stays local, captured by
# RAMPART). Detection = process_exec on the 4688 command line `findstr /si pass` (grounded on the
# OBSERVED command; generalises over the file globs). ioc_hint=`findstr` keys on the search tool.
AD_CREDS_IN_FILES = Helper(
    id="windows.credential_access.creds_in_files",
    platform=Platform.WINDOWS,
    attack_type=AttackType.CREDENTIAL_ACCESS,
    technique_id="T1552.001",
    technique_name="Unsecured Credentials: Credentials In Files",
    framework="atomic_red_team",
    framework_ref="ART/T1552.001-4 — Extracting passwords with findstr (findstr /si pass *.xml *.doc …)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="4"),  # findstr (windows)
    ),
    description="Hunt for plaintext credentials in files via the established ART test T1552.001-4 "
                "(findstr /si pass *.xml *.doc *.txt *.xls). NON-PLANTER + READ-ONLY: only searches "
                "file contents for 'pass' — obtains no credential, writes nothing, exfiltrates "
                "nothing (output stays local). Detection = process_exec on the 4688 command line "
                "`findstr /si pass` (grounded on the observed command; ioc_hint=findstr keys on the "
                "search tool, generalises over the file globs). SCOPE (honest): detects the "
                "`findstr /si pass` credential-hunting search IOC, not all credential discovery "
                "(PowerShell Select-String / Get-Content scans don't spawn findstr.exe).",
    plants_artifact=False, ioc_hint="findstr",
)


# T1201 (Discovery) — PASSWORD POLICY DISCOVERY. Attackers read the domain password policy
# (lockout threshold, min length, lockout window) to PLAN a brute-force/spray that stays under
# lockout — the recon step that PRECEDES T1110.003 in the kill chain. NON-PLANTER + READ-ONLY
# (`net accounts /domain` prints the policy; obtains/changes nothing). Detection = process_exec
# on the 4688 command line `net accounts /domain` (grounded; distinct from the other net-family
# IOCs by its verb `accounts`). ioc_hint=`accounts` keys on the policy-enumeration verb.
AD_PASSWORD_POLICY_DISCOVERY = Helper(
    id="windows.discovery.password_policy_discovery",
    platform=Platform.WINDOWS,
    attack_type=AttackType.DISCOVERY,
    technique_id="T1201",
    technique_name="Password Policy Discovery",
    framework="atomic_red_team",
    framework_ref="ART/T1201-7 — Examine domain password policy - Windows (net accounts /domain)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="7"),  # domain policy (net accounts /domain)
    ),
    description="Read the domain password policy via the established ART test T1201-7 "
                "(net accounts /domain). NON-PLANTER + READ-ONLY: prints lockout/length policy, "
                "obtains/changes nothing. Detection = process_exec on the 4688 command line "
                "`net accounts /domain` (grounded on the observed command; distinct from the other "
                "net-family recon IOCs by the `accounts` verb). SCOPE (honest): detects the "
                "`net accounts` password-policy-enumeration IOC (the recon that precedes spraying, "
                "T1110.003), not all policy discovery (LDAP/PowerShell Get-ADDefaultDomainPasswordPolicy "
                "don't spawn net.exe).",
    plants_artifact=False, ioc_hint="accounts",
)


# T1218.010 (Defense Evasion) — SIGNED BINARY PROXY EXECUTION (regsvr32 LOLBin / "squiblydoo").
# `regsvr32 /s /u /i:<scriptlet> scrobj.dll` proxies code execution through a signed Microsoft
# binary, bypassing app-allowlisting/EDR. Sibling of the rundll32 proxy (T1218.011) but a DISTINCT
# binary + technique. NON-PLANTER (transient). Detection = process_exec on the 4688 command line,
# grounded → `regsvr32 … /u … /i` (the scriptlet-proxy signature; generalises over the scriptlet
# path/source). SAFE TRIGGER: the proof points /i at a NON-EXISTENT scriptlet file, so regsvr32
# emits the command-line IOC (logged at process start) but runs NO payload — no calc, no network,
# no residue (vs the stock ART scriptlet that pops calc). ioc_hint=`regsvr32` keys on the LOLBin.
AD_REGSVR32_PROXY = Helper(
    id="windows.defense_evasion.regsvr32_proxy",
    platform=Platform.WINDOWS,
    attack_type=AttackType.DEFENSE_EVASION,
    technique_id="T1218.010",
    technique_name="System Binary Proxy Execution: Regsvr32",
    framework="atomic_red_team",
    framework_ref="ART/T1218.010-1 — Regsvr32 local COM scriptlet execution (regsvr32 /s /u /i:<sct> scrobj.dll)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="1"),
    ),
    description="Proxy execution through regsvr32.exe (signed Microsoft binary) via the established "
                "ART test T1218.010-1 (regsvr32 /s /u /i:<scriptlet> scrobj.dll — 'squiblydoo'). "
                "NON-PLANTER + SAFE: the /i scriptlet path is pointed at a NON-EXISTENT file so "
                "regsvr32 emits the command-line IOC but runs NO payload (no calc, no network, no "
                "residue). Detection = process_exec on the 4688 command line, grounded on the "
                "observed `regsvr32 … /u … /i` scriptlet-proxy signature (generalises over the "
                "scriptlet path). SCOPE (honest): detects this regsvr32 scriptlet-proxy LOLBin "
                "invocation, not every regsvr32 usage (legit DLL registration) nor other proxy binaries.",
    plants_artifact=False, ioc_hint="regsvr32",
)


# T1547.001 (Persistence) — REGISTRY RUN-KEY persistence. The SCOPED answer to the generic
# T1112 'reg add' (which fired on ANY registry write = FP-prone): a `reg add` to an AUTOSTART
# key (Run/RunOnce/...) is rarely benign and is a top persistence IOC. The grounding now keys on
# the autostart-key segment (process_grounding._persist_key), so the rule matches `reg add …\Run…`
# and NOT a benign HideFileExt write. PLANTER: ART writes a THROWAWAY value ("Atomic Red Team")
# to HKCU\…\Run (not a pre-existing entry); cleanup `reg delete`s it (verify non-vacant/fail-closed).
# The /D payload is overridden to a benign value (never executes during the test; deleted before
# any logon). Distinct from generic T1112 (kept under review, unpromoted = the 'drop' side).
AD_REGISTRY_RUNKEY = Helper(
    id="windows.persistence.registry_run_key",
    platform=Platform.WINDOWS,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1547.001",
    technique_name="Boot or Logon Autostart Execution: Registry Run Keys",
    framework="atomic_red_team",
    framework_ref="ART/T1547.001-1 — Reg Key Run (reg add HKCU\\…\\CurrentVersion\\Run /v 'Atomic Red Team')",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="1"),  # Reg Key Run (HKCU)
    ),
    description="Establish Run-key persistence via the established ART test T1547.001-1 "
                "(reg add HKCU\\…\\CurrentVersion\\Run /v 'Atomic Red Team'). PLANTER: a throwaway "
                "value (not a pre-existing entry); ART cleanup `reg delete`s it (verified gone). The "
                "/D payload is overridden to a benign value and never executes during the test. "
                "Detection = process_exec on the 4688 command line, GROUNDED + SCOPED to the "
                "autostart key (`reg add …\\Run…`) — precise persistence, NOT every reg add. SCOPE "
                "(honest): detects reg-based writes to an autostart/Run key, not all registry "
                "modification (T1112 generic) nor non-reg.exe persistence (PowerShell Set-ItemProperty).",
    plants_artifact=True, ioc_hint="add",
    cleanup_verify="if (Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\"
                   "CurrentVersion\\Run' -Name 'Atomic Red Team' -ErrorAction SilentlyContinue) "
                   "{ exit 0 } else { exit 1 }",
)


# T1518.001 (Discovery) — SECURITY SOFTWARE DISCOVERY. Before evading defenses, attackers
# enumerate what's watching (AV/EDR/firewall). NON-PLANTER + READ-ONLY (a WMI query; obtains
# nothing, writes nothing). Detection = process_exec on the 4688 command line `wmic /namespace …
# path …` (grounded on the OBSERVED command; the SecurityCenter2 namespace VALUE is dropped by
# the grounder so the rule generalises — config over code). ioc_hint=`wmic` keys on the query
# tool. The 4688 is logged at process start regardless of whether the namespace resolves.
AD_SECURITY_SW_DISCOVERY = Helper(
    id="windows.discovery.security_software_discovery",
    platform=Platform.WINDOWS,
    attack_type=AttackType.DISCOVERY,
    technique_id="T1518.001",
    technique_name="Software Discovery: Security Software Discovery",
    framework="atomic_red_team",
    framework_ref="ART/T1518.001-7 — AV Discovery via WMI (wmic /Namespace:\\root\\SecurityCenter2 Path AntiVirusProduct Get displayName)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="7"),  # AV discovery via WMI
    ),
    description="Enumerate installed security software via the established ART test T1518.001-7 "
                "(wmic /Namespace:\\root\\SecurityCenter2 Path AntiVirusProduct Get displayName). "
                "NON-PLANTER + READ-ONLY: a WMI query — obtains no data of value, writes nothing, "
                "exfiltrates nothing. Detection = process_exec on the 4688 command line `wmic "
                "/namespace … path` (grounded on the observed command; the namespace VALUE is "
                "dropped so the rule generalises — config over code). SCOPE (honest): detects the "
                "`wmic` WMI-namespace-path query IOC (the defense-recon step), not all security-"
                "software discovery (Get-CimInstance / sc query / tasklist paths don't spawn wmic.exe).",
    plants_artifact=False, ioc_hint="wmic",
)


# T1112 (Defense Evasion) — MODIFY REGISTRY. Writing to the registry via reg.exe is a core
# defense-evasion / persistence primitive (attackers tamper with keys to hide, persist, or
# weaken controls). PLANTER: the atomic writes a BENIGN throwaway value (HideFileExt under
# HKCU — a UI preference, non-elevated, no security control touched); ART cleanup `reg delete`s
# it, verify non-vacant + fail-closed. Detection = process_exec on the 4688 command line `reg
# add … /d` (grounded on the OBSERVED command, generalises over the key/value — "the pattern,
# not the test value"). ioc_hint=`add` keys the grounding on the WRITE (reg add), not the
# cleanup `reg delete`. Safe: a reversible HKCU preference, no creds, no tooling.
AD_MODIFY_REGISTRY = Helper(
    id="windows.defense_evasion.modify_registry",
    platform=Platform.WINDOWS,
    attack_type=AttackType.DEFENSE_EVASION,
    technique_id="T1112",
    technique_name="Modify Registry",
    framework="atomic_red_team",
    framework_ref="ART/T1112-1 — Modify Registry of Current User Profile - cmd (reg add HKCU)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="1"),  # benign HKCU reg add
    ),
    description="Write a benign throwaway value to the registry via the established ART test "
                "T1112-1 (reg add HKCU\\…\\Explorer\\Advanced /v HideFileExt — a reversible UI "
                "preference, non-elevated, no security control touched). PLANTER: ART cleanup "
                "`reg delete`s the value; presence verified gone. Detection = process_exec on "
                "the 4688 command line `reg add … /d` (grounded on the OBSERVED command; "
                "ioc_hint=add keys on the write, not the cleanup delete). SCOPE (honest): "
                "detects the `reg add` registry-WRITE IOC, not all registry modification "
                "(PowerShell Set-ItemProperty / direct API writes don't spawn reg.exe).",
    plants_artifact=True, ioc_hint="add",
    cleanup_verify="if (Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\"
                   "CurrentVersion\\Explorer\\Advanced' -Name 'HideFileExt' "
                   "-ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }",
)


# T1218.011 (Defense Evasion) — SIGNED BINARY PROXY EXECUTION (rundll32 LOLBin). Running code
# through the signed Microsoft binary rundll32.exe proxies execution past app-allowlisting/EDR.
# NON-PLANTER (transient: rundll32 invokes a DLL export, then exits). Detection = process_exec
# on the 4688 command line `rundll32 <dll>,<function>` (grounded; the proof launches whoami.exe
# so nothing lingers — the launched app is incidental, the rundll32 LOLBin invocation is the IOC).
# Safe trigger: a benign instant-exit app, no creds, no download, no offensive tooling.
AD_RUNDLL32_PROXY = Helper(
    id="windows.defense_evasion.rundll32_proxy",
    platform=Platform.WINDOWS,
    attack_type=AttackType.DEFENSE_EVASION,
    technique_id="T1218.011",
    technique_name="System Binary Proxy Execution: Rundll32",
    framework="atomic_red_team",
    framework_ref="ART/T1218.011-9 — Launch an executable using Rundll32 and pcwutl.dll",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="9"),
    ),
    description="Proxy execution through rundll32.exe (signed Microsoft binary) via the "
                "established ART test T1218.011-9 (rundll32 pcwutl.dll,LaunchApplication). "
                "Non-planter: transient; the proof launches whoami.exe (instant exit, no "
                "residue). Detection = process_exec on the 4688 command line, grounded on the "
                "observed `rundll32 pcwutl.dll,LaunchApplication` (generalises over the launched "
                "app). SCOPE (honest): detects this rundll32 LOLBin invocation, not every "
                "rundll32 usage (many are legitimate) nor other signed-proxy binaries.",
    plants_artifact=False, ioc_hint="pcwutl",
)


# T1053.005 (Persistence) — SCHEDULED TASK. A scheduled task is a top-tier persistence/
# lateral-movement IOC. PLANTER: the atomic creates a benign task ('spawn', runs cmd.exe ONCE
# at a time we never reach — deleted first); ART cleanup deletes it, verify non-vacant +
# fail-closed. Detection = process_exec on the 4688 command line `schtasks /create` (grounded;
# the authoritative 4698 "task created" event is audit-subcategory-gated and OFF here, whereas
# 4688 command-line auditing is reliably ON — honest, robust choice). ioc_hint targets /Create
# so the grounding keys on the creation, not the cleanup /Delete. Safe trigger: a no-op task.
AD_SCHEDULED_TASK = Helper(
    id="windows.persistence.scheduled_task",
    platform=Platform.WINDOWS,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1053.005",
    technique_name="Scheduled Task/Job: Scheduled Task",
    framework="atomic_red_team",
    framework_ref="ART/T1053.005-2 — Scheduled task Local (schtasks /create)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="2"),
    ),
    description="Create a benign scheduled task ('spawn') via the established ART test "
                "T1053.005-2 (schtasks /create). PLANTER: ART cleanup deletes the task; presence "
                "verified gone. Detection = process_exec on the 4688 command line `schtasks "
                "/create` (grounded on the OBSERVED command; the authoritative 4698 event is "
                "audit-gated/off here, 4688 is reliably on). SCOPE (honest): detects the "
                "`schtasks /create` persistence IOC, not all scheduled-task creation methods "
                "(e.g. PowerShell New-ScheduledTask, which doesn't spawn schtasks.exe).",
    plants_artifact=True, ioc_hint="/Create",
    cleanup_verify="if (Get-ScheduledTask -TaskName 'spawn' -ErrorAction SilentlyContinue) "
                   "{ exit 0 } else { exit 1 }",
)


# T1110.003 (Credential Access) — PASSWORD SPRAYING. One password tried against MANY accounts
# (breadth, low per-account count) to evade lockout. NON-PLANTER (failed logons, transient).
# Detection = CORRELATION: a burst of Event 4625 (logon failure, Wazuh rule 60122) from one
# source, threshold GROUNDED on the observed breadth (distinct target accounts). SAFE TRIGGER:
# a DEFINITELY-WRONG password (config AD_SPRAY_PASSWORD) -> only failures, no account compromised;
# 1 attempt per account stays under any lockout threshold (spray's whole point). Clean-room: ART.
AD_PASSWORD_SPRAY = Helper(
    id="windows.credential_access.password_spray",
    platform=Platform.WINDOWS,
    attack_type=AttackType.CREDENTIAL_ACCESS,
    technique_id="T1110.003",
    technique_name="Brute Force: Password Spraying",
    framework="atomic_red_team",
    framework_ref="ART/T1110.003-3 — Password spray AD users with a single password via LDAP",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="3"),
    ),
    description="Password-spray the domain with a single DEFINITELY-WRONG password (config "
                "AD_SPRAY_PASSWORD) via the established ART test T1110.003-3 (LDAP binds). "
                "Non-planter: only failed logons, no account compromised; 1 attempt per account "
                "stays under any lockout threshold (spray evades lockout by design). Detection = "
                "CORRELATION of Event 4625 (logon failure, rule 60122) from one source, threshold "
                "GROUNDED on the observed breadth (distinct target accounts). SCOPE (honest): "
                "detects the failed-auth BURST from one source (the spray/brute pattern); the "
                "wrong password + scope-guard keep it safe (lab lockout policy applies).",
    plants_artifact=False,
)


# T1543.003 (Persistence / Lateral Movement) — WINDOWS SERVICE INSTALL. A new service is the
# classic PsExec/remote-service lateral-movement & persistence IOC. PLANTER: the atomic creates
# a benign service (AtomicTestService_CMD, a no-op binPath that never has to run); ART cleanup
# stops AND deletes it, verified gone. Detection = native Windows log-match on Event 7045
# ("A service was installed", Wazuh rule 61138) — like T1136.002 (4720->60109). Safe trigger:
# no creds, no offensive tooling; the service does nothing. Clean-room: ART/established.
AD_SERVICE_INSTALL = Helper(
    id="windows.persistence.service_install",
    platform=Platform.WINDOWS,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1543.003",
    technique_name="Create or Modify System Process: Windows Service",
    framework="atomic_red_team",
    framework_ref="ART/T1543.003-2 — Service Installation CMD (sc.exe create)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="2"),
    ),
    description="Install a benign Windows service (AtomicTestService_CMD) via the established "
                "ART test T1543.003-2 (sc.exe create). PLANTER: ART cleanup stops + deletes the "
                "service; presence verified gone. Detection = native Windows log-match on Event "
                "7045 (service installed, Wazuh rule 61138). Safe trigger: a no-op service, no "
                "creds, no tooling. SCOPE (honest): detects the service-INSTALL event (PsExec/"
                "remote-service lateral-movement & persistence IOC), not every service abuse.",
    plants_artifact=True,
    cleanup_verify="if (Get-Service -Name 'AtomicTestService_CMD' -ErrorAction SilentlyContinue) "
                   "{ exit 0 } else { exit 1 }",
)


# T1047 (Execution / Lateral Movement) — WMI EXECUTION. Running a process via WMI is a classic
# remote-execution / lateral-movement technique (PsExec-less). NON-PLANTER (transient: spawns a
# benign process, ART cleanup kills it). Detection = field-narrowed Windows log-match on Event
# 4688 (process creation) where the parent is WmiPrvSE.exe — the WMI-provider signature, GROUNDED
# on the observed parent and GENERALISED to the basename so it matches ANY WMI-spawned child
# (not just the test's notepad). Safe trigger: a benign no-op process, no creds, no tooling.
AD_WMI_EXEC = Helper(
    id="windows.execution.wmi_exec",
    platform=Platform.WINDOWS,
    attack_type=AttackType.EXECUTION,
    technique_id="T1047",
    technique_name="Windows Management Instrumentation",
    framework="atomic_red_team",
    framework_ref="ART/T1047-5 — WMI Execute Local Process (wmic process call create)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="5"),
    ),
    description="Spawn a command interpreter via WMI (wmic process call create cmd.exe …) using "
                "the established ART test T1047-5. Non-planter: transient process, ART cleanup "
                "kills it. Detection = field-narrowed Windows log-match on Event 4688 SCOPED to "
                "parentProcessName=WmiPrvSE.exe AND a SUSPICIOUS interpreter child (cmd/powershell/"
                "script-host/LOLBin) — the lateral-movement signal — grounded on the observed event "
                "and refused on a benign child (no false close). SCOPE (honest): detects WMI "
                "spawning an interpreter/LOLBin (PsExec-less lateral movement), NOT all WMI activity "
                "(legit WMI management spawning other processes is intentionally out of scope).",
    plants_artifact=False,
)


# ===== AD discovery breadth — read-only recon, process_exec via 4688 command-line ===== #
# All reuse the proven T1087.002 machinery (Windows grounding + 4688 emit). NON-PLANTER
# (transient command, no artifact). Each detects a SPECIFIC recon IOC on the command line,
# NOT the whole discovery tactic (honest scope). Built from one table to stay DRY.
# Note (like T1087.002): `net` delegates to net1.exe, so the grounded rule may key on the
# net1 variant actually observed in 4688 — faithful to the executed command.
# (id_suffix, technique_id, technique_name, ART ref, test_no, ioc_hint, scope_note)
_AD_RECON = [
    ("account_discovery_local", "T1087.001", "Account Discovery: Local Account",
     "ART/T1087.001-8 — Enumerate all accounts (net user)", "8", "user",
     "the `net user` local-account enumeration IOC, not all account discovery"),
    ("remote_system_discovery", "T1018", "Remote System Discovery",
     "ART/T1018-1 — Remote System Discovery (net view /domain)", "1", "view",
     "the `net view /domain` host-enumeration IOC, not all remote-system discovery"),
    ("domain_trust_discovery", "T1482", "Domain Trust Discovery",
     "ART/T1482-2 — Domain Trust Discovery (nltest /domain_trusts)", "2", "domain_trusts",
     "the `nltest /domain_trusts` trust-enumeration IOC"),
    ("network_config_discovery", "T1016", "System Network Configuration Discovery",
     "ART/T1016-1 — System Network Configuration Discovery (ipconfig /all)", "1", "ipconfig",
     "the `ipconfig /all` network-config IOC, not all network discovery"),
    ("service_discovery", "T1007", "System Service Discovery",
     "ART/T1007-1 — System Service Discovery (tasklist /svc)", "1", "tasklist",
     "the `tasklist /svc` service-enumeration IOC"),
    ("network_connections_discovery", "T1049", "System Network Connections Discovery",
     "ART/T1049-1 — System Network Connections Discovery (netstat -ano)", "1", "netstat",
     "the `netstat -ano` connection-enumeration IOC"),
    ("permission_groups_discovery", "T1069.002", "Permission Groups Discovery: Domain Groups",
     "ART/T1069.002-1 — Permission Groups Discovery (net localgroup)", "1", "localgroup",
     "the `net localgroup` group-enumeration IOC, not all permission-group discovery"),
]

# T1558.003 (Credential Access) — KERBEROASTING. NON-PLANTER (transient: requests a Kerberos
# service ticket via native .NET, no Rubeus/mimikatz download -> AV-safe). Detection = native
# Windows log-match FIELD-NARROWED on Event 4769 (Kerberos service ticket requested) with RC4
# encryption (ticketEncryptionType 0x17) — the Event ID alone is noise (every TGS), the RC4
# downgrade is the kerberoastable signature. Clean-room: ART/established (T1558.003-4 .NET).
AD_KERBEROAST = Helper(
    id="windows.credential_access.kerberoasting",
    platform=Platform.WINDOWS,
    attack_type=AttackType.CREDENTIAL_ACCESS,
    technique_id="T1558.003",
    technique_name="Steal or Forge Kerberos Tickets: Kerberoasting",
    framework="atomic_red_team",
    framework_ref="ART/T1558.003-5 — Request All Tickets via PowerShell (native .NET, no tooling)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="5"),
    ),
    description="Request Kerberos service tickets for the domain's SPN accounts via the "
                "established ART test T1558.003-5 (native .NET KerberosRequestorSecurityToken — "
                "no Rubeus/mimikatz, AV-safe). Non-planter: transient ticket requests, no crack, "
                "no artifact. Detection = field-narrowed Windows log-match on Event 4769, "
                "GROUNDED on the OBSERVED roastable request — a TGS for a USER SPN account "
                "(excludes machine '$'/krbtgt) at the REAL observed encryption (svc-test is "
                "issued RC4 0x17 — the textbook kerberoastable signature). SCOPE (honest): "
                "detects the service-ticket request for a kerberoastable SPN account, not the "
                "offline crack. PROVEN LIVE closed=True (real-measured): triggered from a real "
                "Kerberos logon context — a scheduled task running AS the domain account (batch "
                "logon -> TGT, the production mechanism; NO CredSSP, no auth-control change).",
    plants_artifact=False,
)


# T1558.004 (Credential Access) — AS-REP ROASTING: request an AS-REP for an account that has
# Kerberos pre-authentication DISABLED (no creds needed -> offline crack). Detection =
# field-narrowed Windows log-match on Event 4768 (Kerberos TGT requested) with preAuthType 0
# (no pre-auth) — GROUNDED on the observed roastable account. SAFE TRIGGER (ticket request,
# RAMPART cracks nothing). LIVE-TRIGGER NOTE: needs a no-preauth account fixture + an AS-REQ
# from a context the WinRM/NTLM session doesn't cleanly provide (and clean native atomics are
# scarce) -> detection LOGIC + grounding unit-proven; live trigger deferred (controlled with human).
AD_ASREP_ROAST = Helper(
    id="windows.credential_access.asrep_roasting",
    platform=Platform.WINDOWS,
    attack_type=AttackType.CREDENTIAL_ACCESS,
    technique_id="T1558.004",
    technique_name="Steal or Forge Kerberos Tickets: AS-REP Roasting",
    framework="atomic_red_team",
    framework_ref="ART/T1558.004 — AS-REP request for a no-preauth account (safe: request only)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="1"),
    ),
    description="Request an AS-REP for an account with Kerberos pre-auth disabled "
                "(AS-REP roastable) via an established ART test. Non-planter: ticket request, "
                "no crack. Detection = field-narrowed Windows log-match on Event 4768 with "
                "preAuthType 0 (no pre-auth), GROUNDED on the observed roastable account. "
                "SCOPE (honest): detects the no-preauth AS-REP request signal. LIVE-TRIGGER "
                "deferred (controlled): the Kerberos LOGON CONTEXT is now solved (the scheduled-"
                "task runner mints a TGT), but every ART T1558.004 atomic needs offensive tooling "
                "(Rubeus / PowerView download = AV-flagged), so the trigger is left to a controlled "
                "session. Detection LOGIC + grounding (4768 preAuthType=0) are unit-proven.",
    plants_artifact=False,
)


# T1003.006 (Credential Access) — DCSYNC. Detection = field-narrowed Windows log-match on
# Event 4662 (operation on a directory object) referencing the DS-Replication-Get-Changes
# control-access right (GUID 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2) — 4662 alone is far too
# broad. LIVE PROOF DEFERRED THIS SESSION (safety): the ART atomics actually DUMP domain
# password hashes — T1003.006-1 needs mimikatz (AV-blocked + malware-class) and T1003.006-2
# (DSInternals Get-ADReplAccount) pulls ALL account hashes incl. krbtgt. The detection SHAPE
# (field-narrowed 4662) is identical to the LIVE-proven Kerberoasting shape. Built + under
# review; not promoted, not live-closed — honestly flagged.
AD_DCSYNC = Helper(
    id="windows.credential_access.dcsync",
    platform=Platform.WINDOWS,
    attack_type=AttackType.CREDENTIAL_ACCESS,
    technique_id="T1003.006",
    technique_name="OS Credential Dumping: DCSync",
    framework="atomic_red_team",
    framework_ref="ART/T1003.006-2 — DSInternals Get-ADReplAccount (replication-based hash pull)",
    params=(
        ParamSpec("target_host", "host", required=True),
        ParamSpec("test_numbers", "str", required=False, default="2"),
    ),
    description="DCSync (directory-replication hash pull) via the established ART test "
                "T1003.006-2 (DSInternals). Detection = field-narrowed Windows log-match on "
                "Event 4662 with the DS-Replication-Get-Changes control-access right. SCOPE: "
                "detects the replication-request signal. LIVE PROOF DEFERRED (safety): the "
                "atomic dumps real domain hashes; not run unattended this session — the "
                "field-narrowed shape is proven live via Kerberoasting (T1558.003).",
    plants_artifact=False,
)


AD_RECON_HELPERS = [
    Helper(
        id=f"windows.discovery.{suffix}",
        platform=Platform.WINDOWS, attack_type=AttackType.DISCOVERY,
        technique_id=tid, technique_name=name,
        framework="atomic_red_team", framework_ref=ref,
        params=(ParamSpec("target_host", "host", required=True),
                ParamSpec("test_numbers", "str", required=False, default=tn)),
        description=(f"Read-only AD/Windows recon via the established {ref}. Non-planter: "
                     f"transient command, no artifact. Detected via the 4688 process "
                     f"command-line (process_exec, grounded on the observed command). "
                     f"SCOPE (honest): detects {scope}."),
        plants_artifact=False, ioc_hint=hint,
    )
    for (suffix, tid, name, ref, tn, hint, scope) in _AD_RECON
]
