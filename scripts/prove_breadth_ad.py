"""Prove the AD (Windows) helper T1087.002 LIVE on the Domain Controller.

Same gated live-proof contract as scripts/prove_breadth.py, but Windows/AD:
  * attack  -> ART (Invoke-AtomicTest) on the DC over WinRM (no attack code of ours);
  * telemetry -> Windows Security event log (4688 command line), already ingested by
    the same Wazuh — so the process_exec grounding fix applies on the OBSERVED 4688
    command, with windows-shaped salience + telemetry_source=windows_eventchannel;
  * detection -> a generated Wazuh rule chaining on the native 4688 rule + commandLine.

Everything is config-driven (.env): WinRM host/creds (LAB_WINRM_*), the DC agent name
(LAB_DEFAULT_AGENT), and the DC's ART paths (AD_ART_*). The helper is in
build_review_registry ONLY — running this proves it LIVE behind the human checkpoint;
nothing is merged or marked audited.

    python scripts/prove_breadth_ad.py
"""
import os
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "engine"))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

from rampart_engine.catalog import TechniqueCatalog                       # noqa: E402
from rampart_engine.config import ArtConfig, RampartConfig, TargetConfig  # noqa: E402
from rampart_engine.core.models import DetectionRule, Scope, Tenant       # noqa: E402
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework  # noqa: E402
from rampart_engine.frameworks.winrm_runner import WinRmRunner, WinRmScheduledTaskRunner  # noqa: E402
from rampart_engine.grounding.schema import build_windows_security_schema  # noqa: E402
from rampart_engine.helpers.linux import build_review_registry            # noqa: E402
from rampart_engine.llm.cache import LlmCache                             # noqa: E402
from rampart_engine.llm.factory import build_provider                    # noqa: E402
from rampart_engine.loop.orchestrator import CampaignOrchestrator         # noqa: E402
from rampart_engine.report.defensibility import build_report, render_markdown, save_report  # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector                      # noqa: E402
from rampart_engine.telemetry.controller import WindowsEventChannelTelemetryController  # noqa: E402

# Each AD technique under review: the rule-under-test text fed to synthesis. Pick with
# RAMPART_PROVE_TECHNIQUE (default T1087.002).
_RULES = {
    "T1087.002": (
        "Detection: an attacker enumerates DOMAIN accounts and groups with the built-in "
        "`net` command (net user /domain; net group /domain) on a domain controller, to "
        "map principals for later attacks — Account Discovery: Domain Account "
        "(T1087.002). Key on the `net ... /domain` enumeration on the process command line."),
    "T1136.002": (
        "Detection: an attacker creates a new DOMAIN account on a domain controller "
        "(New-ADUser / net user /add /domain) to establish persistence in Active "
        "Directory — Create Account: Domain Account (T1136.002). Key on the Windows "
        "account-creation security event (Event ID 4720)."),
    "T1098": (
        "Detection: an attacker adds a domain account to the privileged Domain Admins "
        "group (Add-ADGroupMember) on a domain controller, to escalate and persist in "
        "Active Directory — Account Manipulation (T1098). Key on the Windows security "
        "event for a member added to the Domain Admins group (Event ID 4728)."),
    # AD discovery breadth — process_exec on the 4688 command line (Windows).
    "T1087.001": (
        "Detection: an attacker enumerates local/domain accounts with `net user` on a "
        "Windows host to map principals — Account Discovery: Local Account (T1087.001). "
        "Key on the `net user` command on the process command line (Event ID 4688)."),
    "T1018": (
        "Detection: an attacker enumerates other hosts with `net view /domain` on a "
        "Windows host — Remote System Discovery (T1018). Key on the `net view /domain` "
        "command on the process command line (Event ID 4688)."),
    "T1482": (
        "Detection: an attacker enumerates Active Directory domain trusts with "
        "`nltest /domain_trusts` on a domain controller — Domain Trust Discovery "
        "(T1482). Key on the `nltest /domain_trusts` command line (Event ID 4688)."),
    "T1016": (
        "Detection: an attacker enumerates the network configuration with `ipconfig /all` "
        "on a Windows host — System Network Configuration Discovery (T1016). Key on the "
        "`ipconfig /all` command on the process command line (Event ID 4688)."),
    "T1007": (
        "Detection: an attacker enumerates running services with `tasklist /svc` on a "
        "Windows host — System Service Discovery (T1007). Key on the `tasklist /svc` "
        "command on the process command line (Event ID 4688)."),
    "T1049": (
        "Detection: an attacker enumerates active network connections with `netstat -ano` "
        "on a Windows host — System Network Connections Discovery (T1049). Key on the "
        "`netstat -ano` command on the process command line (Event ID 4688)."),
    "T1069.002": (
        "Detection: an attacker enumerates local/domain groups with `net localgroup` on a "
        "Windows host — Permission Groups Discovery (T1069.002). Key on the `net localgroup` "
        "command on the process command line (Event ID 4688)."),
    "T1140": (
        "Detection: an attacker decodes a base64-encoded payload on a Windows host with the "
        "certutil LOLBin (certutil -decode) to evade content inspection — Deobfuscate/Decode "
        "Files or Information (T1140). The signal is the `certutil -decode` command on the "
        "process command line (Event ID 4688)."),
    "T1201": (
        "Detection: an attacker reads the domain password policy on a domain controller "
        "(net accounts /domain) to plan a brute-force/spray that stays under the lockout "
        "threshold — Password Policy Discovery (T1201). The signal is the `net accounts /domain` "
        "command on the process command line (Event ID 4688)."),
    "T1547.001": (
        "Detection: an attacker writes to a Windows autostart Run key on a domain controller "
        "(reg add HKCU\\…\\CurrentVersion\\Run) to persist across logons — Boot or Logon Autostart "
        "Execution: Registry Run Keys (T1547.001). The signal is a `reg add` to an autostart/Run "
        "key on the process command line (Event ID 4688) — NOT every reg add (scope to the Run key)."),
    "T1218.010": (
        "Detection: an attacker proxies execution through the signed Microsoft binary regsvr32.exe "
        "(regsvr32 /s /u /i:<scriptlet> scrobj.dll — 'squiblydoo') to bypass application "
        "allowlisting on a Windows host — System Binary Proxy Execution: Regsvr32 (T1218.010). The "
        "signal is the regsvr32 scriptlet-proxy invocation on the process command line (Event ID 4688)."),
    "T1518.001": (
        "Detection: an attacker enumerates installed security software (AV/EDR) on a Windows "
        "host by querying WMI with the wmic LOLBin (wmic /Namespace:\\root\\SecurityCenter2 Path "
        "AntiVirusProduct Get) to scope the defenses before evasion — Security Software Discovery "
        "(T1518.001). The signal is the `wmic` WMI-namespace query on the process command line "
        "(Event ID 4688)."),
    "T1552.001": (
        "Detection: an attacker hunts for plaintext credentials left in files on a Windows "
        "host with the findstr LOLBin (findstr /si pass *.xml *.doc …) — Unsecured Credentials: "
        "Credentials In Files (T1552.001). The signal is the `findstr /si pass` credential-search "
        "command on the process command line (Event ID 4688)."),
    "T1112": (
        "Detection: an attacker writes to the Windows registry with the reg.exe LOLBin "
        "(reg add) on a domain controller to evade defenses or persist — Modify Registry "
        "(T1112). The signal is the `reg add` registry-write command on the process command "
        "line (Event ID 4688)."),
    "T1218.011": (
        "Detection: an attacker proxies execution through the signed Microsoft binary "
        "rundll32.exe (rundll32 <dll>,<function>) to bypass application allowlisting on a "
        "Windows host — System Binary Proxy Execution: Rundll32 (T1218.011). The signal is the "
        "rundll32 LOLBin invocation on the process command line (Event ID 4688)."),
    "T1053.005": (
        "Detection: an attacker creates a scheduled task on a domain controller (schtasks "
        "/create) to persist or move laterally — Scheduled Task/Job: Scheduled Task "
        "(T1053.005). The signal is the `schtasks /create` command on the process command "
        "line (Event ID 4688)."),
    "T1110.003": (
        "Detection: an attacker password-sprays the Active Directory domain — a single password "
        "tried against many user accounts from one source — to find valid credentials while "
        "evading lockout — Brute Force: Password Spraying (T1110.003). The signal is a burst of "
        "Windows logon-failure events (Event ID 4625) from one source against many accounts."),
    "T1543.003": (
        "Detection: an attacker installs a new Windows service on a domain controller (sc.exe "
        "create / New-Service) to gain persistence or move laterally PsExec-style — Create or "
        "Modify System Process: Windows Service (T1543.003). The signal is the Windows "
        "service-installed event (Event ID 7045)."),
    "T1047": (
        "Detection: an attacker uses Windows Management Instrumentation to execute a process "
        "remotely (wmic process call create) on a domain controller — Windows Management "
        "Instrumentation (T1047). The signal is a process-creation event (Event ID 4688) whose "
        "parent process is the WMI provider host WmiPrvSE.exe."),
    "T1558.003": (
        "Detection: an attacker requests Kerberos service tickets with weak RC4 encryption "
        "to crack service-account passwords offline — Kerberoasting (T1558.003). The signal "
        "is the Windows Kerberos service-ticket-request event (Event ID 4769) with ticket "
        "encryption type 0x17 (RC4). Event 4769 alone is too noisy; key on the RC4 "
        "encryption type field that distinguishes the kerberoastable request."),
    "T1003.006": (
        "Detection: an attacker abuses directory replication (DCSync / DRSUAPI) to pull "
        "password hashes from the domain controller — OS Credential Dumping: DCSync "
        "(T1003.006). The signal is the Windows directory-service-access event (Event ID "
        "4662) referencing the DS-Replication-Get-Changes control-access right; key on that "
        "replication GUID, since 4662 alone is too broad."),
}
def _req(name: str) -> str:
    v = os.environ.get(name)
    if not v:
        print(f"[prove-ad] missing required env {name}", file=sys.stderr)
        sys.exit(2)
    return v


# Techniques that must run from a real Kerberos LOGON CONTEXT (a scheduled task running AS
# the domain account = batch logon -> TGT), because they request Kerberos tickets and the
# WinRM/NTLM network logon has no TGT. Production-realistic; weakens no auth control.
_KERBEROS_CONTEXT = {"T1558.003", "T1558.004"}


def _domain() -> str:
    """The AD domain, derived from the WinRM UPN (Administrateur@lab.local -> lab.local) or
    AD_DOMAIN. Config, not code."""
    return os.environ.get("AD_DOMAIN") or os.environ.get("LAB_WINRM_USER", "").split("@")[-1]


def _default_args(tech: str) -> dict:
    """Deployment-level atomic inputs (config-driven, trusted), technique-specific so we
    never pass an arg an atomic doesn't declare:
      T1136.002 -> a password meeting the target domain's policy (ART default is rejected);
      T1098     -> the LOCALE-specific privileged group name (FR DC: "Admins du domaine");
      T1558.003 -> the AD domain for the SPN enumeration (setspn -T <domain>)."""
    if tech == "T1136.002":
        return {"password": os.environ.get("AD_TEST_ACCOUNT_PASSWORD", "Rampart.Proof-2026-Xy9z")}
    if tech == "T1098":
        return {"group": os.environ.get("LAB_AD_PRIV_GROUP", "Domain Admins")}
    if tech == "T1558.003":
        return {"domain_name": _domain()}
    if tech == "T1218.011":
        return {"exe_to_launch": r"C:\Windows\System32\whoami.exe"}
    if tech == "T1047":
        # WMI must spawn an INTERPRETER child to exercise the SCOPED detection (WMI -> script
        # host = lateral movement). Single token (wmic mis-parses spaced args); cscript.exe is in
        # the suspicious set, exits on no-args, and the atomic's name-based cleanup (mass-kill) is
        # safe for it — unlike cmd/powershell which would kill the harness's own shell.
        return {"process_to_execute": os.environ.get("AD_WMI_CHILD", "cscript.exe")}
    if tech == "T1547.001":
        # Benign Run-key payload (never executes during the test; deleted before any logon).
        return {"command_to_execute": os.environ.get("AD_RUNKEY_PAYLOAD", r"C:\Windows\System32\cmd.exe")}
    if tech == "T1218.010":
        # Point the scriptlet at a NON-EXISTENT file: regsvr32 still emits the command-line
        # IOC (4688) but runs NO payload — no calc, no network, no residue (the stock ART
        # scriptlet pops calc). Config-driven; deployment-specific path, not in code.
        return {"filename": os.environ.get("AD_REGSVR32_NOPAYLOAD",
                                           r"C:\Windows\Temp\rampart_nopayload.sct")}
    if tech == "T1110.003":
        return {"password": os.environ.get("AD_SPRAY_PASSWORD", "RampartSpray-NotReal-2026"),
                "domain": _domain(), "auth": "NTLM"}
    return {}


def main():
    cfg = RampartConfig.from_env()
    agent = os.environ.get("LAB_DEFAULT_AGENT", "dc01-lab")   # DC's Wazuh agent name
    techniques = [t.strip() for t in os.environ.get(
        "RAMPART_PROVE_TECHNIQUES",
        os.environ.get("RAMPART_PROVE_TECHNIQUE", "T1087.002")).split(",") if t.strip()]

    schema = build_windows_security_schema()
    wz = WazuhConnector(cfg.wazuh(), schema, "tenant__DEMO")
    art_cfg = ArtConfig(invoke_cmd="", atomics_path=_req("AD_ART_ATOMICS_PATH"),
                        module_path=_req("AD_ART_MODULE_PATH"))
    runner = WinRmRunner(host=_req("LAB_WINRM_HOST"), user=_req("LAB_WINRM_USER"),
                         password=_req("LAB_WINRM_PASSWORD"))
    llm = build_provider(cfg, provider_name="mistral", cache=LlmCache())
    scope = Scope(tenant_id="tenant__DEMO", allowed_hosts=frozenset({agent}),
                  forbidden_actions=frozenset(cfg.scope().forbidden_actions),
                  max_attempts=cfg.scope().max_attempts,
                  window_seconds=cfg.scope().window_seconds, name="scope")
    tenant = Tenant("tenant__DEMO", "demo")
    wait = int(os.environ.get("RAMPART_PIPELINE_WAIT_SEC", "45"))
    telemetry = WindowsEventChannelTelemetryController(wz)
    catalog = TechniqueCatalog.load(cfg.technique_catalog_path())
    outdir = os.path.join(REPO, "eval", "out")
    os.makedirs(outdir, exist_ok=True)

    cards, summary = [], []
    for tech in techniques:
        rule_text = _RULES.get(tech, f"Detection rule for {tech}")
        rule = DetectionRule(id=f"{tech}__SAMPLE", siem="wazuh", raw=rule_text, technique_id=tech)
        # Framework rebuilt per technique so its config-driven input args match the atomic.
        # Kerberos-context techniques run via a scheduled task AS the domain account (batch
        # logon -> TGT) so their Kerberos ticket requests actually succeed; all others use
        # the plain WinRM/NTLM runner.
        tech_runner = (WinRmScheduledTaskRunner(host=_req("LAB_WINRM_HOST"),
                                                user=_req("LAB_WINRM_USER"),
                                                password=_req("LAB_WINRM_PASSWORD"))
                       if tech in _KERBEROS_CONTEXT else runner)
        framework = AtomicRedTeamFramework(
            art_cfg, TargetConfig(host=agent, ssh_port=0, ssh_user=""),
            runner=tech_runner, default_input_args=_default_args(tech))
        orch = CampaignOrchestrator(
            llm, build_review_registry(), framework, wz, catalog=catalog,
            pipeline_wait_sec=wait, readiness=wz.wait_for_agent_active, telemetry=telemetry,
            min_classification_confidence=cfg.min_classification_confidence(),
            rulegen_max_attempts=cfg.rulegen_max_attempts())
        print(f"\n[prove-ad] === {tech} on {agent} — reset + run ===", flush=True)
        t0 = time.time()
        try:
            wz.reset_generated_rules()
            card = orch.run_validation(rule, scope, tenant)
        except Exception as exc:  # noqa: BLE001 — one technique's failure must not abort the batch
            import traceback; traceback.print_exc()
            summary.append((tech, "ERROR", None, None, False, f"{type(exc).__name__}: {exc}"[:80]))
            print(f"[prove-ad] {tech} ERROR after {time.time()-t0:.0f}s: {exc}", flush=True)
            continue
        cards.append(card)
        rep1 = build_report([card], tenant, "wazuh", generated_at=time.time(),
                            data_source="real-measured")
        c = rep1["cards"][0]
        with open(os.path.join(outdir, f"prove_{tech}.md"), "w", encoding="utf-8") as fh:
            fh.write(render_markdown(rep1))
        summary.append((tech, c["initial_verdict"], (c["gap"]["kind"] if c["gap"] else None),
                        c["retest_verdict"], c["closed"], ""))
        print(f"[prove-ad] {tech} {time.time()-t0:.0f}s | initial={c['initial_verdict']} "
              f"gap={c['gap']['kind'] if c['gap'] else None} retest={c['retest_verdict']} "
              f"closed={c['closed']} proven={c['proven_detected']}", flush=True)

    # Consolidated report over everything that ran.
    if cards:
        rep = build_report(cards, tenant, "wazuh", generated_at=time.time(),
                           data_source="real-measured")
        with open(os.path.join(outdir, "prove_AD_batch.md"), "w", encoding="utf-8") as fh:
            fh.write(render_markdown(rep))
        # Persist for the console to reload as the latest REAL run (config-driven path).
        store = os.environ.get("RAMPART_REPORT_STORE") or os.path.join(outdir, "last_real_report.json")
        save_report(store, rep)
        print(f"[prove-ad] persisted real-measured report -> {store}", flush=True)
    print("\n[prove-ad] ===== BATCH SUMMARY =====")
    closed_n = sum(1 for s in summary if s[4])
    for tech, iv, gap, rt, closed, err in summary:
        print(f"  {tech:12} initial={iv or '-':8} gap={gap or '-':12} retest={rt or '-':7} "
              f"closed={closed} {err}")
    print(f"[prove-ad] closed={closed_n}/{len(summary)} | report eval/out/prove_AD_batch.md")


if __name__ == "__main__":
    main()
