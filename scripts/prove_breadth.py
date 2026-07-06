"""Prove a NEW (under-review) TTP helper LIVE against the real Wazuh lab.

Uses build_review_registry() (the helper is NOT in the audited default registry)
+ the real AtomicRedTeamFramework + the live Wazuh connector, and runs the full
loop on a rule-under-test for the technique. Output is real-measured. This is the
gated live proof that backs a per-helper review — nothing is merged or marked
audited by running it.

    RAMPART_PROVE_TECHNIQUE=T1053.003 python scripts/prove_breadth.py
"""
import json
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

from rampart_engine.catalog import TechniqueCatalog                # noqa: E402
from rampart_engine.config import RampartConfig                    # noqa: E402
from rampart_engine.core.models import DetectionRule, Scope, Tenant  # noqa: E402
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework  # noqa: E402
from rampart_engine.grounding.schema import build_ssh_schema       # noqa: E402
from rampart_engine.helpers.linux import build_review_registry     # noqa: E402
from rampart_engine.llm.cache import LlmCache                      # noqa: E402
from rampart_engine.llm.factory import build_provider             # noqa: E402
from rampart_engine.loop.orchestrator import CampaignOrchestrator  # noqa: E402
from rampart_engine.report.defensibility import build_report, render_markdown  # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector              # noqa: E402

_RULES = {
    "T1053.003": "Detection: an attacker drops a cron job in /etc/cron.d to execute "
                 "a command on a schedule — persistence via cron (T1053.003).",
    "T1098.004": "Detection: an attacker appends an SSH key to ~/.ssh/authorized_keys "
                 "to keep access — persistence (T1098.004).",
    "T1136.001": "Detection: an attacker creates a local user account (useradd) to "
                 "establish persistence on a Linux host — Create Account: Local "
                 "Account (T1136.001).",
    "T1059.004": "Detection: an attacker runs a base64-obfuscated command through a "
                 "Unix shell (decode piped to /bin/bash) to evade command-line "
                 "inspection — Command and Scripting Interpreter: Unix Shell (T1059.004).",
    "T1070.003": "Detection: an attacker DELETES the bash history FILE with the `rm` "
                 "command (rm ~/.bash_history / rm /root/.bash_history) to destroy "
                 "forensic traces. Key on the `rm` of `.bash_history` specifically — "
                 "Indicator Removal: Clear Command History (T1070.003).",
    "T1548.001": "Detection: an attacker enumerates SUID binaries (find -perm -4000) to "
                 "find a privilege-escalation vector — Abuse Elevation Control "
                 "Mechanism: Setuid and Setgid (T1548.001).",
    "T1003.008": "Detection: an attacker reads /etc/passwd (cat /etc/passwd) to "
                 "enumerate accounts for credential access — OS Credential Dumping: "
                 "/etc/passwd and /etc/shadow (T1003.008).",
}


def main():
    cfg = RampartConfig.from_env()
    tech = os.environ.get("RAMPART_PROVE_TECHNIQUE", "T1053.003")
    rule = DetectionRule(id=f"{tech}__SAMPLE", siem="wazuh",
                         raw=_RULES.get(tech, f"Detection rule for {tech}"), technique_id=tech)
    schema = build_ssh_schema("standard")
    wz = WazuhConnector(cfg.wazuh(), schema, "tenant__DEMO")
    framework = AtomicRedTeamFramework(cfg.art(), cfg.target())
    llm = build_provider(cfg, provider_name="mistral", cache=LlmCache())

    sc = cfg.scope()
    scope = Scope(tenant_id="tenant__DEMO",
                  allowed_hosts=frozenset(sc.allowed_hosts or [cfg.target().host]),
                  forbidden_actions=frozenset(sc.forbidden_actions),
                  max_attempts=sc.max_attempts, window_seconds=sc.window_seconds, name="scope")
    tenant = Tenant("tenant__DEMO", "demo")
    wait = int(os.environ.get("RAMPART_PIPELINE_WAIT_SEC", "45"))

    # LAB closed-loop telemetry controller: enables command-line telemetry on the
    # owned target to remediate a NO_TELEMETRY gap (T1059.004). Config-driven exec
    # prefix; only wired in the lab proof, never a product default. If unset, the
    # orchestrator falls back to recommend-only (PROD) and won't auto-close.
    telemetry = None
    tele_cmd = os.environ.get("TELEMETRY_TARGET_EXEC_CMD")
    if tele_cmd:
        from rampart_engine.telemetry.controller import LabCommandTelemetryController
        telemetry = LabCommandTelemetryController(tele_cmd)

    print(f"[prove] {tech} — clean slate (reset generated rules) ...", flush=True)
    wz.reset_generated_rules()
    orch = CampaignOrchestrator(
        llm, build_review_registry(), framework, wz,
        catalog=TechniqueCatalog.load(cfg.technique_catalog_path()),
        pipeline_wait_sec=wait, readiness=wz.wait_for_agent_active, telemetry=telemetry)
    t0 = time.time()
    card = orch.run_validation(rule, scope, tenant)
    rep = build_report([card], tenant, "wazuh", generated_at=time.time(), data_source="real-measured")

    outdir = os.path.join(REPO, "eval", "out")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, f"prove_{tech}.md"), "w", encoding="utf-8") as fh:
        fh.write(render_markdown(rep))
    c = rep["cards"][0]
    print(f"[prove] {tech} duree {time.time()-t0:.0f}s | data_source {rep['data_source']}")
    print(f"[prove] initial={c['initial_verdict']} gap={c['gap']['kind'] if c['gap'] else None} "
          f"retest={c['retest_verdict']} closed={c['closed']} proven={c['proven_detected']}")
    # Non-vacancy proof: did the per-helper verify DETECT the artifact the atomic
    # actually planted (run before cleanup)? True == the verify pattern matches the
    # real name -> the post-cleanup "clean" verdict is meaningful, not vacant.
    vp = {d.get("label"): d.get("artifact_confirmed_present")
          for d in c['trace'] if d.get("step") == "execute"}
    print(f"[prove] verify non-vacant (detected real planted artifact): {vp}")
    if c.get("telemetry_remediation"):
        tr = c["telemetry_remediation"]
        print(f"[prove] telemetry remediation: kind={tr['kind']} enabled={tr['ok']} — {tr['detail'][:80]}")
    print(f"[prove] generated rule:", (c['generated_rule'] or '(none)')[:120].replace(chr(10), ' '))
    print(f"[prove] trace:", " -> ".join(d['_meta']['source'] for d in c['trace']))


if __name__ == "__main__":
    main()
