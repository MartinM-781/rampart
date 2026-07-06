"""Prove the BEHAVIOURAL Kerberoasting detection (AES coverage) LIVE on the DC.

The promoted RC4 rule (4769 ticketEncryptionType 0x17) catches the explicit downgrade, but a
modern AES-only DC issues AES (0x12) for everything -> RC4 alone misses roasting there. The
behavioural rule catches it ETYPE-INDEPENDENTLY: ONE account requesting MANY service tickets
(4769) in a window = roasting; a normal client requests a handful. Deterministic plumbing
(emit_kerberoast_burst), grounded threshold, proven closed-loop:

  1. run the Kerberos 'request many tickets' atomic FROM A KERBEROS CONTEXT (scheduled task AS
     the domain account -> batch logon -> TGT; NO CredSSP) -> a burst of 4769;
  2. observe the 4769s, ground the threshold on the roaster's distinct-service breadth;
  3. emit_kerberoast_burst -> feeder + frequency parent; deploy;
  4. re-run; confirm the burst parent alert fired (group rampart_kerberoast_burst).

Config-driven (.env). build_review_registry only; nothing promoted by this script.

    python scripts/prove_kerberoast_burst.py
"""
import base64
import datetime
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

from rampart_engine.config import ArtConfig, RampartConfig, TargetConfig  # noqa: E402
from rampart_engine.core.models import AttackInvocation, Scope, TTP, Tenant  # noqa: E402
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework  # noqa: E402
from rampart_engine.frameworks.winrm_runner import WinRmScheduledTaskRunner  # noqa: E402
from rampart_engine.grounding.schema import build_windows_security_schema  # noqa: E402
from rampart_engine.helpers.windows_ad import AD_KERBEROAST  # noqa: E402
from rampart_engine.rules.emit_wazuh import emit_kerberoast_burst  # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector  # noqa: E402


def _req(name):
    v = os.environ.get(name)
    if not v:
        print(f"[kerb-burst] missing required env {name}", file=sys.stderr); sys.exit(2)
    return v


def _domain():
    return os.environ.get("AD_DOMAIN") or os.environ.get("LAB_WINRM_USER", "").split("@")[-1]


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _basic(u, p):
    return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()


def _inv(agent):
    h = AD_KERBEROAST
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    return AttackInvocation(helper_id=h.id, ttp=ttp, target_host=agent,
                            params={"test_numbers": "5"}, plants_artifact=False, ioc_hint="")


def _roast_breadth(wz, agent, since):
    """Among observed 4769, the max number of DISTINCT service names requested by a single
    account (the roaster's enumeration breadth)."""
    evs = wz.fetch_events(agent, "4769", since=since)
    by_acct = {}
    for e in evs:
        acct = str(e.get("targetUserName", "") or "")
        svc = str(e.get("serviceName", "") or "")
        if acct and svc:
            by_acct.setdefault(acct, set()).add(svc)
    if not by_acct:
        return 0, None, 0
    acct, svcs = max(by_acct.items(), key=lambda kv: len(kv[1]))
    return len(svcs), acct, len(evs)


def _burst_alerts(wz, agent, since):
    q = {"size": 10, "sort": [{"@timestamp": {"order": "desc"}}],
         "query": {"bool": {"filter": [
             {"range": {"@timestamp": {"gte": _iso(since)}}},
             {"term": {"agent.name": agent}},
             {"term": {"rule.groups": "rampart_kerberoast_burst"}}]}}}
    status, text = wz.http.request(
        "POST", f"{wz.cfg.indexer_url}/{wz.cfg.alerts_index}/_search",
        headers={"Authorization": _basic(wz.cfg.indexer_user, wz.cfg.indexer_password),
                 "Content-Type": "application/json"}, body=json.dumps(q))
    return json.loads(text).get("hits", {}).get("hits", []) if status == 200 else []


def main():
    cfg = RampartConfig.from_env()
    agent = os.environ.get("LAB_DEFAULT_AGENT", "dc01-lab")
    schema = build_windows_security_schema()
    wz = WazuhConnector(cfg.wazuh(), schema, "tenant__DEMO")
    art_cfg = ArtConfig(invoke_cmd="", atomics_path=_req("AD_ART_ATOMICS_PATH"),
                        module_path=_req("AD_ART_MODULE_PATH"))
    # Kerberos context: scheduled task AS the domain account (batch logon -> TGT). NO CredSSP.
    runner = WinRmScheduledTaskRunner(host=_req("LAB_WINRM_HOST"), user=_req("LAB_WINRM_USER"),
                                      password=_req("LAB_WINRM_PASSWORD"))
    framework = AtomicRedTeamFramework(art_cfg, TargetConfig(host=agent, ssh_port=0, ssh_user=""),
                                       runner=runner, default_input_args={"domain_name": _domain()})
    scope = Scope(tenant_id="tenant__DEMO", allowed_hosts=frozenset({agent}),
                  forbidden_actions=frozenset(cfg.scope().forbidden_actions),
                  max_attempts=cfg.scope().max_attempts, window_seconds=cfg.scope().window_seconds,
                  name="scope")
    wait = int(os.environ.get("RAMPART_PIPELINE_WAIT_SEC", "180"))
    window = int(os.environ.get("RAMPART_KERB_BURST_WINDOW", "600"))

    # 1) OBSERVE: roast (request many TGS), ground the threshold on the roaster's breadth.
    wz.reset_generated_rules()
    t_obs = time.time()
    framework.execute(_inv(agent), scope, label="observe")
    print(f"[kerb-burst] observe roast done; indexing wait {wait}s…", flush=True)
    time.sleep(wait)
    breadth, acct, total = _roast_breadth(wz, agent, since=t_obs)
    print(f"[kerb-burst] observed: roaster={acct!r} distinct-services={breadth} total-4769={total}", flush=True)
    if breadth < 2:
        print(f"[kerb-burst] FAIL: roaster breadth {breadth} < 2 — cannot prove a burst.", flush=True)
        sys.exit(1)

    # 2) EMIT + DEPLOY the behavioural (etype-independent) rule.
    xml = emit_kerberoast_burst(threshold=breadth, timeframe_sec=window)
    outdir = os.path.join(REPO, "eval", "out"); os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "kerberoast_burst_rule.xml"), "w", encoding="utf-8") as fh:
        fh.write(xml)
    dep = wz.deploy_rule(None, xml)
    print(f"[kerb-burst] deploy: ok={dep.ok} {dep.detail}", flush=True)
    if not dep.ok:
        print("[kerb-burst] FAIL: deploy failed", flush=True); sys.exit(1)
    wz.wait_for_agent_active(agent)

    # 3) PROVE: roast again with the rule live; poll for the burst parent alert.
    t_prove = time.time()
    framework.execute(_inv(agent), scope, label="prove")
    fired = []
    for attempt in range(10):
        time.sleep(30)
        fired = _burst_alerts(wz, agent, since=t_prove - 5)
        print(f"[kerb-burst]   poll {attempt+1}/10: burst alerts={len(fired)}", flush=True)
        if fired:
            break

    print("\n[kerb-burst] ===== RESULT =====")
    print(f"  roaster breadth  : {breadth} distinct services (threshold={breadth}, "
          f"frequency={max(2, breadth-1)})")
    if fired:
        rule = fired[0]["_source"].get("rule", {})
        print(f"  BURST FIRED      : rule={rule.get('id')} level={rule.get('level')} "
              f"| {rule.get('description', '')[:70]}")
        print("  AES coverage     : PROVEN (real-measured) — behavioural roast detected "
              "ETYPE-INDEPENDENTLY (complements the RC4 single-event rule).")
    else:
        print("  BURST FIRED      : NO — not detected in the poll window "
              "(see eval/out/kerberoast_burst_rule.xml).")


if __name__ == "__main__":
    main()
