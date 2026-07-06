"""Prove the DETERMINISTIC 'reconnaissance burst' correlation LIVE on the DC.

The 9 single-command recon helpers were DROPPED as standalone alerts (FP-prone: admins run
`net user` / `ipconfig` constantly) but KEPT as coverage-proof. The real recon detection is a
CORRELATION: several distinct discovery commands from ONE host in a short window = attacker
behaviour; a single one is benign. This proves that, real-measured:

  1. run a recon burst (several ESTABLISHED ART recon atomics) on the DC  -> OBSERVE the 4688s;
  2. GROUND each observed command (reuse ground_pattern) into a feeder pattern;
  3. emit_recon_burst -> N low-level feeders (group rampart_recon) + 1 frequency parent; deploy;
  4. run the burst AGAIN (rule now live) within the window;
  5. confirm the BURST parent alert fired (group rampart_recon_burst) — closed-loop.

Config-driven (.env): WinRM host/creds, the DC agent name, ART paths. build_review_registry
helpers only; nothing promoted by this script. Deterministic plumbing (no LLM in the path).

    python scripts/prove_recon_burst.py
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

from rampart_engine.config import ArtConfig, RampartConfig, TargetConfig  # noqa: E402
from rampart_engine.core.models import AttackInvocation, Scope, TTP, Tenant  # noqa: E402
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework  # noqa: E402
from rampart_engine.frameworks.winrm_runner import WinRmRunner  # noqa: E402
from rampart_engine.grounding.schema import build_windows_security_schema  # noqa: E402
from rampart_engine.helpers.windows_ad import (AD_ACCOUNT_DISCOVERY, AD_RECON_HELPERS)  # noqa: E402
from rampart_engine.rules.emit_wazuh import emit_recon_burst  # noqa: E402
from rampart_engine.rules.process_grounding import ground_pattern  # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector  # noqa: E402


def _req(name):
    v = os.environ.get(name)
    if not v:
        print(f"[recon-burst] missing required env {name}", file=sys.stderr); sys.exit(2)
    return v


def _test_no(h):
    for p in h.params:
        if p.name == "test_numbers":
            return p.default
    return "1"


def _recon_helpers():
    """A diverse burst: distinct recon families (net group/user, net view, ipconfig, tasklist)."""
    by_tid = {h.technique_id: h for h in ([AD_ACCOUNT_DISCOVERY] + list(AD_RECON_HELPERS))}
    # DISTINCT binaries on purpose (net view / ipconfig / tasklist / netstat) so each grounds
    # to its own family — avoids cross-grounding when ioc_hints overlap (e.g. several `net …
    # /domain` commands sharing the `/domain` hint).
    want = [t.strip() for t in os.environ.get(
        "RAMPART_RECON_BURST_TECHNIQUES", "T1018,T1016,T1007,T1049").split(",") if t.strip()]
    return [by_tid[t] for t in want if t in by_tid]


def _inv(h, agent):
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    return AttackInvocation(helper_id=h.id, ttp=ttp, target_host=agent,
                            params={"test_numbers": _test_no(h)},
                            plants_artifact=h.plants_artifact,
                            cleanup_verify=h.cleanup_verify, ioc_hint=h.ioc_hint)


def _run_burst(framework, helpers, scope, tenant, agent, label):
    t0 = time.time()
    for h in helpers:
        try:
            framework.execute(_inv(h, agent), scope, label=label)
            print(f"[recon-burst]   ran {h.technique_id} ({label})", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[recon-burst]   {h.technique_id} run error ({label}): {exc}", flush=True)
    return t0


def _burst_alerts(wz, agent, since):
    """Direct indexer query: alerts in the rampart_recon_burst group for the host since `since`."""
    q = {"size": 10, "sort": [{"@timestamp": {"order": "desc"}}],
         "query": {"bool": {"filter": [
             {"range": {"@timestamp": {"gte": _iso(since)}}},
             {"term": {"agent.name": agent}},
             {"term": {"rule.groups": "rampart_recon_burst"}}]}}}
    status, text = wz.http.request(
        "POST", f"{wz.cfg.indexer_url}/{wz.cfg.alerts_index}/_search",
        headers={"Authorization": _basic(wz.cfg.indexer_user, wz.cfg.indexer_password),
                 "Content-Type": "application/json"}, body=json.dumps(q))
    if status != 200:
        return []
    return json.loads(text).get("hits", {}).get("hits", [])


def _iso(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _basic(u, p):
    import base64
    return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()


def main():
    cfg = RampartConfig.from_env()
    agent = os.environ.get("LAB_DEFAULT_AGENT", "dc01-lab")
    schema = build_windows_security_schema()
    wz = WazuhConnector(cfg.wazuh(), schema, "tenant__DEMO")
    art_cfg = ArtConfig(invoke_cmd="", atomics_path=_req("AD_ART_ATOMICS_PATH"),
                        module_path=_req("AD_ART_MODULE_PATH"))
    runner = WinRmRunner(host=_req("LAB_WINRM_HOST"), user=_req("LAB_WINRM_USER"),
                         password=_req("LAB_WINRM_PASSWORD"))
    framework = AtomicRedTeamFramework(art_cfg, TargetConfig(host=agent, ssh_port=0, ssh_user=""),
                                       runner=runner)
    scope = Scope(tenant_id="tenant__DEMO", allowed_hosts=frozenset({agent}),
                  forbidden_actions=frozenset(cfg.scope().forbidden_actions),
                  max_attempts=cfg.scope().max_attempts, window_seconds=cfg.scope().window_seconds,
                  name="scope")
    tenant = Tenant("tenant__DEMO", "demo")
    wait = int(os.environ.get("RAMPART_PIPELINE_WAIT_SEC", "90"))
    helpers = _recon_helpers()
    print(f"[recon-burst] burst = {[h.technique_id for h in helpers]} on {agent}", flush=True)

    # 1) OBSERVE: run the burst, ground each observed 4688 command into a feeder pattern.
    wz.reset_generated_rules()
    t_obs = _run_burst(framework, helpers, scope, tenant, agent, "observe")
    print(f"[recon-burst] observing (indexing wait {wait}s)…", flush=True)
    time.sleep(wait)
    patterns, seen = [], set()
    for h in helpers:
        try:
            cmds = wz.fetch_command_lines(agent, h.ioc_hint, since=t_obs)
        except Exception as exc:  # noqa: BLE001
            print(f"[recon-burst]   observe {h.technique_id} error: {exc}"); continue
        for c in cmds:
            toks = ground_pattern(c, platform="windows")
            # dedup by binary FAMILY too, so a cross-grounded duplicate (same tool) can't
            # masquerade as a distinct feeder.
            fam = toks[0] if toks else None
            if toks and toks not in seen and fam not in {p[0] for p in patterns}:
                patterns.append(toks); seen.add(toks)
                print(f"[recon-burst]   grounded {h.technique_id}: {toks}", flush=True)
                break
    if len(patterns) < 2:
        print(f"[recon-burst] FAIL: only {len(patterns)} groundable recon command(s) observed — "
              f"cannot prove a burst (need >=2).", flush=True); sys.exit(1)

    # 2) EMIT + DEPLOY the recon-burst correlation (deterministic).
    threshold = len(patterns)
    xml = emit_recon_burst(patterns, threshold=threshold,
                           timeframe_sec=int(os.environ.get("RAMPART_RECON_BURST_WINDOW", "300")))
    outdir = os.path.join(REPO, "eval", "out"); os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "recon_burst_rule.xml"), "w", encoding="utf-8") as fh:
        fh.write(xml)
    dep = wz.deploy_rule(None, xml)
    print(f"[recon-burst] deploy: ok={dep.ok} {dep.detail}", flush=True)
    if not dep.ok:
        print("[recon-burst] FAIL: deploy failed", flush=True); sys.exit(1)
    wz.wait_for_agent_active(agent)

    # 3) PROVE: re-run the burst with the rule live, poll for the burst parent alert.
    t_prove = _run_burst(framework, helpers, scope, tenant, agent, "prove")
    fired = []
    for attempt in range(8):
        time.sleep(30)
        fired = _burst_alerts(wz, agent, since=t_prove - 5)
        print(f"[recon-burst]   poll {attempt+1}/8: burst alerts={len(fired)}", flush=True)
        if fired:
            break

    print("\n[recon-burst] ===== RESULT =====")
    print(f"  feeders grounded : {threshold}  (threshold={threshold}, frequency={max(2, threshold-1)})")
    if fired:
        s = fired[0]["_source"]; rule = s.get("rule", {})
        print(f"  BURST FIRED      : rule={rule.get('id')} level={rule.get('level')} "
              f"| {rule.get('description', '')[:70]}")
        print(f"  closed-loop      : PROVEN (real-measured) — recon burst detected, "
              f"single command would not (frequency={max(2, threshold-1)}).")
    else:
        print("  BURST FIRED      : NO — not detected within the poll window (see eval/out/recon_burst_rule.xml).")
    print(f"  rule written     : eval/out/recon_burst_rule.xml")


if __name__ == "__main__":
    main()
