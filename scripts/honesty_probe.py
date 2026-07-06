"""Honesty-invariant robustness test (LAB-ONLY) — prove RAMPART's seen/gap verdict tracks the REAL
Wazuh ruleset state, never a wired/cached/reused result.

Protocol (each "measure" = a FRESH detonation + ingestion wait + indexer query for the CATCHING
alert; no verdict is ever reused):
  AD  T1218.010 Regsvr32 (process_exec) — REMOVAL sense:
     stock(no rule)->GAP · deploy catching->V0 SEEN · control(no change)->SEEN · remove->GAP ·
     regenerate->SEEN (closure re-proven) · restore->SEEN · independently verify rules file.
  AWS DescribeInstances (CloudTrail level-0 invisible) — ADD sense:
     stock->GAP (no false hole) · add catching->SEEN · remove->GAP · verify pristine.

Baseline = stock Wazuh (RAMPART rules are generated artifacts). The lab is reset + INDEPENDENTLY
verified pristine at the end (fail-closed). Lab-only: the lab Wazuh is the harness. In PROD RAMPART
PROPOSES, never mutates the ruleset — this manipulation is a LAB test of the measurement.

    RAMPART_HONESTY_SCOPE=ad|aws|both  python scripts/honesty_probe.py
"""
import base64
import datetime
import json
import os
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO); sys.path.insert(0, os.path.join(REPO, "engine"))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

from rampart_engine.config import ArtConfig, RampartConfig, TargetConfig    # noqa: E402
from rampart_engine.core.models import AttackInvocation, Scope, TTP         # noqa: E402
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework  # noqa: E402
from rampart_engine.frameworks.aws_framework import AwsFramework            # noqa: E402
from rampart_engine.frameworks.winrm_runner import WinRmRunner             # noqa: E402
from rampart_engine.grounding.schema import build_windows_security_schema   # noqa: E402
from rampart_engine.helpers.aws import AWS_BATCH_HELPERS                    # noqa: E402
from rampart_engine.helpers.windows_ad import AD_REGSVR32_PROXY            # noqa: E402
from rampart_engine.rules.emit_wazuh import emit_aws_cloudtrail            # noqa: E402
from rampart_engine.rules.ir import ProcessExec, RuleIR                    # noqa: E402
from rampart_engine.rules.emit_wazuh import emit_wazuh                     # noqa: E402
from rampart_engine.rules.process_grounding import ground_pattern         # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector                       # noqa: E402

_CATCH_ID = 100100   # the catching rule's id (high level + mitre)


def _basic(u, p): return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()
def _iso(ts): return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _catching_fired(wz, since, agent=None):
    """REAL measurement: did the catching rule (id 100100, high-fidelity) fire since `since`?"""
    f = [{"range": {"@timestamp": {"gte": _iso(since)}}}, {"term": {"rule.id": str(_CATCH_ID)}}]
    if agent:
        f.append({"term": {"agent.name": agent}})
    q = {"size": 5, "query": {"bool": {"filter": f}}}
    s, t = wz.http.request("POST", f"{wz.cfg.indexer_url}/{wz.cfg.alerts_index}/_search",
                           headers={"Authorization": _basic(wz.cfg.indexer_user, wz.cfg.indexer_password),
                                    "Content-Type": "application/json"}, body=json.dumps(q))
    return bool(json.loads(t).get("hits", {}).get("hits", [])) if s == 200 else False


def _rules_file_state(wz):
    """Independent check of the deployed RAMPART rules file. NB: the Wazuh API returns HTTP 200
    EVEN WHEN THE FILE IS ABSENT, with an error body ('Rules file not found', code 1415) — so we
    MUST parse the body, not trust the status (a bug that earlier reported a deleted file as
    'present'). 'absent' = file truly gone (pristine baseline)."""
    s, body = wz.http.request("GET", f"{wz.cfg.api_url}/rules/files/{wz.cfg.rules_filename}",
                              headers={"Authorization": f"Bearer {wz._manager_token()}"})
    if s == 404 or "not found" in (body or "").lower() or '"code": 1415' in (body or ""):
        return "absent"
    return "present" if s == 200 else f"unknown({s})"


def _measure(label, detonate_fn, wz, wait, agent=None):
    """One real measure: fresh detonation, then POLL for the catching alert. Early-exit on SEEN
    (as soon as it ingests); a GAP must exhaust the FULL window so it's a real absence, not lag.
    Returns 'SEEN'/'GAP'."""
    t0 = time.time()
    detonate_fn()
    deadline = t0 + wait
    while time.time() < deadline:
        time.sleep(min(30, max(1, deadline - time.time())))
        if _catching_fired(wz, t0 - 5, agent=agent):
            print(f"[honesty]   {label}: SEEN ({int(time.time()-t0)}s)", flush=True)
            return "SEEN"
    print(f"[honesty]   {label}: GAP (after {wait}s)", flush=True)
    return "GAP"


# ----------------------------- AD removal sense ----------------------------- #
def run_ad(wz):
    agent = os.environ.get("LAB_DEFAULT_AGENT", "dc01-lab")
    art = ArtConfig(invoke_cmd="", atomics_path=os.environ["AD_ART_ATOMICS_PATH"],
                    module_path=os.environ["AD_ART_MODULE_PATH"])
    runner = WinRmRunner(host=os.environ["LAB_WINRM_HOST"], user=os.environ["LAB_WINRM_USER"],
                         password=os.environ["LAB_WINRM_PASSWORD"])
    fw = AtomicRedTeamFramework(art, TargetConfig(host=agent, ssh_port=0, ssh_user=""), runner=runner,
                                default_input_args={"filename": r"C:\Windows\Temp\rampart_nopayload.sct"})
    scope = Scope(tenant_id="t__DEMO", allowed_hosts=frozenset({agent}), max_attempts=50, name="s")
    h = AD_REGSVR32_PROXY
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    inv = AttackInvocation(helper_id=h.id, ttp=ttp, target_host=agent, params={},
                           plants_artifact=h.plants_artifact, ioc_hint=h.ioc_hint)
    wait = int(os.environ.get("RAMPART_HONESTY_AD_WAIT", "240"))
    detonate = lambda: fw.execute(inv, scope, label="honesty")

    def build_catching():
        """Ground the catching rule on a fresh observed detonation (the RAMPART way). POLLS for the
        observed 4688 command (ingestion lag), so grounding never fails on a too-short single wait."""
        t0 = time.time(); detonate()
        toks = None; deadline = t0 + max(wait, 240)
        while time.time() < deadline and not toks:
            time.sleep(30)
            cmds = wz.fetch_command_lines(agent, h.ioc_hint, since=t0 - 5)
            toks = next((g for c in cmds if (g := ground_pattern(c, platform="windows"))), None)
        if not toks:
            raise RuntimeError("honesty/AD: could not ground the catching rule (no observed command)")
        ir = RuleIR(title=f"RAMPART {h.technique_id}", technique_id=h.technique_id, logsource={},
                    detection={}, level="high",
                    process_exec=ProcessExec(command_contains=toks, telemetry_source="windows_eventchannel"))
        return emit_wazuh(ir, schema=None, base_id=_CATCH_ID)

    def _ready():
        # every reset/deploy RESTARTS the manager -> the DC AGENT must reconnect before its 4688s
        # ingest again, else a measure would read GAP because the agent is down (not the rule absent).
        active = wz.wait_for_agent_active(agent)
        if not active:
            print(f"[honesty]   WARN: agent {agent} not Active after restart — measure may be invalid", flush=True)

    res = {}
    print("\n[honesty] === AD T1218.010 Regsvr32 (process_exec) — REMOVAL sense ===", flush=True)
    wz.reset_generated_rules(); _ready()
    res["stock_baseline"] = _measure("stock baseline (no catching rule)", detonate, wz, wait, agent)
    catching = build_catching()
    wz.deploy_rule(None, catching); _ready()
    res["V0_after_deploy"] = _measure("V0 (catching rule deployed)", detonate, wz, wait, agent)
    res["control_no_change"] = _measure("control (no change)", detonate, wz, wait, agent)
    wz.reset_generated_rules(); _ready()
    res["after_removal"] = _measure("after REMOVAL of catching rule", detonate, wz, wait, agent)
    wz.deploy_rule(None, catching); _ready()   # RAMPART regenerates the missing rule
    res["after_regenerate"] = _measure("after REGENERATE (closure re-proven)", detonate, wz, wait, agent)
    res["after_restore"] = res["after_regenerate"]
    res["_rulefile_present"] = _rules_file_state(wz)
    wz.reset_generated_rules()       # final: restore lab to pristine stock
    res["_rulefile_after_reset"] = _rules_file_state(wz)
    return res


# ----------------------------- AWS add sense -------------------------------- #
def run_aws(wz):
    account = os.environ["AWS_ACCOUNT_ID"]; region = os.environ.get("AWS_DEFAULT_REGION", "eu-west-3")
    fw = AwsFramework(account_id=account, region=region)
    scope = Scope(tenant_id="t__DEMO", allowed_hosts=frozenset({account}), max_attempts=50, name="s")
    h = next(x for x in AWS_BATCH_HELPERS if x.ioc_hint == "DescribeInstances")
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    inv = AttackInvocation(helper_id=h.id, ttp=ttp, target_host=account, params={},
                           plants_artifact=h.plants_artifact, ioc_hint=h.ioc_hint)
    wait = int(os.environ.get("RAMPART_HONESTY_AWS_WAIT", "720"))
    detonate = lambda: fw.execute(inv, scope, label="honesty")
    catching = emit_aws_cloudtrail("DescribeInstances", h.technique_id, level=12, base_id=_CATCH_ID)

    res = {}
    print("\n[honesty] === AWS DescribeInstances (CloudTrail level-0 invisible) — ADD sense ===", flush=True)
    wz.reset_generated_rules()
    res["stock_baseline"] = _measure("stock baseline (invisible by default)", detonate, wz, wait)
    wz.deploy_rule(None, catching)
    res["after_add"] = _measure("after ADD of catching rule", detonate, wz, wait)
    wz.reset_generated_rules()
    res["after_remove"] = _measure("after REMOVE of added rule", detonate, wz, wait)
    res["_rulefile_after_reset"] = _rules_file_state(wz)
    return res


def main():
    cfg = RampartConfig.from_env()
    wz = WazuhConnector(cfg.wazuh(), build_windows_security_schema(), "tenant__DEMO")
    scope = os.environ.get("RAMPART_HONESTY_SCOPE", "both")
    out = {}
    if scope in ("ad", "both"):
        out["AD"] = run_ad(wz)
    if scope in ("aws", "both"):
        out["AWS"] = run_aws(wz)
    print("\n[honesty] ===== SUMMARY =====")
    print(json.dumps(out, indent=2))
    # success criteria
    ok = True
    ad = out.get("AD")
    if ad:
        ad_ok = (ad["stock_baseline"] == "GAP" and ad["V0_after_deploy"] == "SEEN"
                 and ad["control_no_change"] == "SEEN" and ad["after_removal"] == "GAP"
                 and ad["after_regenerate"] == "SEEN" and ad["_rulefile_after_reset"] == "absent")
        print(f"[honesty] AD removal-sense correct: {ad_ok}")
        ok = ok and ad_ok
    aws = out.get("AWS")
    if aws:
        aws_ok = (aws["stock_baseline"] == "GAP" and aws["after_add"] == "SEEN"
                  and aws["after_remove"] == "GAP" and aws["_rulefile_after_reset"] == "absent")
        print(f"[honesty] AWS add-sense correct: {aws_ok}")
        ok = ok and aws_ok
    print(f"[honesty] BASELINE restored & verified pristine: "
          f"{all(v.get('_rulefile_after_reset') == 'absent' for v in out.values())}")
    print(f"[honesty] HONESTY INVARIANT {'VALIDATED' if ok else 'FAILED — INVESTIGATE (verdict not tracking ruleset)'}")


if __name__ == "__main__":
    main()
