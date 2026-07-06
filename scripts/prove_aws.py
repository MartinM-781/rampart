"""Prove AWS (cloud) helpers LIVE on the lab account — the cloud analog of prove_breadth_ad.

BATCHED to amortise CloudTrail's ~9-12 min ingestion latency: detonate ALL techniques (observe),
wait ONCE, ground all, deploy ONE combined ruleset, re-detonate ALL (prove), wait ONCE, confirm
each generated rule fired. ~2 waits total instead of 2 per technique.

Closed loop, real-measured, per technique:
  warm/detonate/revert (scope-guarded, lab account only) -> CloudTrail -> wodle -> Wazuh;
  ground on the OBSERVED eventName (hard invariant) -> emit (chain 80200 + aws.source + eventName,
  level 12 + mitre) -> deploy -> re-detonate -> confirm the generated rule fired (closed=True).

Config-driven (.env). build_review_registry only; nothing promoted by this script.

    python scripts/prove_aws.py                       # all AWS helpers
    RAMPART_PROVE_AWS_EVENTS=StopLogging,CreateUser python scripts/prove_aws.py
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

from rampart_engine.config import RampartConfig                              # noqa: E402
from rampart_engine.core.models import AttackInvocation, Scope, TTP          # noqa: E402
from rampart_engine.frameworks.aws_framework import AwsFramework             # noqa: E402
from rampart_engine.grounding.schema import build_windows_security_schema    # noqa: E402
from rampart_engine.helpers.aws import (AWS_ATTACH_USER_POLICY, AWS_CREATE_ACCESS_KEY,  # noqa: E402
                                        AWS_BATCH_HELPERS)
from rampart_engine.rules.emit_wazuh import emit_aws_cloudtrail              # noqa: E402
from rampart_engine.rules.shapes import ground_cloudtrail                    # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector                         # noqa: E402

_ALL = [AWS_ATTACH_USER_POLICY, AWS_CREATE_ACCESS_KEY] + list(AWS_BATCH_HELPERS)


def _req(name):
    v = os.environ.get(name)
    if not v:
        print(f"[prove-aws] missing required env {name}", file=sys.stderr); sys.exit(2)
    return v


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _basic(u, p):
    return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()


def _alerts(wz, since, rule_id=None):
    f = [{"range": {"@timestamp": {"gte": _iso(since)}}}]
    f.append({"term": {"rule.id": str(rule_id)}} if rule_id else {"term": {"rule.groups": "aws"}})
    q = {"size": 300, "sort": [{"@timestamp": {"order": "desc"}}], "query": {"bool": {"filter": f}}}
    status, text = wz.http.request(
        "POST", f"{wz.cfg.indexer_url}/{wz.cfg.alerts_index}/_search",
        headers={"Authorization": _basic(wz.cfg.indexer_user, wz.cfg.indexer_password),
                 "Content-Type": "application/json"}, body=json.dumps(q))
    return json.loads(text).get("hits", {}).get("hits", []) if status == 200 else []


def _detonate(fw, helper, account, scope, label):
    ttp = TTP(helper.technique_id, helper.technique_name, helper.platform, helper.attack_type)
    inv = AttackInvocation(helper_id=helper.id, ttp=ttp, target_host=account, params={},
                           plants_artifact=helper.plants_artifact, ioc_hint=helper.ioc_hint)
    return fw.execute(inv, scope, label=label)


def main():
    want = [e.strip() for e in os.environ.get("RAMPART_PROVE_AWS_EVENTS", "").split(",") if e.strip()]
    helpers = [h for h in _ALL if (not want or h.ioc_hint in want)]
    cfg = RampartConfig.from_env()
    account = _req("AWS_ACCOUNT_ID"); region = os.environ.get("AWS_DEFAULT_REGION", "eu-west-3")
    wz = WazuhConnector(cfg.wazuh(), build_windows_security_schema(), "tenant__DEMO")
    fw = AwsFramework(account_id=account, region=region)
    scope = Scope(tenant_id="tenant__DEMO", allowed_hosts=frozenset({account}),
                  forbidden_actions=frozenset(cfg.scope().forbidden_actions),
                  max_attempts=max(cfg.scope().max_attempts, len(helpers) + 2),
                  window_seconds=cfg.scope().window_seconds, name="scope")
    wait = int(os.environ.get("AWS_INGEST_WAIT_SEC", "660"))
    print(f"[prove-aws] BATCH of {len(helpers)} techniques on {account}/{region}:", flush=True)
    for h in helpers:
        print(f"    {h.technique_id:11} {h.ioc_hint}", flush=True)

    # 1) OBSERVE: detonate all (scope-guarded warm/detonate/revert), await one ingestion cycle.
    wz.reset_generated_rules()
    t_obs = time.time()
    for h in helpers:
        try:
            r = _detonate(fw, h, account, scope, "observe")
            print(f"[prove-aws]   detonated {h.ioc_hint}: ok={r.success} present={r.artifact_confirmed_present}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[prove-aws]   {h.ioc_hint} detonate ERROR: {exc}", flush=True)
    print(f"[prove-aws] awaiting CloudTrail ingestion (~{wait}s + polling)…", flush=True)
    time.sleep(wait)
    observed = []
    for attempt in range(14):
        observed = [h["_source"].get("data", {}).get("aws", {}) for h in _alerts(wz, t_obs - 5)]
        got = {e.get("eventName") for e in observed}
        hits = sum(1 for h in helpers if h.ioc_hint in got)
        print(f"[prove-aws]   observe poll {attempt+1}/14: {hits}/{len(helpers)} eventNames present", flush=True)
        if hits >= len(helpers):
            break
        time.sleep(60)

    # 2) GROUND each + emit ONE combined ruleset.
    # Some CloudTrail eventNames are absent from Wazuh's aws-eventnames list -> they only match the
    # level-0 base rule -> NO alert -> not observable in the alerts index pre-deploy. With
    # RAMPART_AWS_TRUST_DETONATOR_IOC=1, fall back to the established detonator's DOCUMENTED eventName
    # (a deterministic API-contract fact, not an LLM guess) and let the RETEST level-12 alert provide
    # the hard observed-event confirmation (closed=True only if the generated rule actually fires).
    trust_ioc = os.environ.get("RAMPART_AWS_TRUST_DETONATOR_IOC") == "1"
    grounded, xml_parts = [], []
    for i, h in enumerate(helpers):
        g = ground_cloudtrail(h.ioc_hint, observed)
        if not g and trust_ioc:
            g = h.ioc_hint
            print(f"[prove-aws]   {h.ioc_hint}: no pre-deploy alert (level-0 only) -> documented-IOC "
                  f"mode (retest-confirmed)", flush=True)
        if not g:
            print(f"[prove-aws]   NOT grounded (no observed event): {h.ioc_hint} — skipped", flush=True); continue
        rid = 100100 + i
        grounded.append((h, rid))
        xml_parts.append(emit_aws_cloudtrail(g, h.technique_id, level=12, base_id=rid))
    if not grounded:
        print("[prove-aws] FAIL: nothing grounded.", flush=True); sys.exit(1)
    xml = "\n".join(xml_parts)
    outdir = os.path.join(REPO, "eval", "out"); os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "prove_aws_batch.xml"), "w", encoding="utf-8") as fh:
        fh.write(xml)
    dep = wz.deploy_rule(None, xml)
    print(f"[prove-aws] deploy {len(grounded)} rules: ok={dep.ok} {dep.detail}", flush=True)
    if not dep.ok:
        sys.exit(1)

    # 3) RETEST: re-detonate all (rule live), await ingestion, confirm each generated rule fired.
    t_prove = time.time()
    for h, _ in grounded:
        try: _detonate(fw, h, account, scope, "prove")
        except Exception as exc: print(f"[prove-aws]   {h.ioc_hint} re-detonate ERROR: {exc}", flush=True)
    print(f"[prove-aws] re-detonated; awaiting ingestion (~{wait}s + polling)…", flush=True)
    time.sleep(wait)
    closed = {}
    for attempt in range(14):
        for h, rid in grounded:
            if h.ioc_hint not in closed and _alerts(wz, t_prove - 5, rule_id=rid):
                closed[h.ioc_hint] = rid
        print(f"[prove-aws]   retest poll {attempt+1}/14: {len(closed)}/{len(grounded)} rules fired", flush=True)
        if len(closed) >= len(grounded):
            break
        time.sleep(60)

    print("\n[prove-aws] ===== BATCH RESULT =====")
    for h, rid in grounded:
        verdict = "closed=True" if h.ioc_hint in closed else "closed=False"
        print(f"  {h.technique_id:11} {h.ioc_hint:32} rule={rid} -> {verdict}")
    print(f"[prove-aws] closed={len(closed)}/{len(grounded)} | rules eval/out/prove_aws_batch.xml | lab reverted")


if __name__ == "__main__":
    main()
