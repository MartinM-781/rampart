"""Consolidation proof (2026-06-15): SCOPED priv-esc rules + AWS recon-burst — batched LIVE.

Closes the audit-package follow-ups in ONE batched run (amortising CloudTrail latency):
  * AttachUserPolicy / PutUserPolicy — narrowed to the PRIVILEGED variant (admin policyArn /
    permissive inline doc) so the rule fires on a privilege GRANT, not every attach/put;
  * AWS recon-burst — one principal issuing many discovery calls (ListGroups/DescribeInstances/
    GetAccountAuthorizationDetails) in a window = a correlated alert, not standalone noise.

Flow: detonate (scope-guarded, reverted) -> 1 ingestion wait -> ground the privileged narrows ->
emit (2 narrowed rules + recon-burst) -> deploy -> re-detonate (priv grants + a recon burst) ->
1 wait -> confirm each rule fired. closed=True only on a real observed alert. Lab reverted.

    python scripts/prove_aws_consolidate.py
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

from rampart_engine.config import RampartConfig                              # noqa: E402
from rampart_engine.core.models import AttackInvocation, Scope, TTP          # noqa: E402
from rampart_engine.frameworks.aws_framework import AwsFramework             # noqa: E402
from rampart_engine.grounding.schema import build_windows_security_schema    # noqa: E402
from rampart_engine.helpers.aws import AWS_ATTACH_USER_POLICY, AWS_BATCH_HELPERS  # noqa: E402
from rampart_engine.rules.emit_wazuh import emit_aws_cloudtrail, emit_aws_recon_burst  # noqa: E402
from rampart_engine.rules.shapes import ground_cloudtrail_narrowed          # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector                         # noqa: E402

_BY_EVENT = {h.ioc_hint: h for h in ([AWS_ATTACH_USER_POLICY] + list(AWS_BATCH_HELPERS))}
_SCOPED = ["AttachUserPolicy", "PutUserPolicy"]
_RECON = ["ListGroups", "DescribeInstances", "GetAccountAuthorizationDetails"]


def _req(n):
    v = os.environ.get(n)
    if not v: print(f"[consol] missing env {n}", file=sys.stderr); sys.exit(2)
    return v


def _iso(ts): return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
def _basic(u, p): return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()


def _alerts(wz, since, rule_id=None, group=None):
    f = [{"range": {"@timestamp": {"gte": _iso(since)}}}]
    if rule_id: f.append({"term": {"rule.id": str(rule_id)}})
    elif group: f.append({"term": {"rule.groups": group}})
    else: f.append({"term": {"rule.groups": "aws"}})
    q = {"size": 300, "sort": [{"@timestamp": {"order": "desc"}}], "query": {"bool": {"filter": f}}}
    s, t = wz.http.request("POST", f"{wz.cfg.indexer_url}/{wz.cfg.alerts_index}/_search",
                           headers={"Authorization": _basic(wz.cfg.indexer_user, wz.cfg.indexer_password),
                                    "Content-Type": "application/json"}, body=json.dumps(q))
    return json.loads(t).get("hits", {}).get("hits", []) if s == 200 else []


def _detonate(fw, h, account, scope, label):
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    inv = AttackInvocation(helper_id=h.id, ttp=ttp, target_host=account, params={},
                           plants_artifact=h.plants_artifact, ioc_hint=h.ioc_hint)
    return fw.execute(inv, scope, label=label)


def main():
    cfg = RampartConfig.from_env()
    account = _req("AWS_ACCOUNT_ID"); region = os.environ.get("AWS_DEFAULT_REGION", "eu-west-3")
    wz = WazuhConnector(cfg.wazuh(), build_windows_security_schema(), "tenant__DEMO")
    fw = AwsFramework(account_id=account, region=region)
    scope = Scope(tenant_id="tenant__DEMO", allowed_hosts=frozenset({account}),
                  forbidden_actions=frozenset(cfg.scope().forbidden_actions),
                  max_attempts=50, window_seconds=cfg.scope().window_seconds, name="scope")
    wait = int(os.environ.get("AWS_INGEST_WAIT_SEC", "660"))

    # 1) OBSERVE: detonate the scoped priv-esc to ground their PRIVILEGED narrow.
    wz.reset_generated_rules()
    t_obs = time.time()
    for ev in _SCOPED:
        r = _detonate(fw, _BY_EVENT[ev], account, scope, "observe")
        print(f"[consol] detonated {ev}: ok={r.success}", flush=True)
    print(f"[consol] awaiting ingestion (~{wait}s)…", flush=True); time.sleep(wait)
    observed = []
    for attempt in range(14):
        observed = [h["_source"].get("data", {}).get("aws", {}) for h in _alerts(wz, t_obs - 5)]
        got = {e.get("eventName") for e in observed}
        print(f"[consol]   observe poll {attempt+1}/14: scoped present={[e for e in _SCOPED if e in got]}", flush=True)
        if all(e in got for e in _SCOPED): break
        time.sleep(60)

    # 2) GROUND privileged narrows + EMIT (2 scoped rules + recon-burst).
    parts, scoped_rules = [], []
    for i, ev in enumerate(_SCOPED):
        g = ground_cloudtrail_narrowed(ev, observed)
        if not g:
            print(f"[consol]   {ev}: NOT grounded as privileged — skipped", flush=True); continue
        _, field, regex = g; rid = 100100 + i
        scoped_rules.append((ev, rid))
        parts.append(emit_aws_cloudtrail(ev, _BY_EVENT[ev].technique_id, level=12, base_id=rid, narrow=(field, regex)))
        print(f"[consol]   grounded PRIVILEGED {ev} on {field}", flush=True)
    parts.append(emit_aws_recon_burst(_RECON, threshold=len(_RECON), base_id=100200))
    recon_parent = 100200 + len(_RECON)
    xml = "\n".join(parts)
    outdir = os.path.join(REPO, "eval", "out"); os.makedirs(outdir, exist_ok=True)
    open(os.path.join(outdir, "prove_aws_consolidate.xml"), "w", encoding="utf-8").write(xml)
    dep = wz.deploy_rule(None, xml)
    print(f"[consol] deploy: ok={dep.ok} {dep.detail}", flush=True)
    if not dep.ok: sys.exit(1)

    # 3) RETEST: re-detonate priv grants + a recon burst (one principal, many calls).
    t_prove = time.time()
    for ev in _SCOPED:
        _detonate(fw, _BY_EVENT[ev], account, scope, "prove")
    for ev in _RECON:
        _detonate(fw, _BY_EVENT[ev], account, scope, "prove")     # burst from one principal
    print(f"[consol] re-detonated; awaiting ingestion (~{wait}s)…", flush=True); time.sleep(wait)
    closed = {}
    for attempt in range(14):
        for ev, rid in scoped_rules:
            if ev not in closed and _alerts(wz, t_prove - 5, rule_id=rid): closed[ev] = rid
        if "recon_burst" not in closed and _alerts(wz, t_prove - 5, group="rampart_aws_recon_burst"):
            closed["recon_burst"] = recon_parent
        need = len(scoped_rules) + 1
        print(f"[consol]   retest poll {attempt+1}/14: {len(closed)}/{need} fired", flush=True)
        if len(closed) >= need: break
        time.sleep(60)

    print("\n[consol] ===== RESULT =====")
    for ev, rid in scoped_rules:
        print(f"  scoped {ev:18} rule={rid} -> {'closed=True' if ev in closed else 'closed=False'}")
    print(f"  AWS recon-burst        rule={recon_parent} -> {'closed=True' if 'recon_burst' in closed else 'closed=False'}")
    print(f"  rules eval/out/prove_aws_consolidate.xml | lab reverted")


if __name__ == "__main__":
    main()
