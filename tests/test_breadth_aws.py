"""Audit-discipline + grounding/emit tests for the AWS (cloud) machinery — the cloud analog of
test_breadth_ad. No live AWS: a SPY boto3 session records client calls, so we can prove the
scope guard runs BEFORE any AWS call and that cleanup/verify are wired."""
import pytest

from rampart_engine.core.models import (AttackInvocation, AttackType, Platform, Scope, TTP)
from rampart_engine.frameworks.aws_framework import (AwsFramework, AttachUserPolicy, CreateAccessKey,
                                                     _DETONATORS_BY_EVENT)
from rampart_engine.helpers.aws import (AWS_ATTACH_USER_POLICY, AWS_CREATE_ACCESS_KEY, AWS_BATCH_HELPERS)
from rampart_engine.helpers.linux import build_default_registry, build_review_registry
from rampart_engine.rules.emit_wazuh import emit_aws_cloudtrail
from rampart_engine.rules.shapes import ground_cloudtrail
from rampart_engine.scope.guard import ScopeViolation

_LAB = "117647030368"


class _SpyClient:
    """Stateful fake IAM/STS: tracks user existence + policy attachment so warm/detonate/revert
    behave like the real lifecycle (clean slate -> create -> attach -> detach -> delete -> gone)."""
    def __init__(self, state): self._s = state
    def __getattr__(self, name):
        def _call(**kw):
            self._s["calls"].append(name)
            if name == "get_caller_identity":
                return {"Account": self._s["account"]}
            if name == "get_user":
                if not self._s["user"]:
                    raise Exception("NoSuchEntity")
                return {"User": {"UserName": "x"}}
            if name == "create_user": self._s["user"] = True
            elif name == "delete_user": self._s["user"] = False
            elif name == "attach_user_policy": self._s["attached"] = True
            elif name == "detach_user_policy": self._s["attached"] = False
            elif name == "list_attached_user_policies":
                return {"AttachedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]
                        if self._s["attached"] else []}
            elif name == "list_user_policies": return {"PolicyNames": []}
            elif name == "create_access_key":
                self._s["key"] = True
                return {"AccessKey": {"AccessKeyId": "AKIAFAKE", "SecretAccessKey": "x"}}
            elif name == "delete_access_key": self._s["key"] = False
            elif name == "list_access_keys":
                return {"AccessKeyMetadata": [{"AccessKeyId": "AKIAFAKE"}] if self._s["key"] else []}
            return {}
        return _call


class _SpySession:
    def __init__(self, account=_LAB):
        self._s = {"calls": [], "account": account, "user": False, "attached": False, "key": False}
    @property
    def calls(self): return self._s["calls"]
    def client(self, service, region_name=None): return _SpyClient(self._s)


def _inv(account=_LAB):
    h = AWS_ATTACH_USER_POLICY
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    return AttackInvocation(helper_id=h.id, ttp=ttp, target_host=account,
                            params={"test_user": "rampart-throwaway-test"},
                            plants_artifact=h.plants_artifact, ioc_hint=h.ioc_hint)


def _scope(account=_LAB):
    return Scope(tenant_id="t__DEMO", allowed_hosts=frozenset({account}), name="scope")


# --- AttachUserPolicy PROMOTED after privileged-narrow + LIVE proof (2026-06-15) --- #
def test_aws_attach_user_policy_promoted_after_scope():
    assert build_default_registry().get(AWS_ATTACH_USER_POLICY.id) is not None
    assert build_review_registry().get(AWS_ATTACH_USER_POLICY.id) is not None
    assert AWS_ATTACH_USER_POLICY.platform is Platform.CLOUD


# --- scope guard runs BEFORE any AWS call -------------------------------------- #
def test_scope_guard_blocks_out_of_scope_account_with_zero_aws_calls():
    spy = _SpySession()
    fw = AwsFramework(account_id=_LAB, region="eu-west-3", session=spy)
    # target a DIFFERENT account than the scope allows -> ScopeViolation, and NO boto3 call made
    with pytest.raises(ScopeViolation):
        fw.execute(_inv(account="999999999999"), _scope(account="999999999999_not_lab"))
    assert spy.calls == []          # nothing touched AWS before the guard


def test_live_caller_account_mismatch_is_refused():
    spy = _SpySession(account="222222222222")           # creds resolve to a NON-lab account
    fw = AwsFramework(account_id=_LAB, region="eu-west-3", session=spy)
    with pytest.raises(ScopeViolation):
        fw.execute(_inv(), _scope())
    assert spy.calls == ["get_caller_identity"]          # only the identity check, no mutation


# --- full lifecycle: warm/detonate/verify then ALWAYS revert + verify clean ----- #
def test_execute_detonates_and_reverts_in_scope():
    spy = _SpySession()
    fw = AwsFramework(account_id=_LAB, region="eu-west-3", session=spy)
    res = fw.execute(_inv(), _scope())
    assert res.success and res.artifact_confirmed_present is True
    assert "attach_user_policy" in spy.calls            # detonated
    assert "detach_user_policy" in spy.calls and "delete_user" in spy.calls  # reverted (cleanup)


def test_established_framework_only():
    # the detonator encodes ONE established technique with the documented eventName IOC
    assert AttachUserPolicy().technique_id == "T1098"
    assert AttachUserPolicy().ioc_event == "AttachUserPolicy"
    assert CreateAccessKey().technique_id == "T1098.001"
    assert CreateAccessKey().ioc_event == "CreateAccessKey"


def test_create_access_key_detonates_and_reverts():
    spy = _SpySession()
    fw = AwsFramework(account_id=_LAB, region="eu-west-3", session=spy)
    h = AWS_CREATE_ACCESS_KEY
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    inv = AttackInvocation(helper_id=h.id, ttp=ttp, target_host=_LAB, params={},
                           plants_artifact=h.plants_artifact, ioc_hint=h.ioc_hint)
    res = fw.execute(inv, _scope())
    assert res.success and res.artifact_confirmed_present is True
    assert "create_access_key" in spy.calls               # detonated
    assert "delete_access_key" in spy.calls and "delete_user" in spy.calls  # key + user reverted
    assert AWS_CREATE_ACCESS_KEY in build_review_registry()._by_id.values()


# --- CloudTrail grounding (hard invariant) + emit ------------------------------- #
def test_ground_cloudtrail_requires_observed_event():
    events = [{"eventName": "ListUsers"}, {"eventName": "AttachUserPolicy"}]
    assert ground_cloudtrail("AttachUserPolicy", events) == "AttachUserPolicy"
    # not observed -> refuse (no closed=True without a provable event)
    assert ground_cloudtrail("AttachUserPolicy", [{"eventName": "ListUsers"}]) is None
    # observed but errored (denied) -> not a successful detonation -> refuse
    assert ground_cloudtrail("AttachUserPolicy",
                             [{"eventName": "AttachUserPolicy", "errorCode": "AccessDenied"}]) is None


def test_emit_aws_cloudtrail_chains_on_base_and_narrows_eventname():
    xml = emit_aws_cloudtrail("AttachUserPolicy", "T1098", level=12)
    assert "<if_sid>80200</if_sid>" in xml               # base AWS rule (works for any eventName)
    assert '<field name="aws.source">cloudtrail</field>' in xml
    assert '<field name="aws.eventName">^AttachUserPolicy$</field>' in xml
    assert 'level="12"' in xml and "<id>T1098</id>" in xml


# --- breadth batch: 10 AWS helpers — promoted (default) vs still-review split ---- #
def test_aws_batch_helpers_promotion_split_and_resolvable():
    from rampart_engine.helpers.linux import _AWS_PROMOTED_EVENTS
    assert len(AWS_BATCH_HELPERS) == 10
    for h in AWS_BATCH_HELPERS:
        assert h.platform is Platform.CLOUD
        assert h.ioc_hint in _DETONATORS_BY_EVENT                     # every helper has a detonator
        assert build_review_registry().get(h.id) is not None         # review includes everything
        if h.ioc_hint in _AWS_PROMOTED_EVENTS:
            assert build_default_registry().get(h.id) is not None     # promoted 2026-06-15
        else:
            assert build_default_registry().get(h.id) is None         # still review (scope/recon pending)


def test_aws_addusertogroup_stays_review_no_clean_narrow():
    # AddUserToGroup: groupName is deployment-defined -> no universal privileged narrow -> not promoted.
    h = next(x for x in AWS_BATCH_HELPERS if x.ioc_hint == "AddUserToGroup")
    assert build_default_registry().get(h.id) is None
    assert build_review_registry().get(h.id) is not None


def test_create_user_lifecycle():
    spy = _SpySession()
    fw = AwsFramework(account_id=_LAB, region="eu-west-3", session=spy)
    h = next(x for x in AWS_BATCH_HELPERS if x.ioc_hint == "CreateUser")
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    inv = AttackInvocation(helper_id=h.id, ttp=ttp, target_host=_LAB, params={},
                           plants_artifact=h.plants_artifact, ioc_hint=h.ioc_hint)
    res = fw.execute(inv, _scope())
    assert res.success and res.artifact_confirmed_present is True
    assert "create_user" in spy.calls and "delete_user" in spy.calls   # detonated + reverted


def test_readonly_discovery_is_non_planter():
    spy = _SpySession()
    fw = AwsFramework(account_id=_LAB, region="eu-west-3", session=spy)
    h = next(x for x in AWS_BATCH_HELPERS if x.ioc_hint == "ListGroups")
    assert h.plants_artifact is False
    ttp = TTP(h.technique_id, h.technique_name, h.platform, h.attack_type)
    inv = AttackInvocation(helper_id=h.id, ttp=ttp, target_host=_LAB, params={},
                           plants_artifact=False, ioc_hint=h.ioc_hint)
    res = fw.execute(inv, _scope())
    assert res.success and "list_groups" in spy.calls


# --- privileged narrow + AWS recon-burst (consolidation 2026-06-15) ------------- #
def test_ground_cloudtrail_narrowed_requires_privileged_target():
    from rampart_engine.rules.shapes import ground_cloudtrail_narrowed
    admin = [{"eventName": "AttachUserPolicy",
              "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}]
    g = ground_cloudtrail_narrowed("AttachUserPolicy", admin)
    assert g is not None and g[1] == "aws.requestParameters.policyArn"
    # a benign (non-privileged) attach must NOT ground -> no false closure on routine admin work
    benign = [{"eventName": "AttachUserPolicy",
               "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}}]
    assert ground_cloudtrail_narrowed("AttachUserPolicy", benign) is None
    # PutUserPolicy: permissive inline doc grounds; a scoped doc does not
    perm = [{"eventName": "PutUserPolicy", "requestParameters": {"policyDocument":
             '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'}}]
    assert ground_cloudtrail_narrowed("PutUserPolicy", perm) is not None
    scoped = [{"eventName": "PutUserPolicy", "requestParameters": {"policyDocument":
               '{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}'}}]
    assert ground_cloudtrail_narrowed("PutUserPolicy", scoped) is None


def test_emit_aws_cloudtrail_privileged_narrow():
    from rampart_engine.rules.shapes import aws_narrow_for
    xml = emit_aws_cloudtrail("AttachUserPolicy", "T1098", level=12, narrow=aws_narrow_for("AttachUserPolicy"))
    assert '<field name="aws.eventName">^AttachUserPolicy$</field>' in xml
    assert '<field name="aws.requestParameters.policyArn" type="pcre2">' in xml
    assert "AdministratorAccess" in xml and "(privileged)" in xml


def test_emit_aws_recon_burst():
    from rampart_engine.rules.emit_wazuh import emit_aws_recon_burst
    xml = emit_aws_recon_burst(["ListGroups", "DescribeInstances", "GetAccountAuthorizationDetails"],
                               threshold=3, base_id=100200)
    assert xml.count('level="2"') == 3 and xml.count("<group>rampart_aws_recon,</group>") == 3
    assert "<if_matched_group>rampart_aws_recon</if_matched_group>" in xml
    assert 'frequency="2"' in xml                          # max(2, 3-1)
    assert "<same_field>aws.userIdentity.arn</same_field>" in xml
    assert "rampart_aws_recon_burst," in xml and 'id="100203"' in xml
