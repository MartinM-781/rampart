"""Clean-room AWS attack framework — the cloud analog of AtomicRedTeamFramework.

RAMPART only *orchestrates* an ESTABLISHED framework: here the **official AWS SDK (boto3)**.
The "techniques" are DOCUMENTED, benign, REVERSIBLE admin APIs (AttachUserPolicy, CreateAccessKey,
StopLogging) — the MITRE cloud techniques performed through the official SDK, NEVER custom exploit
or evasion code. Each technique is a fixed, audited *detonator* (the technique IS the documented
API sequence); the LLM never picks or writes it.

Lifecycle mirrors ART: **warm** (set up a throwaway target) -> **detonate** (the technique API)
-> **revert** (undo, ALWAYS, in finally) -> verify. A deterministic **scope guard** runs BEFORE
any AWS call and refuses anything outside the authorized LAB account (the "only the DC" analog),
with a live defence-in-depth check that the caller identity IS that account.

The resulting CloudTrail event is read back through the SIEM (the aws-s3 wodle), so ``events`` is
empty here and ``attempts`` records the detonation — same contract as the ART framework.
"""
from __future__ import annotations

import time
from typing import Optional

from ..core.models import AttackInvocation, ExecutionResult, Scope
from ..scope.guard import ScopeGuard, ScopeViolation


class AwsTechnique:
    """A fixed, audited detonator: warm/detonate/revert + non-vacancy verify. Subclasses encode
    ONE established MITRE technique as documented boto3 calls. ``ioc_event`` is the CloudTrail
    eventName the detonation produces (the detection IOC, grounded later on the OBSERVED event)."""
    technique_id: str = ""
    ioc_event: str = ""

    def warm(self, fw: "AwsFramework", ctx: dict) -> None: ...
    def detonate(self, fw: "AwsFramework", ctx: dict) -> None: ...
    def verify_present(self, fw: "AwsFramework", ctx: dict) -> bool: ...
    def revert(self, fw: "AwsFramework", ctx: dict) -> None: ...
    def verify_absent(self, fw: "AwsFramework", ctx: dict) -> bool: ...


def _safe_delete_user(iam, user: str) -> None:
    """Empty + delete an IAM user idempotently (AWS refuses to delete a non-empty user).
    Detaches managed policies, removes inline policies, deletes access keys + login profile."""
    try:
        iam.get_user(UserName=user)
    except Exception:
        return  # already gone
    for p in iam.list_attached_user_policies(UserName=user).get("AttachedPolicies", []):
        try: iam.detach_user_policy(UserName=user, PolicyArn=p["PolicyArn"])
        except Exception: pass
    for name in iam.list_user_policies(UserName=user).get("PolicyNames", []):
        try: iam.delete_user_policy(UserName=user, PolicyName=name)
        except Exception: pass
    for k in iam.list_access_keys(UserName=user).get("AccessKeyMetadata", []):
        try: iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
        except Exception: pass
    try: iam.delete_login_profile(UserName=user)
    except Exception: pass
    try: iam.delete_user(UserName=user)
    except Exception: pass


class AttachUserPolicy(AwsTechnique):
    """T1098 Account Manipulation — IAM privilege escalation. warm: create a THROWAWAY user (no
    credentials -> cannot authenticate -> the attached admin policy is inert). detonate: attach a
    high-privilege managed policy (AdministratorAccess) = the priv-esc IOC. revert: detach + delete.
    NO credential is ever created or used (mandate-safe). CloudTrail eventName = AttachUserPolicy."""
    technique_id = "T1098"
    ioc_event = "AttachUserPolicy"

    def warm(self, fw, ctx):
        iam = fw.client("iam")
        _safe_delete_user(iam, ctx["user"])                     # idempotent clean slate
        iam.create_user(UserName=ctx["user"], Tags=[{"Key": "rampart", "Value": "throwaway"}])

    def detonate(self, fw, ctx):
        fw.client("iam").attach_user_policy(UserName=ctx["user"], PolicyArn=ctx["policy_arn"])

    def verify_present(self, fw, ctx):
        pols = fw.client("iam").list_attached_user_policies(UserName=ctx["user"]).get("AttachedPolicies", [])
        return any(p["PolicyArn"] == ctx["policy_arn"] for p in pols)

    def revert(self, fw, ctx):
        iam = fw.client("iam")
        try: iam.detach_user_policy(UserName=ctx["user"], PolicyArn=ctx["policy_arn"])
        except Exception: pass
        _safe_delete_user(iam, ctx["user"])

    def verify_absent(self, fw, ctx):
        try:
            fw.client("iam").get_user(UserName=ctx["user"]); return False
        except Exception:
            return True


class CreateAccessKey(AwsTechnique):
    """T1098.001 Additional Cloud Credentials — IAM persistence. warm: create a THROWAWAY user.
    detonate: CreateAccessKey for it (a long-term credential = the persistence IOC). The returned
    secret is DISCARDED and NEVER used (mandate-safe: created + deleted, never authenticated with).
    revert: delete the key(s) + the user. CloudTrail eventName = CreateAccessKey."""
    technique_id = "T1098.001"
    ioc_event = "CreateAccessKey"

    def warm(self, fw, ctx):
        iam = fw.client("iam")
        _safe_delete_user(iam, ctx["user"])
        iam.create_user(UserName=ctx["user"], Tags=[{"Key": "rampart", "Value": "throwaway"}])

    def detonate(self, fw, ctx):
        # The secret is intentionally NOT captured/used — only its creation (the IOC) matters.
        fw.client("iam").create_access_key(UserName=ctx["user"])

    def verify_present(self, fw, ctx):
        return bool(fw.client("iam").list_access_keys(UserName=ctx["user"]).get("AccessKeyMetadata", []))

    def revert(self, fw, ctx):
        _safe_delete_user(fw.client("iam"), ctx["user"])      # deletes access keys, then the user

    def verify_absent(self, fw, ctx):
        try:
            fw.client("iam").get_user(UserName=ctx["user"]); return False
        except Exception:
            return True


def _delete_policy_all_versions(iam, arn: str) -> None:
    try:
        iam.get_policy(PolicyArn=arn)
    except Exception:
        return
    for v in iam.list_policy_versions(PolicyArn=arn).get("Versions", []):
        if not v["IsDefaultVersion"]:
            try: iam.delete_policy_version(PolicyArn=arn, VersionId=v["VersionId"])
            except Exception: pass
    try: iam.delete_policy(PolicyArn=arn)
    except Exception: pass


_BENIGN_DOC = '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
_PERMISSIVE_DOC = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'


class _IamUserTechnique(AwsTechnique):
    """Base for IAM techniques that warm a throwaway USER, detonate one documented API, and revert
    by deleting the user (which _safe_delete_user empties first). Subclasses set ``ioc_event`` +
    ``_do`` (the detonation) + ``_present`` (verify the artifact)."""
    def warm(self, fw, ctx):
        iam = fw.client("iam"); _safe_delete_user(iam, ctx["user"])
        iam.create_user(UserName=ctx["user"], Tags=[{"Key": "rampart", "Value": "throwaway"}])
    def detonate(self, fw, ctx): self._do(fw.client("iam"), ctx)
    def verify_present(self, fw, ctx): return self._present(fw.client("iam"), ctx)
    def revert(self, fw, ctx): _safe_delete_user(fw.client("iam"), ctx["user"])
    def verify_absent(self, fw, ctx):
        try: fw.client("iam").get_user(UserName=ctx["user"]); return False
        except Exception: return True
    def _do(self, iam, ctx): ...
    def _present(self, iam, ctx): return True


class CreateUser(_IamUserTechnique):
    """T1136.003 Create Account: Cloud Account — IAM user creation (persistence)."""
    technique_id = "T1136.003"; ioc_event = "CreateUser"
    def warm(self, fw, ctx): _safe_delete_user(fw.client("iam"), ctx["user"])  # create is the detonation
    def detonate(self, fw, ctx):
        fw.client("iam").create_user(UserName=ctx["user"], Tags=[{"Key": "rampart", "Value": "throwaway"}])
    def _present(self, iam, ctx):
        try: iam.get_user(UserName=ctx["user"]); return True
        except Exception: return False


class PutUserPolicy(_IamUserTechnique):
    """T1098 Account Manipulation — inline admin policy on a user (privilege escalation)."""
    technique_id = "T1098"; ioc_event = "PutUserPolicy"
    def _do(self, iam, ctx):
        iam.put_user_policy(UserName=ctx["user"], PolicyName=ctx["inline_policy_name"],
                            PolicyDocument=_PERMISSIVE_DOC)
    def _present(self, iam, ctx):
        return ctx["inline_policy_name"] in iam.list_user_policies(UserName=ctx["user"]).get("PolicyNames", [])


class CreateLoginProfile(_IamUserTechnique):
    """T1098 Account Manipulation — add a console login profile (password) to a user (persistence/
    backdoor). The password is NEVER used (no console login); the user is deleted on revert."""
    technique_id = "T1098"; ioc_event = "CreateLoginProfile"
    def _do(self, iam, ctx):
        iam.create_login_profile(UserName=ctx["user"], Password=ctx["password"], PasswordResetRequired=False)
    def _present(self, iam, ctx):
        try: iam.get_login_profile(UserName=ctx["user"]); return True
        except Exception: return False


class AddUserToGroup(_IamUserTechnique):
    """T1098 Account Manipulation — add a user to a (throwaway) group (membership manipulation)."""
    technique_id = "T1098"; ioc_event = "AddUserToGroup"
    def warm(self, fw, ctx):
        iam = fw.client("iam"); _safe_delete_user(iam, ctx["user"])
        iam.create_user(UserName=ctx["user"], Tags=[{"Key": "rampart", "Value": "throwaway"}])
        try: iam.create_group(GroupName=ctx["group"])
        except Exception: pass
    def _do(self, iam, ctx): iam.add_user_to_group(GroupName=ctx["group"], UserName=ctx["user"])
    def _present(self, iam, ctx):
        return any(g["GroupName"] == ctx["group"]
                   for g in iam.list_groups_for_user(UserName=ctx["user"]).get("Groups", []))
    def revert(self, fw, ctx):
        iam = fw.client("iam")
        try: iam.remove_user_from_group(GroupName=ctx["group"], UserName=ctx["user"])
        except Exception: pass
        _safe_delete_user(iam, ctx["user"])
        try: iam.delete_group(GroupName=ctx["group"])
        except Exception: pass


class CreatePolicyVersion(AwsTechnique):
    """T1548.005 — set a new DEFAULT version on a (throwaway, unattached) managed policy that
    broadens permissions (privilege escalation via policy version). The policy is attached to
    NOTHING (inert). warm: create the policy (benign deny-all). revert: delete all versions + policy."""
    technique_id = "T1548.005"; ioc_event = "CreatePolicyVersion"
    def warm(self, fw, ctx):
        iam = fw.client("iam"); _delete_policy_all_versions(iam, ctx["managed_policy_arn"])
        iam.create_policy(PolicyName=ctx["managed_policy_name"], PolicyDocument=_BENIGN_DOC,
                          Tags=[{"Key": "rampart", "Value": "throwaway"}])
    def detonate(self, fw, ctx):
        fw.client("iam").create_policy_version(PolicyArn=ctx["managed_policy_arn"],
                                               PolicyDocument=_PERMISSIVE_DOC, SetAsDefault=True)
    def verify_present(self, fw, ctx):
        return len(fw.client("iam").list_policy_versions(PolicyArn=ctx["managed_policy_arn"]).get("Versions", [])) > 1
    def revert(self, fw, ctx): _delete_policy_all_versions(fw.client("iam"), ctx["managed_policy_arn"])
    def verify_absent(self, fw, ctx):
        try: fw.client("iam").get_policy(PolicyArn=ctx["managed_policy_arn"]); return False
        except Exception: return True


class _TrailTechnique(AwsTechnique):
    """Base for CloudTrail-tampering techniques (T1562.008). HARD GUARD: refuses to touch the
    PROTECTED telemetry trail — only the throwaway trail. Snapshots + restores original state."""
    def _guard(self, ctx):
        if ctx["trail"] == ctx["protected_trail"]:
            raise ScopeViolation(f"refusing to tamper with the protected telemetry trail {ctx['trail']!r}")


class StopLogging(_TrailTechnique):
    """T1562.008 Disable Cloud Logs — StopLogging on a THROWAWAY trail. The StopLogging event is
    itself recorded by the (protected) telemetry trail -> detectable. Snapshots original logging
    state and restores it on revert (never touches the telemetry trail)."""
    technique_id = "T1562.008"; ioc_event = "StopLogging"
    def warm(self, fw, ctx):
        self._guard(ctx); ct = fw.client("cloudtrail")
        ctx["_was_logging"] = bool(ct.get_trail_status(Name=ctx["trail"]).get("IsLogging"))
        ct.start_logging(Name=ctx["trail"])              # ensure logging so the stop is meaningful
    def detonate(self, fw, ctx): fw.client("cloudtrail").stop_logging(Name=ctx["trail"])
    def verify_present(self, fw, ctx):
        return not fw.client("cloudtrail").get_trail_status(Name=ctx["trail"]).get("IsLogging")
    def revert(self, fw, ctx):
        ct = fw.client("cloudtrail")
        if ctx.get("_was_logging"): ct.start_logging(Name=ctx["trail"])
        else: ct.stop_logging(Name=ctx["trail"])         # restore the original (off) state
    def verify_absent(self, fw, ctx):
        cur = bool(fw.client("cloudtrail").get_trail_status(Name=ctx["trail"]).get("IsLogging"))
        return cur == bool(ctx.get("_was_logging"))       # restored to the state we found


class UpdateTrail(_TrailTechnique):
    """T1562.008 Modify Cloud Logs — UpdateTrail on a THROWAWAY trail (toggle global-service
    events = a logging-coverage tamper). Snapshots + restores the original setting."""
    technique_id = "T1562.008"; ioc_event = "UpdateTrail"
    def warm(self, fw, ctx):
        self._guard(ctx)
        trails = fw.client("cloudtrail").describe_trails(trailNameList=[ctx["trail"]]).get("trailList", [])
        ctx["_orig_global"] = bool(trails[0].get("IncludeGlobalServiceEvents", True)) if trails else True
    def detonate(self, fw, ctx):
        fw.client("cloudtrail").update_trail(Name=ctx["trail"],
                                             IncludeGlobalServiceEvents=not ctx["_orig_global"])
    def verify_present(self, fw, ctx): return True       # the UpdateTrail call is the IOC
    def revert(self, fw, ctx):
        fw.client("cloudtrail").update_trail(Name=ctx["trail"],
                                             IncludeGlobalServiceEvents=ctx.get("_orig_global", True))
    def verify_absent(self, fw, ctx): return True


class _ReadOnlyTechnique(AwsTechnique):
    """Discovery techniques: a single READ-ONLY API. NON-PLANTER (no warm/revert, nothing left).
    Honest scope: low-severity recon (FP-prone standalone; high value CORRELATED)."""
    def warm(self, fw, ctx): ...
    def revert(self, fw, ctx): ...
    def verify_present(self, fw, ctx): return True
    def verify_absent(self, fw, ctx): return True


class CloudAccountDiscovery(_ReadOnlyTechnique):
    technique_id = "T1087.004"; ioc_event = "GetAccountAuthorizationDetails"
    def detonate(self, fw, ctx): fw.client("iam").get_account_authorization_details(MaxItems=1)


class CloudGroupsDiscovery(_ReadOnlyTechnique):
    technique_id = "T1069.003"; ioc_event = "ListGroups"
    def detonate(self, fw, ctx): fw.client("iam").list_groups(MaxItems=10)


class CloudInfraDiscovery(_ReadOnlyTechnique):
    technique_id = "T1580"; ioc_event = "DescribeInstances"
    def detonate(self, fw, ctx): fw.client("ec2").describe_instances(MaxResults=5)


# Fixed, audited detonator registry (the cloud analog of the ART atomic catalog). Keyed by a
# (technique_id, eventName) pair because several T1098 / T1562.008 variants share a technique id
# but have DISTINCT CloudTrail IOCs; the LLM never selects or authors these.
_DETONATOR_LIST = [
    AttachUserPolicy(), CreateAccessKey(), CreateUser(), PutUserPolicy(), CreateLoginProfile(),
    AddUserToGroup(), CreatePolicyVersion(), StopLogging(), UpdateTrail(),
    CloudAccountDiscovery(), CloudGroupsDiscovery(), CloudInfraDiscovery(),
]
_DETONATORS: dict[str, AwsTechnique] = {t.technique_id: t for t in _DETONATOR_LIST}
_DETONATORS_BY_EVENT: dict[str, AwsTechnique] = {t.ioc_event: t for t in _DETONATOR_LIST}


class AwsFramework:
    """Orchestrates boto3 detonators against the LAB account ONLY. ``session`` is injectable
    (tests pass a spy/fake; production uses a real boto3 session from the ambient AWS_* creds)."""
    name = "aws_boto3"

    def __init__(self, account_id: str, region: str, session=None,
                 detonators: Optional[dict] = None) -> None:
        self.account_id = str(account_id)
        self.region = region
        self._session = session
        self.detonators = detonators if detonators is not None else _DETONATORS

    def client(self, service: str):
        if self._session is None:
            import boto3
            self._session = boto3.Session()
        return self._session.client(service, region_name=self.region)

    def _assert_lab_account(self) -> None:
        """Defence-in-depth: the LIVE caller identity MUST be the authorized lab account, so a
        mis-set credential can never mutate a different account."""
        acct = self.client("sts").get_caller_identity()["Account"]
        if str(acct) != self.account_id:
            raise ScopeViolation(f"caller account {acct} != authorized lab account {self.account_id}")

    def _ctx(self, invocation: AttackInvocation) -> dict:
        import os
        params = invocation.params or {}
        slug = (invocation.ttp.technique_id or "x").lower().replace(".", "-")
        prefix = params.get("test_user") or f"rampart-throwaway-{slug}"
        mp = f"rampart-throwaway-policy-{slug}"
        return {
            "user": prefix,
            "group": f"rampart-throwaway-grp-{slug}",
            "policy_arn": params.get("policy_arn", "arn:aws:iam::aws:policy/AdministratorAccess"),
            "inline_policy_name": "rampart-inline",
            "managed_policy_name": mp,
            "managed_policy_arn": f"arn:aws:iam::{self.account_id}:policy/{mp}",
            # Trail techniques operate ONLY on a THROWAWAY trail; the telemetry trail is PROTECTED.
            "trail": params.get("trail") or os.environ.get("AWS_THROWAWAY_TRAIL", "siem-test-trail"),
            "protected_trail": os.environ.get("AWS_PROTECTED_TRAIL", "siemtester-trail"),
            "password": os.environ.get("AWS_TEST_PASSWORD", "Rampart-Throwaway-Pw-2026!xZ"),
        }

    def execute(self, invocation: AttackInvocation, scope: Scope,
                label: str = "initial") -> ExecutionResult:
        # SCOPE GUARD FIRST — deterministic, NO AWS call before it passes (account must be the
        # only allowed "host"). Defence in depth: then assert the live caller IS that account.
        ScopeGuard().assert_in_scope(invocation, scope)
        # Resolve by the eventName IOC (invocation.ioc_hint) first — several techniques share a
        # technique id (T1098 / T1562.008) but have DISTINCT CloudTrail events; fall back to id.
        det = _DETONATORS_BY_EVENT.get(invocation.ioc_hint) or self.detonators.get(invocation.ttp.technique_id)
        if det is None:
            raise ValueError(f"no audited AWS detonator for {invocation.ttp.technique_id}/{invocation.ioc_hint}")
        self._assert_lab_account()
        ctx = self._ctx(invocation)
        started = time.time()
        confirmed_present: Optional[bool] = None
        ok = False
        try:
            det.warm(self, ctx)
            det.detonate(self, ctx)
            ok = True
            if invocation.plants_artifact:
                confirmed_present = det.verify_present(self, ctx)
                if confirmed_present is False:
                    raise RuntimeError(
                        "verify_present did NOT detect the detonated artifact — VACANT verify or "
                        "the detonation silently failed; a later 'clean' verdict would be meaningless")
        finally:
            # Cleanup ALWAYS (revert), then verify the lab is clean (fail-closed).
            det.revert(self, ctx)
            if invocation.plants_artifact and not det.verify_absent(self, ctx):
                raise RuntimeError("revert verification failed — artifact still present in the lab account")
        ended = time.time()
        return ExecutionResult(invocation=invocation, host=invocation.target_host, started_at=started,
                               ended_at=ended, events=[], success=ok, framework=self.name,
                               label=label, attempts=1, artifact_confirmed_present=confirmed_present)
