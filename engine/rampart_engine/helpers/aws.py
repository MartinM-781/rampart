"""AWS / cloud helpers — 2nd specialization (2026-06-14).

Clean-room reconstruction: each helper wraps an ESTABLISHED, documented, reversible AWS API
performed via the official SDK (boto3) through :class:`AwsFramework` — RAMPART orchestrates the
framework, never implements an exploit. Detection telemetry = CloudTrail, ingested by the Wazuh
``aws-s3`` wodle (see tools/sync_wazuh_aws_wodle.py); the IOC is the CloudTrail ``eventName``.

UNDER REVIEW — registered in ``build_review_registry`` only, proven LIVE behind the human
checkpoint, never the product default. Lab account ONLY (scope guard); nothing uses created creds.
"""
from __future__ import annotations

from ..core.models import AttackType, Platform
from .registry import Helper, ParamSpec

# T1098 (Privilege Escalation / Persistence) — IAM PRIVILEGE ESCALATION via AttachUserPolicy.
# PLANTER: warms a THROWAWAY IAM user (no credentials -> cannot authenticate -> the admin policy
# is inert), detonates AttachUserPolicy(AdministratorAccess), then reverts (detach + delete user),
# verified gone (detonator verify_absent). NO credential is ever created or used. Detection =
# CloudTrail eventName AttachUserPolicy (grounded on the OBSERVED event). The scope guard restricts
# every API call to the lab account. SAFE + reversible; the IOC is the privilege-grant action.
AWS_ATTACH_USER_POLICY = Helper(
    id="aws.privilege_escalation.attach_user_policy",
    platform=Platform.CLOUD,
    attack_type=AttackType.PRIVILEGE_ESCALATION,
    technique_id="T1098",
    technique_name="Account Manipulation: IAM Privilege Escalation (AttachUserPolicy)",
    framework="aws_boto3",
    framework_ref="boto3/IAM AttachUserPolicy (official AWS SDK — documented, reversible admin API)",
    params=(
        ParamSpec("target_host", "host", required=True),  # the LAB ACCOUNT ID (scope-guard allow-list)
        ParamSpec("test_user", "str", required=False, default="rampart-throwaway-t1098"),
        ParamSpec("policy_arn", "str", required=False,
                  default="arn:aws:iam::aws:policy/AdministratorAccess"),
    ),
    description="Escalate IAM privileges by attaching AdministratorAccess to a THROWAWAY user via "
                "the official AWS SDK (boto3 AttachUserPolicy). PLANTER: warms a credential-less "
                "throwaway user (inert), detonates, then reverts (detach + delete), verified gone. "
                "NO credential created/used. Detection = CloudTrail eventName AttachUserPolicy "
                "(grounded on the observed event). SCOPE (honest): detects the IAM policy-attachment "
                "privilege-grant IOC (T1098), not all account manipulation. Lab account ONLY "
                "(scope guard restricts every API call).",
    plants_artifact=True, ioc_hint="AttachUserPolicy",
)


# T1098.001 (Persistence) — ADDITIONAL CLOUD CREDENTIALS via CreateAccessKey. PLANTER: warms a
# THROWAWAY user, detonates CreateAccessKey (a long-term credential = persistence IOC), then
# reverts (delete the key + user), verified gone. The created secret is DISCARDED and NEVER used
# (mandate: no real use of created credentials — created + deleted only). Detection = CloudTrail
# eventName CreateAccessKey (grounded). Lab account ONLY (scope guard). SAFE + reversible.
AWS_CREATE_ACCESS_KEY = Helper(
    id="aws.persistence.create_access_key",
    platform=Platform.CLOUD,
    attack_type=AttackType.PERSISTENCE,
    technique_id="T1098.001",
    technique_name="Account Manipulation: Additional Cloud Credentials (CreateAccessKey)",
    framework="aws_boto3",
    framework_ref="boto3/IAM CreateAccessKey (official AWS SDK — documented, reversible admin API)",
    params=(
        ParamSpec("target_host", "host", required=True),  # the LAB ACCOUNT ID (scope-guard allow-list)
        ParamSpec("test_user", "str", required=False, default="rampart-throwaway-t1098-001"),
    ),
    description="Establish IAM persistence by creating an access key for a THROWAWAY user via the "
                "official AWS SDK (boto3 CreateAccessKey). PLANTER: warms the user, detonates, then "
                "reverts (delete key + user), verified gone. The secret is DISCARDED and NEVER used "
                "(created + deleted only). Detection = CloudTrail eventName CreateAccessKey (grounded "
                "on the observed event). SCOPE (honest): detects the access-key-creation persistence "
                "IOC (T1098.001), not all credential addition. Lab account ONLY (scope guard).",
    plants_artifact=True, ioc_hint="CreateAccessKey",
)


# Breadth batch (2026-06-14) — 10 more AWS techniques, each an ESTABLISHED documented reversible
# API (boto3) detonated via AwsFramework, detected on its CloudTrail eventName. Built from one
# table to stay DRY; every helper is review-only, lab-account-scoped, reversible.
# (id_suffix, tactic_pkg, technique_id, technique_name, AttackType, eventName, planter, scope_note)
_AWS_BATCH = [
    ("create_user", "persistence", "T1136.003", "Create Account: Cloud Account (CreateUser)",
     AttackType.PERSISTENCE, "CreateUser", True,
     "the IAM user-creation persistence IOC, not all account creation"),
    ("put_user_policy", "privilege_escalation", "T1098",
     "Account Manipulation: Inline Policy Privilege Escalation (PutUserPolicy)",
     AttackType.PRIVILEGE_ESCALATION, "PutUserPolicy", True,
     "the inline-policy privilege grant IOC (PutUserPolicy), not all account manipulation"),
    ("create_login_profile", "persistence", "T1098",
     "Account Manipulation: Console Login Profile (CreateLoginProfile)",
     AttackType.PERSISTENCE, "CreateLoginProfile", True,
     "the console-login-profile backdoor IOC (password never used), not all account manipulation"),
    ("add_user_to_group", "privilege_escalation", "T1098",
     "Account Manipulation: Group Membership (AddUserToGroup)",
     AttackType.PRIVILEGE_ESCALATION, "AddUserToGroup", True,
     "the add-user-to-group manipulation IOC, not all account manipulation"),
    ("create_policy_version", "privilege_escalation", "T1548.005",
     "Abuse Elevation Control: Policy Version Privilege Escalation (CreatePolicyVersion)",
     AttackType.PRIVILEGE_ESCALATION, "CreatePolicyVersion", True,
     "the set-default-policy-version privilege-escalation IOC, not all elevation abuse"),
    ("stop_logging", "defense_evasion", "T1562.008", "Disable Cloud Logs (StopLogging)",
     AttackType.DEFENSE_EVASION, "StopLogging", True,
     "the CloudTrail StopLogging defense-evasion IOC (throwaway trail; telemetry trail protected)"),
    ("update_trail", "defense_evasion", "T1562.008", "Modify Cloud Logs (UpdateTrail)",
     AttackType.DEFENSE_EVASION, "UpdateTrail", True,
     "the CloudTrail UpdateTrail logging-tamper IOC (throwaway trail; telemetry trail protected)"),
    ("cloud_account_discovery", "discovery", "T1087.004",
     "Cloud Account Discovery (GetAccountAuthorizationDetails)",
     AttackType.DISCOVERY, "GetAccountAuthorizationDetails", False,
     "the IAM full-enumeration recon IOC (read-only; FP-prone standalone, value when correlated)"),
    ("cloud_groups_discovery", "discovery", "T1069.003",
     "Permission Groups Discovery: Cloud Groups (ListGroups)",
     AttackType.DISCOVERY, "ListGroups", False,
     "the cloud-groups enumeration recon IOC (read-only; FP-prone standalone)"),
    ("cloud_infra_discovery", "discovery", "T1580", "Cloud Infrastructure Discovery (DescribeInstances)",
     AttackType.DISCOVERY, "DescribeInstances", False,
     "the EC2 infrastructure enumeration recon IOC (read-only; FP-prone standalone)"),
]

AWS_BATCH_HELPERS = [
    Helper(
        id=f"aws.{pkg}.{suffix}",
        platform=Platform.CLOUD, attack_type=atype,
        technique_id=tid, technique_name=name,
        framework="aws_boto3",
        framework_ref=f"boto3/{event} (official AWS SDK — documented, reversible admin API)",
        params=(ParamSpec("target_host", "host", required=True),),  # the LAB ACCOUNT ID (scope allow-list)
        description=(f"Detonate the established {event} API via the official AWS SDK (boto3) on a "
                     f"throwaway target, reverted + verified. Detection = CloudTrail eventName "
                     f"{event} (grounded on the observed event). SCOPE (honest): detects {scope}. "
                     f"Lab account ONLY (scope guard restricts every API call); reversible."),
        plants_artifact=planter, ioc_hint=event,
    )
    for (suffix, pkg, tid, name, atype, event, planter, scope) in _AWS_BATCH
]
