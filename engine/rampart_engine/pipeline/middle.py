"""Deterministic middle layer (between the two LLM stages).

This is the auditable seam: regex / force-mappings normalize the LLM's
classification, anchor it on ATT&CK, and resolve the helper. Nothing here is an
LLM call — everything is `_meta.source = deterministic`.
"""
from __future__ import annotations

from typing import Optional

from ..core.models import AttackType, Platform

_PLATFORM_KEYWORDS: dict[Platform, list[str]] = {
    Platform.LINUX: ["linux", "ssh", "sshd", "auth.log", "syslog", "pam", "unix"],
    Platform.WINDOWS: ["windows", "powershell", "eventcode", "sysmon", "4625", "evtx",
                       "active directory", "domain controller", "net user", "net group",
                       "/domain", "4688", "win.eventdata", "domain admins", "add-adgroupmember",
                       "new-aduser", "4720", "4728"],
    Platform.CLOUD: ["aws", "cloudtrail", "azure", "gcp", "s3", "iam", "okta"],
}

# Force-mapping technique -> tactic family (sub-technique falls back to its base).
_TECHNIQUE_FAMILY: dict[str, AttackType] = {
    "T1110": AttackType.CREDENTIAL_ACCESS,
    "T1110.001": AttackType.CREDENTIAL_ACCESS,
    "T1110.003": AttackType.CREDENTIAL_ACCESS,
}


def normalize_platform(text: str, hint: Optional[str] = None) -> Platform:
    if hint:
        try:
            return Platform(hint)
        except ValueError:
            pass
    low = (text or "").lower()
    for platform, keywords in _PLATFORM_KEYWORDS.items():
        if any(k in low for k in keywords):
            return platform
    return Platform.LINUX  # lab default


def resolve_attack_type(technique_id: str) -> Optional[AttackType]:
    if not technique_id:
        return None
    base = technique_id.split(".")[0]
    return _TECHNIQUE_FAMILY.get(technique_id) or _TECHNIQUE_FAMILY.get(base)
