"""Offline tests for the real adapters: Wazuh parsing/deploy flow + ART command.

No network: a fake HTTP transport and a fake runner exercise the logic.
"""
import json

import pytest

from rampart_engine.config import ConfigError, RampartConfig
from rampart_engine.core.models import (AttackInvocation, AttackType, Platform, Scope, TTP)
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework, RunResult
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.rules.ir import Correlation, RuleIR
from rampart_engine.siem.wazuh import WazuhConnector, parse_alert_hits, parse_rule_items

ENV = {
    "WAZUH_API_URL": "https://wz:55000", "WAZUH_API_USER": "u", "WAZUH_API_PASSWORD": "p",
    "WAZUH_INDEXER_URL": "https://wz:9200", "WAZUH_INDEXER_USER": "iu", "WAZUH_INDEXER_PASSWORD": "ip",
    "WAZUH_RULES_FILENAME": "rampart_generated.xml",
    "TARGET_HOST": "lab-ssh-01", "TARGET_SSH_USER": "root",
    "ART_INVOKE_CMD": "pwsh -Command Invoke-AtomicTest", "ART_ATOMICS_PATH": "/opt/atomics",
}


def test_parse_alert_hits_extracts_technique():
    hits = [{"_id": "a1", "_source": {
        "rule": {"id": "100101", "level": 12, "mitre": {"id": ["T1110.001"]}, "description": "bf"},
        "agent": {"name": "lab-ssh-01"}, "data": {"srcip": "10.0.66.66"}}}]
    alerts = parse_alert_hits(hits, "lab-ssh-01")
    assert alerts[0].technique_id == "T1110.001"
    assert alerts[0].level == 12
    assert alerts[0].fields.get("srcip") == "10.0.66.66"


def test_parse_rule_items():
    rules = parse_rule_items([{"id": "5712", "level": 10, "frequency": 8,
                               "mitre": {"id": ["T1110.001"]}}])
    assert rules[0].technique_id == "T1110.001"
    assert rules[0].frequency == 8


class _FakeTransport:
    def __init__(self):
        self.calls = []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url))
        if url.endswith("/security/user/authenticate"):
            return 200, json.dumps({"data": {"token": "TKN"}})
        if "/rules/files/" in url:
            return 200, json.dumps({"error": 0})
        if url.endswith("/manager/restart"):
            return 200, json.dumps({"error": 0})
        return 404, "{}"


def test_wazuh_deploy_flow_authenticates_uploads_restarts():
    cfg = RampartConfig(ENV).wazuh()
    transport = _FakeTransport()
    wz = WazuhConnector(cfg, build_ssh_schema("standard"), "tenant__DEMO", transport=transport)
    ir = RuleIR(title="t", technique_id="T1110.001", logsource={}, detection={"selection": {}},
                correlation=Correlation("event_count", "src_ip", 5, 120))
    result = wz.deploy_rule(ir, "<group></group>\n")
    assert result.ok is True
    urls = " ".join(u for _, u in transport.calls)
    assert "authenticate" in urls
    assert "/rules/files/rampart_generated.xml" in urls
    assert "manager/restart" in urls


def test_art_adapter_is_orchestration_only():
    cfg = RampartConfig(ENV)
    ran = AtomicRedTeamFramework(cfg.art(), cfg.target(),
                                 runner=type("R", (), {"run": lambda self, a, timeout=180: RunResult(ok=True)})())
    inv = AttackInvocation(
        helper_id="linux.credential_access.ssh_password_guessing",
        ttp=TTP("T1110.001", "SSH bf", Platform.LINUX, AttackType.CREDENTIAL_ACCESS),
        target_host="lab-ssh-01", params={"username": "root", "attempts": 5})
    cmd = ran.build_command(inv)
    script = cmd[-1]                    # the command delegates to ART (one pwsh script)
    assert "Invoke-AtomicTest T1110.001" in script
    assert "-PathToAtomicsFolder" in script and "-Confirm:$false" in script
    # orchestration only: no home-grown attack verbs alongside ART
    for forbidden in ("echo", ">>", "ssh-keygen", "curl"):
        assert forbidden not in script
    execution = ran.execute(inv, Scope(tenant_id="t", allowed_hosts=frozenset({"lab-ssh-01"})))
    assert execution.attempts == 1      # one atomic test launched
    assert execution.events == []       # logs live on the target, read via the SIEM
    assert execution.success is True


def test_config_requires_env_for_wazuh():
    with pytest.raises(ConfigError):
        RampartConfig({}).wazuh()
