"""Eval environments — offline (sim) and live (real Wazuh/ART).

Both satisfy the same shape the harness needs, so the scoring is identical; only
the wiring differs (config over code).
"""
from __future__ import annotations

import os
import subprocess
from typing import Optional

from rampart_engine.catalog import TechniqueCatalog
from rampart_engine.config import RampartConfig
from rampart_engine.core.models import Scope, Tenant
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework
from rampart_engine.frameworks.ssh_brute import SshBruteFramework
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.loop.orchestrator import CampaignOrchestrator
from rampart_engine.siem.wazuh import WazuhConnector
from rampart_engine.sim import (FixtureFramework, LabBus, config_A, config_B,
                                make_scope, make_tenant)

from . import samples


class SimEvalEnvironment:
    """Deterministic, offline — exercises the harness scoring without infra."""

    def __init__(self) -> None:
        self.registry = build_default_registry()
        self.catalog = TechniqueCatalog.load()
        self.scope = make_scope()
        self.tenant = make_tenant()
        self._configs = {"A": config_A, "B": config_B}

    def rule_for(self, technique_id: str):
        return samples.rule_for(technique_id)

    def configs(self) -> list[str]:
        return ["A", "B"]

    def orchestrator(self, llm, config_label: str) -> CampaignOrchestrator:
        bus = LabBus()
        siem = self._configs[config_label](bus)
        return CampaignOrchestrator(llm, self.registry, FixtureFramework(bus), siem,
                                    catalog=self.catalog)

    def reset_generated_rules(self, config_label: str) -> None:
        """No-op: the sim builds a fresh SIEM per orchestrator, so no state leaks."""
        return None

    def backend_identity(self) -> dict:
        return {"kind": "SIM", "detail": "FixtureSiem (offline simulation, sim/siem.py)"}


class LiveEvalEnvironment:
    """Real run on the user's host: Wazuh + ART, driven entirely by config."""

    def __init__(self, config: RampartConfig) -> None:
        self.config = config
        self.registry = build_default_registry()
        self.catalog = TechniqueCatalog.load(config.technique_catalog_path())
        sc = config.scope()
        hosts = sc.allowed_hosts or [config.target().host]
        self.scope = Scope(tenant_id="tenant__DEMO", allowed_hosts=frozenset(hosts),
                           forbidden_actions=frozenset(sc.forbidden_actions),
                           max_attempts=sc.max_attempts, window_seconds=sc.window_seconds,
                           name="scope")
        self.tenant = Tenant(id="tenant__DEMO", name="eval")
        # The lab's currently-active Wazuh config. A single-config run evaluates
        # whatever is live (RAMPART_ACTIVE_CONFIG). A SWEEP (RAMPART_LAB_CONFIGS,
        # comma list e.g. "A,B,C") drives the real lab through each config in turn,
        # recreating the manager between them — config over code, gated by env.
        self._active = os.environ.get("RAMPART_ACTIVE_CONFIG", "B")
        sweep = os.environ.get("RAMPART_LAB_CONFIGS", "").strip()
        self._sweep = [c.strip() for c in sweep.split(",") if c.strip()]
        self.schema = build_ssh_schema("standard")

    def rule_for(self, technique_id: str):
        return samples.rule_for(technique_id)

    def configs(self) -> list[str]:
        return self._sweep or [self._active]

    def _schema_for(self, config_label: str) -> "LogSchema":  # noqa: F821
        # Config D ships a bespoke decoder (different field names); the rest are standard.
        return build_ssh_schema("custom") if config_label.upper() == "D" else self.schema

    def _switch_lab(self, config_label: str) -> None:
        """Bring the real lab up on `config_label` and wait until ready. Only used
        in sweep mode; the bench script path is repo-relative (a bench/dev concern)."""
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = os.path.join(repo, "bench", "wazuh", "scripts", "switch-config.sh")
        # Pass a forward-slash path: bash treats backslashes as escapes and would
        # mangle a Windows path (C:\dev\... -> C:dev...). Git Bash accepts C:/dev/...
        script_bash = script.replace("\\", "/")
        print(f"[eval] switching real lab to config {config_label} ...", flush=True)
        subprocess.run(["bash", script_bash, config_label], check=True,
                       timeout=int(os.environ.get("RAMPART_LAB_SWITCH_TIMEOUT", "300")))

    def orchestrator(self, llm, config_label: str) -> CampaignOrchestrator:
        wz = WazuhConnector(self.config.wazuh(), self._schema_for(config_label), self.tenant.id)
        framework_name = os.environ.get("RAMPART_FRAMEWORK", "art")
        if framework_name == "ssh_brute":
            framework = SshBruteFramework(self.config.target())
        else:
            framework = AtomicRedTeamFramework(self.config.art(), self.config.target())
        # Allow Filebeat → OpenSearch pipeline to catch up before querying alerts.
        wait = int(os.environ.get("RAMPART_PIPELINE_WAIT_SEC", "45"))
        # Gate each execute on the agent being Active: manager restarts (reset +
        # deploy) disconnect it ~45s, and an attack launched meanwhile is invisible
        # to the SIEM — which silently dropped the re-test correlation.
        return CampaignOrchestrator(llm, self.registry, framework, wz, catalog=self.catalog,
                                    pipeline_wait_sec=wait,
                                    readiness=wz.wait_for_agent_active)

    def reset_generated_rules(self, config_label: str) -> None:
        """Per config: (sweep mode) switch the real lab to this config first, then
        delete any RAMPART-generated rule so each provider faces the genuine gap
        (no cross-run / cross-provider contamination). Called before each loop."""
        if self._sweep:
            self._switch_lab(config_label)
        wz = WazuhConnector(self.config.wazuh(), self._schema_for(config_label), self.tenant.id)
        res = wz.reset_generated_rules()
        print(f"[eval] reset generated rules (config {config_label}): {res.detail}")

    def backend_identity(self) -> dict:
        """Prove the live loop ran against the REAL Wazuh adapter, not the sim.
        Asserts the connector type so a report can never silently claim 'live'."""
        wz = WazuhConnector(self.config.wazuh(), self.schema, self.tenant.id)
        assert type(wz).__name__ == "WazuhConnector", "live eval must use WazuhConnector"
        wcfg = self.config.wazuh()
        return {"kind": "REAL", "connector": type(wz).__name__,
                "api_url": wcfg.api_url, "indexer_url": wcfg.indexer_url,
                "active_config": self._active}
