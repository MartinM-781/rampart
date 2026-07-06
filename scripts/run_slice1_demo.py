"""Offline demo of the slice-1 loop across the four bench configs.

Runs with the deterministic provider (no network, no key) and writes a tangible
defensibility report to bench/scenarios/report__DEMO.{md,json}.
"""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "engine"))

from rampart_engine.helpers.linux import build_default_registry  # noqa: E402
from rampart_engine.llm.mock import DeterministicMockProvider  # noqa: E402
from rampart_engine.loop.orchestrator import CampaignOrchestrator  # noqa: E402
from rampart_engine.report.defensibility import build_report, render_markdown  # noqa: E402
from rampart_engine.sim import (FixtureFramework, LabBus, config_A, config_B,  # noqa: E402
                                config_C, config_D, make_rule_under_test,
                                make_scope, make_tenant)

CONFIGS = [
    ("A — baseline", config_A),
    ("B — règle absente", config_B),
    ("C — seuil trop haut", config_C),
    ("D — schéma custom", config_D),
]


def run_one(factory):
    bus = LabBus()
    siem = factory(bus)
    orch = CampaignOrchestrator(DeterministicMockProvider(), build_default_registry(),
                                FixtureFramework(bus), siem)
    card = orch.run_validation(make_rule_under_test(), make_scope(), make_tenant())
    return siem, card


def main():
    tenant = make_tenant()
    md = ["# RAMPART — Démo slice 1 (offline, provider déterministe)", "",
          "> SSH brute force `T1110.001` sur 4 configs Wazuh simulées. "
          "Généré par `scripts/run_slice1_demo.py` — provider LLM déterministe (stand-in de Mistral).", ""]
    payload = []
    for title, factory in CONFIGS:
        siem, card = run_one(factory)
        report = build_report([card], tenant, siem.name)
        payload.append(report)
        md += [f"\n---\n\n# Config {title}\n", render_markdown(report)]
        print(f"[{siem.name}] initial={card.initial_verdict.value} "
              f"gap={card.gap.kind.value if card.gap else '-'} "
              f"retest={card.retest_verdict.value if card.retest_verdict else '-'} "
              f"closed={card.closed}")

    outdir = os.path.join(REPO, "bench", "scenarios")
    os.makedirs(outdir, exist_ok=True)
    md_path = os.path.join(outdir, "report__DEMO.md")
    json_path = os.path.join(outdir, "report__DEMO.json")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(md))
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2, default=str)
    print("wrote", md_path)
    print("wrote", json_path)


if __name__ == "__main__":
    main()
