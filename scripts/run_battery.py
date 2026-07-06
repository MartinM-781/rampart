"""Generate report_B from the hardened OFFLINE battery (both providers).

This is the discriminating core of the eval — gap-analysis + rule generation on
varied/trap fixtures, no execution (no helper needed). It runs without Docker, so
it is the reliable way to regenerate report_B when the live lab is unavailable.
A "Statut live" section documents the real-Wazuh end-to-end status honestly
(live-B proven this session; A/C pending a stable lab; D covered by fixtures).

Usage:  python scripts/run_battery.py
"""
import dataclasses
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "engine"))

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

from rampart_engine.config import RampartConfig          # noqa: E402
from rampart_engine.llm.cache import LlmCache            # noqa: E402
from rampart_engine.llm.factory import build_provider    # noqa: E402
from eval.environments import SimEvalEnvironment         # noqa: E402
from eval.harness import (EvalResult, _battery_divergences, _decide_verdict,  # noqa: E402
                          _eval_battery_provider, render_eval_markdown)

_LIVE_STATUS = """## Statut live (vrai Wazuh, bench docker)

- **Config B (absent_rule)** : boucle bout-en-bout **prouvée** sur Wazuh réel cette
  session (initial=partial → gap=absent_rule → re-test=SEEN → refermé=True, pour
  Mistral ET Claude). Backend = WazuhConnector @ l'API manager + indexer OpenSearch.
- **Config C (high_threshold)** : `bench/wazuh/configs/C/local_rules.xml` (freq=20)
  + driver de balayage prêts ; exécution live en attente d'un Docker stable.
- **Config A (baseline SEEN)** : prête (config existante) ; idem.
- **Config D (schema_mismatch)** : couverte par la **batterie offline** (cas
  `schema_mismatch_*`, schéma custom). Le live-D exige un décodeur Wazuh custom +
  l'extraction du champ de groupement dans le connecteur (non câblé) — documenté,
  non simulé.

> Le sweep live A/B/C est codé et testé (`scripts/run_sweep.py`) ; il a été bloqué
> par une instabilité de Docker Desktop (erreurs 500 sur le named pipe, API manager
> qui ne lie pas le port 55000 après recreate), pas par le code. À rejouer quand la
> machine est stable.
"""


def main():
    config = RampartConfig.from_env()
    ecfg = config.eval()
    env = SimEvalEnvironment()  # battery is connector-agnostic (offline reasoning)
    cache = LlmCache()
    providers = {}
    for name in ecfg.providers:
        try:
            providers[name] = build_provider(config, provider_name=name, cache=cache)
        except Exception as exc:  # noqa: BLE001
            print(f"[battery] skipping provider '{name}': {exc}")
    if not providers:
        raise SystemExit("[battery] no providers available")

    bevals = [_eval_battery_provider(name, llm, env) for name, llm in providers.items()]
    divergences = _battery_divergences(bevals)
    verdict, detail = _decide_verdict([], bevals, ecfg.verdict_tolerance)
    backend = {"kind": "OFFLINE-BATTERY",
               "detail": "raisonnement gap-analysis + génération sur fixtures (aucune exécution) "
                         "— le statut live Wazuh réel est en fin de rapport"}
    result = EvalResult(providers=[], verdict=verdict, detail=detail,
                        battery=bevals, divergences=divergences, backend=backend)

    tag = os.environ.get("RAMPART_REPORT_TAG", "B")
    outdir = os.path.join(REPO, "eval", "out")
    os.makedirs(outdir, exist_ok=True)
    md = render_eval_markdown(result) + "\n" + _LIVE_STATUS
    with open(os.path.join(outdir, f"report_{tag}.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(os.path.join(outdir, f"results_{tag}.json"), "w", encoding="utf-8") as fh:
        json.dump({"verdict": result.verdict, "detail": result.detail, "backend": result.backend,
                   "battery": [dataclasses.asdict(be) for be in result.battery],
                   "divergences": [dataclasses.asdict(d) for d in result.divergences]},
                  fh, ensure_ascii=False, indent=2, default=str)
    sys.stdout.buffer.write((md + f"\nVERDICT: {result.verdict}\n").encode("utf-8", "replace"))


if __name__ == "__main__":
    main()
