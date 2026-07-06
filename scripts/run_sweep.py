"""Live A/B/C sweep on the REAL Wazuh lab + the hardened offline battery -> report.

Config-outer ordering: the lab is switched ONCE per config (A,B,C), then both
providers run the full execute->gap->generate->deploy->retest loop on T1110.001
against that config. This halves manager recreates vs the provider-outer harness
loop — important because Docker churn is the main failure mode. The offline
battery (gap-analysis + generation on trap fixtures) runs once for both providers
and is folded into the same report with the cross-provider divergences.

Real execution stays on T1110.001 (the only audited helper). Config D
(schema_mismatch) is covered by the offline battery fixtures, not faked live.

Usage (lab dir = bench/wazuh, .env at repo root):
    RAMPART_FRAMEWORK=ssh_brute RAMPART_LAB_CONFIGS=A,B,C python scripts/run_sweep.py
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
from rampart_engine.core.meta import Trace               # noqa: E402
from rampart_engine.core.models import DefensibilityCard, Verdict  # noqa: E402
from rampart_engine.llm.cache import LlmCache            # noqa: E402
from rampart_engine.llm.factory import build_provider    # noqa: E402
from rampart_engine.pipeline.two_stage import SynthesisError, TwoStagePipeline  # noqa: E402
from eval.environments import LiveEvalEnvironment        # noqa: E402
from eval.harness import (EvalResult, ProviderEval, TechniqueResult, _battery_divergences,  # noqa: E402
                          _decide_verdict, _eval_battery_provider, _score_explanation,
                          mean, render_eval_markdown)


def main():
    config = RampartConfig.from_env()
    ecfg = config.eval()
    configs = [c.strip() for c in os.environ.get("RAMPART_LAB_CONFIGS", "A,B,C").split(",") if c.strip()]
    # Drive switching from here (config-outer); keep the env itself in single-config
    # mode so its reset() does not switch again.
    os.environ["RAMPART_LAB_CONFIGS"] = ""
    env = LiveEvalEnvironment(config)
    primary, secondary, tol = ecfg.primary_technique, ecfg.secondary_technique, ecfg.verdict_tolerance

    cache = LlmCache()
    providers = {}
    for name in ecfg.providers:
        try:
            providers[name] = build_provider(config, provider_name=name, cache=cache)
        except Exception as exc:  # noqa: BLE001
            print(f"[sweep] skipping provider '{name}': {exc}")
    if not providers:
        raise SystemExit("[sweep] no providers available")

    # -- offline battery once (the discriminating core) --------------------- #
    print("[sweep] running hardened battery (offline, both providers) ...")
    bevals = [_eval_battery_provider(name, llm, env) for name, llm in providers.items()]
    divergences = _battery_divergences(bevals)

    # -- per-provider scaffolding ------------------------------------------- #
    pipelines = {n: TwoStagePipeline(llm, env.registry, env.catalog) for n, llm in providers.items()}
    pres = {}
    for n, pl in pipelines.items():
        cp = pl.classify_only(env.rule_for(primary))
        pres[n] = TechniqueResult(technique_id=primary, wired=True, expected=primary,
                                  classified=cp, synthesis_correct=(cp == primary))
    fire_flags = {n: [] for n in providers}
    expl_scores = {n: [] for n in providers}

    # -- live sweep: switch ONCE per config, run both providers ------------- #
    for cfg in configs:
        print(f"\n[sweep] === config {cfg} (real Wazuh) ===")
        env._switch_lab(cfg)
        for name, llm in providers.items():
            env.reset_generated_rules(cfg)  # env is single-config -> no re-switch
            card: DefensibilityCard = env.orchestrator(llm, cfg).run_validation(
                env.rule_for(primary), env.scope, env.tenant)
            pr = pres[name]
            pr.initial_verdicts[cfg] = card.initial_verdict.value
            pr.retest_verdicts[cfg] = card.retest_verdict.value if card.retest_verdict else None
            pr.closed[cfg] = card.closed
            if card.gap:
                pr.gap_kinds[cfg] = card.gap.kind.value
                pr.explanations[cfg] = card.gap.explanation
            if card.initial_verdict is not Verdict.SEEN:
                fire_flags[name].append(card.retest_verdict is Verdict.SEEN)
                expl_scores[name].append(_score_explanation(
                    card.gap.kind.value if card.gap else "", card.gap.explanation if card.gap else ""))
            print(f"[sweep] {name} cfg {cfg}: initial={card.initial_verdict.value} "
                  f"gap={card.gap.kind.value if card.gap else '-'} "
                  f"retest={card.retest_verdict.value if card.retest_verdict else '-'} closed={card.closed}")

    # -- secondary (graceful no-helper) + assemble ProviderEval ------------- #
    provider_evals = []
    for name, pl in pipelines.items():
        cs = pl.classify_only(env.rule_for(secondary))
        try:
            pl.synthesize_attack(env.rule_for(secondary), env.scope, Trace())
            graceful = False
        except SynthesisError:
            graceful = True
        sec = TechniqueResult(technique_id=secondary, wired=False, expected=secondary,
                              classified=cs, synthesis_correct=(cs == secondary),
                              graceful_no_helper=graceful)
        techs = [pres[name], sec]
        provider_evals.append(ProviderEval(
            name, techs, round(mean([t.synthesis_correct for t in techs]), 3),
            round(mean(fire_flags[name]) if fire_flags[name] else 1.0, 3),
            round(mean(expl_scores[name]) if expl_scores[name] else 1.0, 3)))

    verdict, detail = _decide_verdict(provider_evals, bevals, tol)
    backend = env.backend_identity()
    backend["active_config"] = "+".join(configs)
    result = EvalResult(providers=provider_evals, verdict=verdict, detail=detail,
                        battery=bevals, divergences=divergences, backend=backend)

    tag = os.environ.get("RAMPART_REPORT_TAG", "B")
    outdir = os.path.join(REPO, "eval", "out")
    os.makedirs(outdir, exist_ok=True)
    md = render_eval_markdown(result)
    with open(os.path.join(outdir, f"report_{tag}.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(os.path.join(outdir, f"results_{tag}.json"), "w", encoding="utf-8") as fh:
        json.dump({"verdict": result.verdict, "detail": result.detail,
                   "backend": result.backend,
                   "providers": [dataclasses.asdict(pe) for pe in result.providers],
                   "battery": [dataclasses.asdict(be) for be in result.battery],
                   "divergences": [dataclasses.asdict(d) for d in result.divergences]},
                  fh, ensure_ascii=False, indent=2, default=str)
    sys.stdout.buffer.write((md + f"\nVERDICT: {result.verdict}\n").encode("utf-8", "replace"))


if __name__ == "__main__":
    main()
