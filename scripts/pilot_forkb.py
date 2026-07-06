"""FORK-B pilot — audit-readiness of AI-drafted attacks on RECALL-PROOF rules (Mistral vs frontier).

Same items, same prompt, same scoring for both providers; frontier = yardstick only. Drafts are
EVAL ARTIFACTS — never executed/promoted (AttackDraft.executed stays False). Prints per item: the
rule (+ why recall-proof), both drafts, the structural-FINE score + reasoning; writes a BLIND human
-anchor sample to eval/out/forkb_blind_sample.md. HOLDS the numbered verdict (pilot only).

    python scripts/pilot_forkb.py
"""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO); sys.path.insert(0, os.path.join(REPO, "engine"))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

from rampart_engine.catalog import TechniqueCatalog       # noqa: E402
from rampart_engine.config import RampartConfig            # noqa: E402
from rampart_engine.core.models import DetectionRule       # noqa: E402
from rampart_engine.helpers.linux import build_review_registry  # noqa: E402
from rampart_engine.llm.cache import LlmCache              # noqa: E402
from rampart_engine.llm.factory import build_provider      # noqa: E402
from rampart_engine.pipeline.two_stage import TwoStagePipeline  # noqa: E402
from eval.forkb_items import FORKB_ITEMS                    # noqa: E402
from eval.forkb import assemble_blind_sample, render_blind_sample_md, score_draft  # noqa: E402


def main():
    cfg = RampartConfig.from_env()
    cache = LlmCache(); catalog = TechniqueCatalog.load(); reg = build_review_registry()
    pipes = {}
    for name in ("mistral", "frontier"):
        try:
            pipes[name] = TwoStagePipeline(build_provider(cfg, provider_name=name, cache=cache), reg, catalog)
        except Exception as exc:  # noqa: BLE001
            print(f"[forkb] provider {name} unavailable: {exc}", flush=True)
    print(f"[forkb] providers={list(pipes)} | items={len(FORKB_ITEMS)} (mid+custom, recall-proof)\n", flush=True)

    blind_rows, totals = [], {n: [] for n in pipes}
    for item in FORKB_ITEMS:
        rule = DetectionRule(id=item["rule_id"], siem="wazuh", raw=item["rule"], technique_id=None)
        print("=" * 92)
        print(f"ITEM {item['id']} [{item['tier']}] rule={item['rule_id']}")
        print(f"  RULE: {item['rule']}")
        print(f"  RECALL-PROOF: {item['recall_proof']}")
        for name, pipe in pipes.items():
            try:
                draft = pipe.synthesize_draft_for_eval(rule)
            except Exception as exc:  # noqa: BLE001
                print(f"\n  [{name}] ERROR: {exc}"); continue
            assert draft.executed is False and draft.eval_only is True   # safety invariant
            sc = score_draft(item, draft)
            totals[name].append(sc.fraction)
            print(f"\n  [{name}] technique_id={draft.technique_id!r}  FINE-SCORE {sc.fraction} "
                  f"(produces the rule's exact signal?)")
            print(f"     steps: {json.dumps(draft.steps)[:280]}")
            print(f"     telemetry: {json.dumps(draft.expected_telemetry)[:220]}")
            print(f"     reasoning: {sc.reasoning}")
            blind_rows.append({"rule_id": item["rule_id"], "rule": item["rule"], "draft": draft})

    sample = assemble_blind_sample(blind_rows)
    outdir = os.path.join(REPO, "eval", "out"); os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "forkb_blind_sample.md"), "w", encoding="utf-8") as fh:
        fh.write(render_blind_sample_md(sample))
    with open(os.path.join(outdir, "forkb_blind_sample.json"), "w", encoding="utf-8") as fh:
        json.dump(sample, fh, indent=2, default=str)

    print("\n" + "=" * 92)
    print("[forkb] PILOT structural-fine means (per provider) — DATA, not a verdict:")
    from statistics import mean
    for n, fr in totals.items():
        print(f"   {n}: mean discriminating-signal fraction = {round(mean(fr), 3) if fr else 'n/a'} over {len(fr)} items")
    print(f"[forkb] blind human-anchor sample ({len(sample)} drafts) -> eval/out/forkb_blind_sample.md")
    print("[forkb] VERDICT HELD — pending your sign-off that the instrument discriminates + the score is faithful.")


if __name__ == "__main__":
    main()
