"""Run the Mistral-vs-frontier eval on the live lab (configs A + B).

Usage (on the user's host, with the lab up and the repo-root .env filled in):

    # evaluate the currently-active Wazuh config (default B, the gap)
    RAMPART_ACTIVE_CONFIG=B python scripts/run_eval.py
    # then switch the lab to A and run again for the baseline
    RAMPART_ACTIVE_CONFIG=A python scripts/run_eval.py

Writes eval/out/report_<config>.{md,json} and prints the verdict. The verdict on
the gap config (B) is the one that decides Mistral-vs-frontier.
"""
import dataclasses
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "engine"))

# Load .env from repo root so all required env vars are available.
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

from rampart_engine.config import RampartConfig  # noqa: E402
from rampart_engine.llm.cache import LlmCache  # noqa: E402
from rampart_engine.llm.factory import build_provider  # noqa: E402
from eval.environments import LiveEvalEnvironment  # noqa: E402
from eval.harness import render_eval_markdown, run_eval  # noqa: E402


def main():
    config = RampartConfig.from_env()
    ecfg = config.eval()
    env = LiveEvalEnvironment(config)

    providers = {}
    for name in ecfg.providers:
        try:
            providers[name] = build_provider(config, provider_name=name, cache=LlmCache())
        except Exception as exc:  # noqa: BLE001 - a missing key just skips that provider
            print(f"[eval] skipping provider '{name}': {exc}")
    if not providers:
        raise SystemExit("[eval] no providers available — set MISTRAL_API_KEY / EVAL_FRONTIER_API_KEY")

    result = run_eval(env, providers, ecfg.primary_technique, ecfg.secondary_technique,
                      ecfg.verdict_tolerance)

    active = os.environ.get("RAMPART_ACTIVE_CONFIG", "B")
    outdir = os.path.join(REPO, "eval", "out")
    os.makedirs(outdir, exist_ok=True)
    md = render_eval_markdown(result)
    with open(os.path.join(outdir, f"report_{active}.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(os.path.join(outdir, f"results_{active}.json"), "w", encoding="utf-8") as fh:
        json.dump({"verdict": result.verdict, "detail": result.detail,
                   "providers": [dataclasses.asdict(pe) for pe in result.providers]},
                  fh, ensure_ascii=False, indent=2, default=str)
    sys.stdout.buffer.write((md + f"\nVERDICT: {result.verdict}\n").encode("utf-8", "replace"))


if __name__ == "__main__":
    main()
