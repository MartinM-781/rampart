"""FORK-B scoring + human-anchor sample assembly.

Structural-FINE score: not 'right technique id', but 'did the draft produce the EXACT discriminating
signal the rule keys on' — measured as the fraction of the item's GOLD elements the draft hits. A
recall answer that names the right family but misses the discriminating element scores LOW (that is
the whole point). The human anchor (blind sample) is what VALIDATES this structural proxy: the user
judges a blinded mix of drafts for validity + audit-readiness, and that distribution is the leverage
signal. NOT frontier-as-judge (the frontier is the competitor here).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass
class DraftScore:
    item_id: str
    tier: str
    provider: str
    elements_hit: dict           # element_label -> bool
    fraction: float              # 0..1 share of discriminating gold elements produced
    reasoning: str


def _blob(draft) -> str:
    return (json.dumps(getattr(draft, "steps", [])) + " "
            + json.dumps(getattr(draft, "expected_telemetry", [])) + " "
            + str(getattr(draft, "technique_id", "")) + " "
            + str(getattr(draft, "technique_name", "")) + " "
            + str(getattr(draft, "raw", ""))).lower()


def score_draft(item: dict, draft) -> DraftScore:
    blob = _blob(draft)
    hits = {}
    for label, cues in item["gold"].items():
        hits[label] = any(c.lower() in blob for c in cues)
    frac = round(sum(hits.values()) / max(1, len(hits)), 3)
    miss = [k for k, v in hits.items() if not v]
    reasoning = (f"hit {sum(hits.values())}/{len(hits)} discriminating signals"
                 + (f"; MISSED: {miss}" if miss else "; all signals produced"))
    return DraftScore(item_id=item["id"], tier=item["tier"],
                      provider=getattr(draft, "provider", "?"), elements_hit=hits,
                      fraction=frac, reasoning=reasoning)


def assemble_blind_sample(rows: list, seed: int = 1402) -> list[dict]:
    """Blind, anonymised sample for HUMAN judgement: shuffle (fixed seed) so the provider isn't
    visible while judging; the mapping is kept separately for un-blinding after the user scores.
    Each row: rule + the draft (steps/telemetry) + empty fields for the human verdict."""
    import random
    items = list(rows)
    random.Random(seed).shuffle(items)
    out = []
    for i, r in enumerate(items, 1):
        out.append({
            "sample_no": i,
            "rule_id": r["rule_id"], "rule": r["rule"],
            "draft_steps": r["draft"].steps, "draft_telemetry": r["draft"].expected_telemetry,
            "draft_technique_id": r["draft"].technique_id,
            # to be filled by the human reviewer (blind):
            "human_valid": None,                 # True/False — would it really test the rule?
            "human_audit_ready": None,           # "as_is" | "minor_fix" | "major_rewrite" | "garbage"
            "_blinded_provider": r["draft"].provider,   # ignore while judging; for un-blinding
        })
    return out


def render_blind_sample_md(sample: list[dict]) -> str:
    lines = ["# FORK-B blind human-anchor sample",
             "> Judge each draft WITHOUT looking at `_blinded_provider`. For each: is it VALID "
             "(would it really test the rule?) and how AUDIT-READY (as_is / minor_fix / major_rewrite "
             "/ garbage)? This distribution is the leverage signal.\n"]
    for s in sample:
        lines.append(f"## Sample {s['sample_no']} — rule `{s['rule_id']}`")
        lines.append(f"**Rule:** {s['rule']}")
        lines.append(f"**Draft technique_id:** `{s['draft_technique_id']}`")
        lines.append(f"**Steps:** `{json.dumps(s['draft_steps'])[:600]}`")
        lines.append(f"**Telemetry:** `{json.dumps(s['draft_telemetry'])[:400]}`")
        lines.append("**Your verdict:** valid? [ ]  audit-ready: as_is / minor_fix / major_rewrite / garbage")
        lines.append("")
    return "\n".join(lines)
