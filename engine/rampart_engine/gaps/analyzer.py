"""Gap analysis — explain *why* the SIEM did not fire.

This is genuine AI work: the LLM proposes the gap kind and writes the human
explanation. A deterministic evidence check cross-validates the kind; on
disagreement the deterministic verdict wins (LLM-first + deterministic fallback),
which is recorded as `_meta.source = fallback`.
"""
from __future__ import annotations

import json
from typing import Optional

from ..core.meta import MetaSource, Trace
from ..core.models import (DetectionRule, ExecutionResult, GapDiagnosis, GapKind,
                           Measurement, TTP, Verdict)
from ..grounding.schema import LogSchema
from ..llm.base import LlmProvider
from ..rules.shapes import requires_command_telemetry

_KIND_FROM_STR = {
    "absent_rule": GapKind.ABSENT_RULE,
    "high_threshold": GapKind.HIGH_THRESHOLD,
    "schema_mismatch": GapKind.SCHEMA_MISMATCH,
    "no_telemetry": GapKind.NO_TELEMETRY,
}

# Keys that, in practice, carry the human-readable prose when a model nests its
# explanation as a JSON object instead of returning a plain string.
_PROSE_KEYS = ("explanation", "reason", "summary", "why", "cause", "description")


def _coerce_explanation(structured: dict) -> tuple[str, Optional[dict]]:
    """Surface prose from the LLM's explanation, keeping any structured object.

    Real models sometimes return ``explanation`` as a nested object, e.g.
    ``{"reason": "...", "details": {...}}``. Dumping that JSON verbatim into the
    defensibility report is unreadable for the SOC. We extract the prose for the
    report and return the full object so the orchestrator can keep it on the card
    for human review (CLAUDE.md: "brut sauvegardé pour revue humaine").

    Returns ``(prose, raw_struct_or_None)``.
    """
    raw = structured.get("explanation", "")
    if isinstance(raw, str):
        if raw.strip():
            return raw, None
        # No usable "explanation": the prose may sit at the top level (reason/…).
        for key in _PROSE_KEYS:
            val = structured.get(key)
            if isinstance(val, str) and val.strip():
                return val, None
        return "", None
    if isinstance(raw, dict):
        for key in _PROSE_KEYS:
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                return val, raw   # prose surfaced; full object kept for review
        return json.dumps(raw, ensure_ascii=False), raw  # last resort, still keep raw
    return str(raw), None


class GapAnalyzer:
    def __init__(self, llm: LlmProvider) -> None:
        self.llm = llm

    def analyze(self, ttp: TTP, rules: list[DetectionRule], measurement: Measurement,
                execution: ExecutionResult, schema: LogSchema, trace: Trace) -> GapDiagnosis:
        matching = [r for r in rules if r.technique_id == ttp.technique_id]
        observed = execution.observed
        threshold = matching[0].frequency if matching else None
        schema_mismatch = bool(
            matching and matching[0].key_field
            and matching[0].key_field not in schema.available_fields
        )
        # Telemetry gap: for a technique detected via a telemetry source that may be
        # absent by default (command-line/execve), the attack provably executed
        # (>=1 action) yet the SIEM produced ZERO events from the host -> the host is
        # BLIND, the DATA SOURCE is missing, no rule could ever fire. Gated on the
        # technique's shape so an auth/syscheck technique that goes silent (e.g. a
        # shipping fault) is NOT mislabelled a telemetry gap.
        no_telemetry = (requires_command_telemetry(ttp.technique_id)
                        and measurement.verdict is Verdict.MISSED
                        and observed >= 1
                        and measurement.host_event_count == 0)

        evidence = {
            "matching_rules": len(matching),
            "observed_events": observed,
            "threshold": threshold,
            "schema_mismatch": schema_mismatch,
            "host_event_count": measurement.host_event_count,
        }
        trace.record("gap_evidence", MetaSource.DETERMINISTIC, **evidence)

        # Deterministic kind from evidence (the cross-check / ground truth).
        if no_telemetry:
            det_kind = GapKind.NO_TELEMETRY
        elif not matching:
            det_kind = GapKind.ABSENT_RULE
        elif schema_mismatch:
            det_kind = GapKind.SCHEMA_MISMATCH
        elif threshold is not None and observed < threshold:
            det_kind = GapKind.HIGH_THRESHOLD
        else:
            det_kind = GapKind.ABSENT_RULE

        # LLM proposes kind + explanation. Ground it on the known gap-kind taxonomy
        # (anti-hallucination: constrain to a closed set, CLAUDE.md "contraindre par
        # mapping + prompts stricts") so the proposed kind is well-formed and auditable.
        allowed_kinds = [GapKind.ABSENT_RULE.value, GapKind.HIGH_THRESHOLD.value,
                         GapKind.SCHEMA_MISMATCH.value, GapKind.NO_TELEMETRY.value]
        gen = self.llm.generate(
            prompt="Diagnose why the SIEM did not detect the attack, then explain it.",
            context={
                "intent": "explain_gap", "evidence": evidence,
                "allowed_kinds": allowed_kinds,
                "output_format": {
                    "kind": "MUST be exactly one of allowed_kinds",
                    "explanation": "one sentence, in plain prose, stating the cause",
                },
            })
        llm_kind = _KIND_FROM_STR.get(str(gen.structured.get("kind", "")), None)
        explanation, raw_struct = _coerce_explanation(gen.structured)

        if llm_kind == det_kind:
            trace.record("gap_classify", MetaSource.CACHE if gen.cached else MetaSource.LLM,
                         kind=det_kind.value, corroborated=True, provider=gen.provider)
        else:
            trace.record("gap_classify", MetaSource.FALLBACK,
                         llm_kind=(llm_kind.value if llm_kind else None),
                         deterministic_kind=det_kind.value)

        final_evidence = dict(evidence)
        if raw_struct is not None:
            final_evidence["raw_explanation"] = raw_struct
        return GapDiagnosis(kind=det_kind, explanation=explanation, evidence=final_evidence)
