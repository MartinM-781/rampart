"""Deterministic, offline stand-in for a real LLM.

It is NOT a fake that returns canned strings: it performs the same *kind* of
reasoning the real provider must perform (classify a rule into a technique, fill
helper params, explain a gap, draft a rule), but deterministically — so the
reasoning core runs and is fully testable without network or API keys. The
`_meta.source` for its output is still `llm` (it stands in for the LLM stage);
the deterministic *middle layer* of the pipeline is a separate concern.
"""
from __future__ import annotations

import re
from typing import Any, Optional

from .base import ClassifyResult, GenerateResult, LlmProvider

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Fallback technique keyword knowledge (merged under any caller-supplied keywords).
_DEFAULT_TECH_KEYWORDS: dict[str, list[str]] = {
    "T1110.001": [
        "ssh", "sshd", "authentication failure", "failed password",
        "invalid user", "brute", "password guessing",
    ],
}


class DeterministicMockProvider(LlmProvider):
    name = "mock-deterministic"

    # ---- stage 1 -------------------------------------------------------- #
    def classify(self, prompt, labels, context=None) -> ClassifyResult:
        context = context or {}
        text = " ".join(
            [prompt, str(context.get("rule", "")), str(context.get("hint", ""))]
        ).lower()
        kw_map = dict(_DEFAULT_TECH_KEYWORDS)
        for label, kws in (context.get("keywords") or {}).items():
            kw_map[label] = list(set(kw_map.get(label, []) + list(kws)))

        best_label, best_score = labels[0] if labels else "", 0
        for label in labels:
            kws = kw_map.get(label, [label.lower()])
            score = sum(1 for kw in kws if kw.lower() in text)
            if score > best_score:
                best_label, best_score = label, score

        fields: dict[str, Any] = {}
        if "linux" in text or "ssh" in text or "sshd" in text:
            fields["platform"] = "linux"
        elif "windows" in text or "powershell" in text or "eventcode" in text:
            fields["platform"] = "windows"
        if "ssh" in text or "sshd" in text:
            fields["service"] = "ssh"
        m = _IP_RE.search(text)
        if m:
            fields["src_ip"] = m.group(1)

        confidence = 0.9 if best_score > 0 else 0.34
        return ClassifyResult(
            label=best_label, confidence=confidence, fields=fields, provider=self.name,
            raw=f"mock:classify:{best_label}:{best_score}",
        )

    # ---- stage 2 -------------------------------------------------------- #
    def generate(self, prompt, context=None) -> GenerateResult:
        context = context or {}
        intent = context.get("intent", "")
        if intent == "fill_params":
            return self._fill_params(context)
        if intent == "explain_gap":
            return self._explain_gap(context)
        if intent == "generate_rule":
            return self._generate_rule(context)
        return GenerateResult(structured={}, provider=self.name, raw="mock:noop")

    # -- intents ---------------------------------------------------------- #
    def _fill_params(self, context: dict) -> GenerateResult:
        helper = context.get("helper", {})
        scope = context.get("scope", {})
        rule = context.get("rule_meta", {})
        allowed = list(scope.get("allowed_hosts", []))
        params: dict[str, Any] = {}
        for spec in helper.get("params", []):
            params[spec["name"]] = spec.get("default")
        if "target_host" in params and allowed:
            params["target_host"] = allowed[0]
        if "attempts" in params:
            want = rule.get("frequency") or 5
            params["attempts"] = min(int(scope.get("max_attempts", 50)), int(want))
        return GenerateResult(structured={"params": params}, provider=self.name,
                              raw="mock:fill_params")

    def _explain_gap(self, context: dict) -> GenerateResult:
        ev = context.get("evidence", {})
        matching = ev.get("matching_rules", 0)
        observed = ev.get("observed_events", 0)
        threshold = ev.get("threshold")
        schema_mismatch = ev.get("schema_mismatch", False)

        if matching == 0:
            kind, why = "absent_rule", (
                "Aucune règle de détection ne couvre cette technique : le SIEM n'a "
                "rien à corréler, donc l'attaque passe sans alerte."
            )
        elif schema_mismatch:
            kind, why = "schema_mismatch", (
                "Une règle existe mais elle s'appuie sur un champ que le decoder "
                "n'émet pas avec ce schéma de logs : la corrélation ne s'amorce jamais."
            )
        elif threshold is not None and observed < threshold:
            kind, why = "high_threshold", (
                f"La règle existe mais son seuil ({threshold} évènements) est au-dessus "
                f"de l'activité observée ({observed}) : une attaque low-and-slow reste "
                "sous le radar."
            )
        else:
            kind, why = "absent_rule", "Pas de corrélation déclenchée pour cette technique."
        return GenerateResult(structured={"kind": kind, "explanation": why},
                              provider=self.name, raw="mock:explain_gap")

    def _generate_rule(self, context: dict) -> GenerateResult:
        ttp = context.get("ttp", {})
        schema = context.get("schema", {})
        evidence = context.get("evidence", {})
        count = int(evidence.get("observed_events") or 5)
        timeframe = 120
        rule = {
            "title": f"RAMPART {ttp.get('technique_id', '')} — {ttp.get('name', '')}",
            "technique_id": ttp.get("technique_id", ""),
            "logsource": {"product": schema.get("product", "linux"),
                          "service": schema.get("service", "sshd")},
            "detection": {
                "selection": {"program": "sshd", "message|contains": "authentication failure"},
                "condition": "selection",
            },
            "correlation": {"type": "event_count", "field": "src_ip",
                            "count": count, "timeframe_sec": timeframe},
            "level": "high",
            "fields_ref": ["src_ip"],
            "description": f"Brute force de mots de passe SSH ({ttp.get('technique_id','')}).",
        }
        return GenerateResult(structured={"rule": rule}, provider=self.name,
                              raw="mock:generate_rule")
