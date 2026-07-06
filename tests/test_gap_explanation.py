"""Gap-explanation quality: readable prose for the report, fair bilingual score.

Two defects observed on the live run, both fixed here:
  * Mistral returned ``explanation`` as a nested JSON object, which the analyzer
    dumped verbatim into the defensibility report — unreadable for the SOC.
  * ``_score_explanation`` only credited French cause-words, so a *correct*
    English explanation (what Mistral actually returned) scored 0.67 instead of
    1.0 purely because of language.
"""
from eval.harness import _score_explanation
from rampart_engine.core.meta import Trace
from rampart_engine.core.models import (AttackInvocation, AttackType, ExecutionResult,
                                        Measurement, Platform, TTP, Verdict)
from rampart_engine.gaps.analyzer import GapAnalyzer, _coerce_explanation
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.llm.base import GenerateResult
from rampart_engine.llm.mock import DeterministicMockProvider


class _NestedExplProvider(DeterministicMockProvider):
    """Returns the explanation as a nested object, like real Mistral did live."""

    def generate(self, prompt, context=None):
        context = context or {}
        if context.get("intent") == "explain_gap":
            return GenerateResult(structured={
                "kind": "absent_rule",
                "explanation": {
                    "reason": "No detection rule covers the technique, so the "
                              "SIEM has nothing to correlate and the attack passes.",
                    "details": {"matching_rules": 0, "observed_events": 5},
                    "likely_causes": ["rule absent"],
                },
            }, provider=self.name, raw="nested")
        return super().generate(prompt, context)


def _ttp():
    return TTP("T1110.001", "SSH brute", Platform.LINUX, AttackType.CREDENTIAL_ACCESS)


def _execution():
    inv = AttackInvocation("linux.credential_access.ssh_password_guessing",
                           _ttp(), "lab-ssh-01", {})
    return ExecutionResult(inv, "lab-ssh-01", 0.0, 1.0, attempts=5)


# --- prose extraction ------------------------------------------------------- #
def test_nested_explanation_surfaced_as_prose_with_raw_kept():
    schema = build_ssh_schema("standard")
    meas = Measurement(_ttp(), Verdict.MISSED, [], 5, "no alert for the technique")
    gap = GapAnalyzer(_NestedExplProvider()).analyze(
        _ttp(), [], meas, _execution(), schema, Trace())
    assert gap.explanation.startswith("No detection rule covers")
    assert "{" not in gap.explanation                      # not a raw JSON blob
    assert gap.evidence.get("raw_explanation")             # full object kept for review


def test_coerce_explanation_shapes():
    # plain string passes through, no raw retained
    assert _coerce_explanation({"explanation": "plain prose"}) == ("plain prose", None)
    # nested object: prose surfaced, raw retained
    prose, raw = _coerce_explanation({"explanation": {"reason": "because X happened"}})
    assert prose == "because X happened" and raw == {"reason": "because X happened"}
    # prose at top level, no "explanation" key
    prose, raw = _coerce_explanation({"reason": "top level prose"})
    assert prose == "top level prose" and raw is None
    # nothing usable
    assert _coerce_explanation({"details": {"x": 1}}) == ("", None)


# --- scoring is language-robust --------------------------------------------- #
def test_score_explanation_credits_english_and_french_equally():
    # The exact kind of English answer Mistral gave live must now score full marks.
    en = "The SIEM did not detect the attack due to the absence of matching detection rules."
    fr = "Aucune règle ne couvre la technique, il n'y a rien à corréler pour le SIEM."
    assert _score_explanation("absent_rule", en) == 1.0
    assert _score_explanation("absent_rule", fr) == 1.0


def test_score_explanation_still_penalises_empty_and_offtopic():
    assert _score_explanation("absent_rule", "") == 0.0
    # non-empty but short and off-cause: base credit only, no cause/length bonus
    assert _score_explanation("schema_mismatch", "no idea") == 0.34
