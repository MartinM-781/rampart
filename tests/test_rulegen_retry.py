"""Rule-generation robustness (backlog): a MALFORMED generation is retried with corrective
feedback; a DATA-HONESTY refusal is never retried.

Symptom this guards (live 2026-06-09): LLM generation is non-deterministic — an unlucky run
returns a rule without a recognized detection block -> RuleGenerationError -> closure lost,
even though the technique closes individually. Fix: bounded corrective retry. The grounding
refusals (no telemetry source / no observed signal) are deterministic given the data and must
NOT retry — that would only ever 'pass' by abandoning the grounding invariant.
"""
from rampart_engine.core.meta import Trace
from rampart_engine.core.models import AttackType, GapDiagnosis, GapKind, Platform, TTP
from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.llm.base import GenerateResult
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.rulegen.generator import (RuleGenerationError, RuleGenerator,
                                              RuleShapeError)
import pytest

_PERSIST = TTP("T1053.003", "Scheduled Task/Job: Cron", Platform.LINUX, AttackType.PERSISTENCE)
_SCHEMA = build_ssh_schema("standard")
_GAP = GapDiagnosis(GapKind.ABSENT_RULE, "no rule")

_VALID_FIM = {"rule": {
    "title": "cron.d job created", "technique_id": "T1053.003",
    "logsource": {"product": "linux", "service": "sshd"},
    "file_integrity": {"path_contains": "cron.d", "events": ["added", "modified"]},
    "level": "high", "description": "new file in /etc/cron.d"}}


class _FlakyGenProvider(DeterministicMockProvider):
    """Returns a MALFORMED rule (no detection block) for the first `bad` generate_rule calls,
    then the valid FIM rule. Counts calls so the test can assert how many generations ran."""
    def __init__(self, bad: int) -> None:
        self.bad = bad
        self.calls = 0

    def generate(self, prompt, context=None):
        if (context or {}).get("intent") == "generate_rule":
            self.calls += 1
            if self.calls <= self.bad:
                # malformed: a rule object with NO recognized detection mechanism
                return GenerateResult(structured={"rule": {
                    "title": "x", "technique_id": "T1053.003",
                    "logsource": {"product": "linux", "service": "sshd"},
                    "level": "high", "description": "d"}}, provider=self.name, raw="bad")
            return GenerateResult(structured=_VALID_FIM, provider=self.name, raw="fim")
        return super().generate(prompt, context)


def test_first_generation_invalid_then_retry_succeeds():
    # 1 bad generation, then valid -> with retries the generator recovers and returns the rule.
    prov = _FlakyGenProvider(bad=1)
    trace = Trace()
    ir = RuleGenerator(prov, max_attempts=3).generate(_PERSIST, _GAP, _SCHEMA, 1, trace)
    assert ir.file_integrity is not None and ir.file_integrity.path_contains == "cron.d"
    assert prov.calls == 2                                   # one retry happened
    retries = [d for d in trace.decisions if d.step == "rule_generate_retry"]
    assert len(retries) == 1 and retries[0].detail["attempt"] == 1


def test_retry_is_bounded_then_fails_closed():
    # All generations malformed -> after max_attempts, fail closed with RuleShapeError.
    prov = _FlakyGenProvider(bad=99)
    with pytest.raises(RuleShapeError) as exc:
        RuleGenerator(prov, max_attempts=3).generate(_PERSIST, _GAP, _SCHEMA, 1, Trace())
    assert prov.calls == 3                                   # exactly max_attempts tries
    assert "after 3 attempts" in str(exc.value)


def test_max_attempts_one_does_not_retry():
    prov = _FlakyGenProvider(bad=99)
    with pytest.raises(RuleShapeError):
        RuleGenerator(prov, max_attempts=1).generate(_PERSIST, _GAP, _SCHEMA, 1, Trace())
    assert prov.calls == 1


class _ProcessExecNoSourceProvider(DeterministicMockProvider):
    """Always returns a process_exec rule. With telemetry_source unknown, the generator must
    REFUSE (data-honesty) — and that refusal must NOT be retried."""
    def __init__(self) -> None:
        self.calls = 0

    def generate(self, prompt, context=None):
        if (context or {}).get("intent") == "generate_rule":
            self.calls += 1
            return GenerateResult(structured={"rule": {
                "title": "x", "technique_id": "T1059.004",
                "logsource": {"product": "linux", "service": "sshd"},
                "process_exec": {"command_contains": ["base64 -d"]},
                "level": "high", "description": "d"}}, provider=self.name, raw="pe")
        return super().generate(prompt, context)


def test_data_honesty_refusal_is_not_retried():
    # process_exec without a RAMPART-determined telemetry_source -> plain RuleGenerationError
    # (NOT RuleShapeError). Even with max_attempts=3 it must fail on the FIRST generation.
    prov = _ProcessExecNoSourceProvider()
    with pytest.raises(RuleGenerationError) as exc:
        RuleGenerator(prov, max_attempts=3).generate(
            _TTP_EXEC, _GAP, _SCHEMA, 1, Trace(), telemetry_source=None)
    assert not isinstance(exc.value, RuleShapeError)         # the non-retryable class
    assert prov.calls == 1                                   # refused immediately, no retry


_TTP_EXEC = TTP("T1059.004", "Command and Scripting Interpreter: Unix Shell",
                Platform.LINUX, AttackType.EXECUTION)
