"""Technique catalog + graceful handling of a non-wired technique."""
import pytest

from rampart_engine.catalog import TechniqueCatalog
from rampart_engine.core.meta import Trace
from rampart_engine.core.models import AttackType, DetectionRule
from rampart_engine.helpers.linux import build_default_registry
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.pipeline.two_stage import SynthesisError, TwoStagePipeline
from rampart_engine.sim.scenarios import make_scope


def test_catalog_contains_wired_and_non_wired():
    cat = TechniqueCatalog.load()
    assert "T1110.001" in cat.ids()      # wired
    assert "T1110.003" in cat.ids()      # non-wired (eval secondary)
    assert cat.tactic_of("T1110.003") is AttackType.CREDENTIAL_ACCESS


def test_non_wired_technique_fails_gracefully_without_hallucinating():
    # A password-spraying rule classifies to T1110.003, which has NO helper —
    # synthesis must refuse rather than run the SSH-guessing helper instead.
    rule = DetectionRule(
        id="spray__SAMPLE", siem="wazuh",
        raw="password spraying: single password tried across many accounts (low and slow)",
        technique_id="T1110.003")
    pipe = TwoStagePipeline(DeterministicMockProvider(), build_default_registry())
    with pytest.raises(SynthesisError):
        pipe.synthesize_attack(rule, make_scope(), Trace())
