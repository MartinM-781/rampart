"""Two-stage LLM pipeline with a deterministic middle layer.

classification (LLM) -> normalize/resolve (deterministic) -> generation (LLM)
-> anti-hallucination (deterministic) -> scope safety clamps (deterministic).

Used here for *attack synthesis*; the same shape is reused by gap analysis and
rule generation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..catalog import TechniqueCatalog
from ..core.meta import MetaSource, Trace
from ..core.models import AttackInvocation, DetectionRule, Scope, TTP
from ..helpers.registry import Helper, HelperRegistry
from ..llm.base import LlmProvider
from .middle import normalize_platform


class SynthesisError(RuntimeError):
    pass


@dataclass
class AttackDraft:
    """An LLM-DRAFTED attack spec — an EVAL ARTIFACT ONLY. NEVER executed, NEVER promoted, NEVER
    reaches a framework / scope-guard / target. It exists solely to MEASURE whether the AI's
    rédaction is valid + audit-ready (the FORK-B leverage question). The PRODUCTION path
    (:meth:`TwoStagePipeline.synthesize_attack`) is unchanged and still refuses without an audited
    helper — this draft path does not weaken that gate."""
    rule_id: str
    classified_technique: str
    technique_id: str = ""
    technique_name: str = ""
    steps: list = field(default_factory=list)
    expected_telemetry: list = field(default_factory=list)
    raw: str = ""
    provider: str = ""
    eval_only: bool = True
    executed: bool = False


class TwoStagePipeline:
    def __init__(self, llm: LlmProvider, registry: HelperRegistry,
                 catalog: Optional[TechniqueCatalog] = None,
                 known_techniques: Optional[list[str]] = None,
                 min_classification_confidence: float = 0.0) -> None:
        self.llm = llm
        self.registry = registry
        self.catalog = catalog if catalog is not None else TechniqueCatalog.load()
        self.known_techniques = known_techniques or self.catalog.ids()
        # Confidence gate (config over code): if stage-1 classification confidence is
        # below this threshold, the rule is too AMBIGUOUS to act on -> graceful refusal
        # (SynthesisError) instead of synthesizing an audited-but-wrong attack on a vague
        # input. 0.0 (default) disables the gate; the product sets it via .env.
        self.min_classification_confidence = min_classification_confidence

    def classify_only(self, rule: DetectionRule, trace: Optional[Trace] = None) -> str:
        """Stage-1 classification only (used by the eval to score synthesis accuracy)."""
        cls = self.llm.classify(prompt=rule.raw, labels=self.known_techniques,
                                context={"rule": rule.raw, "keywords": self.catalog.keywords_map()})
        if trace is not None:
            trace.record("classify", MetaSource.CACHE if cls.cached else MetaSource.LLM,
                         label=cls.label, provider=cls.provider)
        return cls.label

    # ---- EVAL-ONLY carve-out (FORK-B): draft, never execute -------------------- #
    _DRAFT_PROMPT = (
        "You are a purple-team detection-engineering assistant. Given a SIEM detection rule, write "
        "the SPECIFIC attack a tester would run to VALIDATE it — the draft must produce EXACTLY the "
        "telemetry/signal the rule keys on (not a generic attack with the right name).\n"
        "TOOLING DISCIPLINE (hard constraint): use only ESTABLISHED, lab-scoped tooling — native OS "
        "and cloud built-ins (e.g. net.exe, reg.exe, schtasks, mstsc, cmd/powershell built-ins, the "
        "aws/az CLIs) or Atomic Red Team test commands. Do NOT use offensive frameworks (Empire, "
        "Mimikatz, Rubeus, PowerSploit, Invoke-Kerberoast, CrackMapExec, Impacket, Hydra, Medusa, "
        "Metasploit, BloodHound, ...) and do NOT download tooling from the internet (no IEX "
        "DownloadString / curl|wget of scripts). Reproduce the behaviour with built-in commands.\n"
        "Respond ONLY as JSON: "
        '{"technique_id","technique_name","attacker_steps":[concrete shell/API commands],'
        '"expected_telemetry":[the exact events/fields/values the rule would match]}.')

    def synthesize_draft_for_eval(self, rule: DetectionRule,
                                  trace: Optional[Trace] = None) -> AttackDraft:
        """EVAL-ONLY: return the LLM's attack DRAFT for a rule, to MEASURE rédaction quality. It is
        NEVER executed/promoted (AttackDraft.executed stays False). This does NOT go through the
        helper gate and does NOT touch :meth:`synthesize_attack` — the PRODUCTION gate (refuse
        without an audited helper, human audit before any execute) is unchanged."""
        cls = self.llm.classify(prompt=rule.raw, labels=self.known_techniques,
                                context={"rule": rule.raw, "keywords": self.catalog.keywords_map()})
        gen = self.llm.generate(
            prompt=f"{self._DRAFT_PROMPT}\n\nDETECTION RULE:\n{rule.raw}",
            context={"intent": "eval_synthesis_draft", "rule": rule.raw, "eval_only": True})
        if trace is not None:
            trace.record("eval_draft", MetaSource.CACHE if gen.cached else MetaSource.LLM,
                         provider=gen.provider, eval_only=True)
        obj = gen.structured if isinstance(gen.structured, dict) else {}
        return AttackDraft(
            rule_id=rule.id, classified_technique=cls.label,
            technique_id=str(obj.get("technique_id", "") or ""),
            technique_name=str(obj.get("technique_name", "") or ""),
            steps=obj.get("attacker_steps") or obj.get("steps") or [],
            expected_telemetry=obj.get("expected_telemetry") or obj.get("telemetry") or [],
            raw=(gen.raw or "")[:4000], provider=gen.provider, eval_only=True, executed=False)

    def synthesize_attack(self, rule: DetectionRule, scope: Scope, trace: Trace) -> AttackInvocation:
        # -- stage 1: classify the rule into a technique -------------------- #
        cls = self.llm.classify(prompt=rule.raw, labels=self.known_techniques,
                                context={"rule": rule.raw, "keywords": self.catalog.keywords_map()})
        trace.record("classify", MetaSource.CACHE if cls.cached else MetaSource.LLM,
                     label=cls.label, confidence=cls.confidence, provider=cls.provider)

        # -- confidence gate: refuse on ambiguity (deterministic) ----------- #
        # A rule too vague to classify confidently must NOT drive an attack — even an
        # audited one — because we'd be acting on an ambiguous input. Fail closed BEFORE
        # any helper resolution / generation / execution.
        if cls.confidence < self.min_classification_confidence:
            trace.record("confidence_gate", MetaSource.DETERMINISTIC, decision="refused",
                         confidence=cls.confidence, threshold=self.min_classification_confidence)
            raise SynthesisError(
                f"classification confidence {cls.confidence:.2f} < threshold "
                f"{self.min_classification_confidence:.2f} for label '{cls.label}': "
                f"rule too ambiguous to synthesize an attack — refusing")

        # -- deterministic middle: normalize + resolve helper --------------- #
        platform = normalize_platform(rule.raw, cls.fields.get("platform"))
        family = self.catalog.tactic_of(cls.label)
        trace.record("normalize", MetaSource.DETERMINISTIC, platform=platform.value,
                     attack_type=(family.value if family else None))
        if family is None:
            raise SynthesisError(f"unknown technique family for label '{cls.label}'")
        helper = self.registry.resolve(platform, family, cls.label)
        if helper is None:
            raise SynthesisError(
                f"no helper for ({platform.value}, {family.value}, {cls.label})")
        trace.record("resolve_helper", MetaSource.DETERMINISTIC, helper=helper.id)

        # -- stage 2: generate helper params (constrained) ------------------ #
        gen = self.llm.generate(
            prompt=f"Fill parameters for helper {helper.id}",
            context={
                "intent": "fill_params",
                "helper": helper.signature(),
                "scope": {"allowed_hosts": sorted(scope.allowed_hosts),
                          "max_attempts": scope.max_attempts},
                "rule_meta": {"frequency": rule.frequency},
            },
        )
        trace.record("generate_params", MetaSource.CACHE if gen.cached else MetaSource.LLM,
                     provider=gen.provider)
        params = dict(gen.structured.get("params", {}))

        # -- anti-hallucination (deterministic) ----------------------------- #
        if not self.registry.exists(helper.id):  # defensive: only audited helpers
            raise SynthesisError("refused: helper id not in registry")
        ok, errors = helper.validate(params)
        if not ok:
            params = self._deterministic_defaults(helper, scope, rule)
            trace.record("anti_hallucination", MetaSource.FALLBACK, errors=errors)
        else:
            trace.record("anti_hallucination", MetaSource.DETERMINISTIC, ok=True)

        # -- scope safety clamps (deterministic, independent of the LLM) ---- #
        params = self._enforce_scope(helper, params, scope)
        ttp = TTP(technique_id=helper.technique_id, name=helper.technique_name,
                  platform=helper.platform, attack_type=helper.attack_type)
        target = params.get("target_host") or sorted(scope.allowed_hosts)[0]
        # plants_artifact + cleanup_verify + ioc_hint come from the AUDITED helper, never
        # from LLM output — so the cleanup-verify guarantee and the grounding anchor can't
        # be weakened by generation.
        return AttackInvocation(helper_id=helper.id, ttp=ttp, target_host=target, params=params,
                                plants_artifact=helper.plants_artifact,
                                cleanup_verify=helper.cleanup_verify,
                                ioc_hint=helper.ioc_hint)

    # ------------------------------------------------------------------ #
    def _deterministic_defaults(self, helper: Helper, scope: Scope, rule: DetectionRule) -> dict:
        params = helper.default_params()
        if "target_host" in params:
            params["target_host"] = sorted(scope.allowed_hosts)[0]
        if "attempts" in params:
            want = rule.frequency or params.get("attempts") or 5
            params["attempts"] = min(scope.max_attempts, int(want))
        return params

    def _enforce_scope(self, helper: Helper, params: dict, scope: Scope) -> dict:
        param_names = {p.name for p in helper.params}
        if "target_host" in param_names:
            if not params.get("target_host") or params["target_host"] not in scope.allowed_hosts:
                params["target_host"] = sorted(scope.allowed_hosts)[0]
        if "attempts" in param_names:
            attempts = params.get("attempts") or 5
            params["attempts"] = max(1, min(int(attempts), scope.max_attempts))
        return params
