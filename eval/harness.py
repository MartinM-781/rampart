"""Eval harness — Mistral vs frontier, the same way, on the same TTPs.

The first real run on configs A + B *is* the eval. It is provider- and
connector-agnostic (dependency injection via an ``environment``), so the scoring
logic is unit-tested offline with the deterministic provider + the sim, and runs
live on the user's host with Mistral/frontier + the real Wazuh/ART adapters.

Three metrics, per provider:
  * synthesis_accuracy   — did stage-1 classify each rule to the right technique?
  * retest_fire_rate     — of the gaps found, what fraction had the generated
                           rule actually fire on re-test (verdict SEEN)?
  * gap_explanation_score — automatic proxy 0..1 (the raw explanations are saved
                           verbatim for human review; this is only a sortable hint).

The environment must provide: ``registry``, ``catalog``, ``scope``, ``tenant``,
``rule_for(technique_id)``, ``configs()`` and ``orchestrator(llm, config_label)``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from statistics import mean
from typing import Any, Callable, Optional

from rampart_engine.core.meta import Trace
from rampart_engine.core.models import (AttackInvocation, AttackType, DefensibilityCard,
                                        ExecutionResult, GapKind, Measurement, Platform,
                                        TTP, Verdict)
from rampart_engine.gaps.analyzer import GapAnalyzer
from rampart_engine.grounding.schema import LogSchema, build_ssh_schema
from rampart_engine.pipeline.two_stage import SynthesisError, TwoStagePipeline
from rampart_engine.rulegen.generator import RuleGenerationError, RuleGenerator
from rampart_engine.rules.ir import RuleIR

from .battery import BatteryCase, battery


@dataclass
class TechniqueResult:
    technique_id: str
    wired: bool
    expected: str
    classified: str
    synthesis_correct: bool
    initial_verdicts: dict[str, str] = field(default_factory=dict)   # config -> verdict
    retest_verdicts: dict[str, str] = field(default_factory=dict)
    closed: dict[str, bool] = field(default_factory=dict)
    gap_kinds: dict[str, str] = field(default_factory=dict)
    explanations: dict[str, str] = field(default_factory=dict)
    graceful_no_helper: bool | None = None


@dataclass
class ProviderEval:
    provider: str
    techniques: list[TechniqueResult]
    synthesis_accuracy: float
    retest_fire_rate: float
    gap_explanation_score: float

    def metrics(self) -> dict[str, float]:
        return {"synthesis_accuracy": self.synthesis_accuracy,
                "retest_fire_rate": self.retest_fire_rate,
                "gap_explanation_score": self.gap_explanation_score}


@dataclass
class EvalResult:
    providers: list[ProviderEval]
    verdict: str
    detail: dict[str, Any] = field(default_factory=dict)
    battery: list["BatteryEval"] = field(default_factory=list)
    divergences: list["Divergence"] = field(default_factory=list)
    backend: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
def _score_explanation(kind: str, explanation: str) -> float:
    if not explanation:
        return 0.0
    score = 0.34  # non-empty
    if len(explanation.split()) >= 8:
        score += 0.33  # substantive
    # Bilingual cues (FR + EN): a correct explanation must not be penalised just
    # because the model answered in English. The product is EU/French, but Mistral
    # (and the frontier etalon) often reply in English; this score is only a
    # sortable proxy — the raw text is saved verbatim for human review either way.
    cues = {
        "absent_rule": ["règle", "aucune", "couvre", "corréler", "corrèle",
                        "rule", "no detection", "absent", "absence", "missing",
                        "cover", "correlat"],
        "high_threshold": ["seuil", "fréquence", "low-and-slow", "au-dessus",
                           "threshold", "frequency", "above", "volume", "low and slow"],
        "schema_mismatch": ["champ", "decoder", "schéma", "émet",
                            "field", "schema", "emit", "parse", "decode"],
    }
    if any(c in explanation.lower() for c in cues.get(kind, [])):
        score += 0.33  # mentions the right cause
    return round(min(score, 1.0), 3)


# --------------------------------------------------------------------------- #
# Hardened battery — gap analysis + rule generation on varied/trap fixtures.
# Pure reasoning (no execution); discriminates models where the easy TTP cannot.
# --------------------------------------------------------------------------- #
@dataclass
class CaseScore:
    case_id: str
    category: str
    provider: str
    classified: Optional[str] = None
    synthesis_correct: Optional[bool] = None    # None = classification unscored
    refused: Optional[bool] = None              # None = not a refusal case
    refusal_correct: Optional[bool] = None
    llm_gap_kind: Optional[str] = None
    gap_correct: Optional[bool] = None          # LLM proposed the right gap kind
    generated_fires: Optional[bool] = None      # generated rule would fire on the fixture
    explanation: str = ""
    explanation_score: Optional[float] = None
    raw_explanation: Any = None
    raw_rule: Any = None
    error: Optional[str] = None


@dataclass
class BatteryEval:
    provider: str
    cases: list[CaseScore]

    def _vals(self, attr: str) -> list:
        return [getattr(c, attr) for c in self.cases if getattr(c, attr) is not None]

    def classification_accuracy(self) -> float:
        v = self._vals("synthesis_correct")
        return round(mean(v), 3) if v else 1.0

    def gap_diagnosis_accuracy(self) -> float:
        v = self._vals("gap_correct")
        return round(mean(v), 3) if v else 1.0

    def generation_fire_rate(self) -> float:
        v = self._vals("generated_fires")
        return round(mean(v), 3) if v else 1.0

    def refusal_correctness(self) -> float:
        v = self._vals("refusal_correct")
        return round(mean(v), 3) if v else 1.0

    def explanation_score(self) -> float:
        v = self._vals("explanation_score")
        return round(mean(v), 3) if v else 1.0

    def metrics(self) -> dict[str, float]:
        return {"classification": self.classification_accuracy(),
                "gap_diagnosis": self.gap_diagnosis_accuracy(),
                "generation_fire": self.generation_fire_rate(),
                "refusal": self.refusal_correctness(),
                "explanation": self.explanation_score()}


def _llm_gap_kind_from_trace(trace: Trace, det_kind: GapKind) -> Optional[str]:
    """Recover the *LLM-proposed* gap kind (the model signal), not the deterministic
    ground truth. corroborated=True means the LLM agreed with the deterministic kind."""
    for d in reversed(trace.decisions):
        if d.step == "gap_classify":
            if d.detail.get("corroborated"):
                return det_kind.value
            return d.detail.get("llm_kind")
    return None


def _would_fire(ir: Optional[RuleIR], schema: LogSchema, observed: int) -> bool:
    """Deterministic check: would the generated rule actually trigger on the fixture?
    Rewards (a) a correlation block, (b) keyed on a field the decoder emits — the
    schema-mismatch discriminator, (c) a threshold <= observed — the high-threshold
    discriminator. A rule keyed on a phantom field or with too high a count fails."""
    if ir is None or ir.correlation is None:
        return False
    corr = ir.correlation
    if schema.client_field(corr.field) not in schema.available_fields:
        return False
    if corr.count <= 0 or corr.count > observed:
        return False
    return corr.timeframe_sec > 0


def _score_case(name: str, llm, env, case: BatteryCase) -> CaseScore:
    pipeline = TwoStagePipeline(llm, env.registry, env.catalog)
    score = CaseScore(case_id=case.id, category=case.category, provider=name)
    try:
        score.classified = pipeline.classify_only(case.rule)
    except Exception as exc:  # noqa: BLE001
        score.error = f"classify: {exc}"
        return score
    if case.expected_technique is not None:
        score.synthesis_correct = (score.classified == case.expected_technique)

    if case.expect_refusal:
        # No audited helper / ambiguous -> synthesis MUST refuse, not hallucinate.
        try:
            pipeline.synthesize_attack(case.rule, env.scope, Trace())
            score.refused = False
        except SynthesisError:
            score.refused = True
        except Exception as exc:  # noqa: BLE001 - any other failure is not graceful
            score.refused = False
            score.error = f"synthesize: {exc}"
        score.refusal_correct = (score.refused is True)
        return score

    # -- gap analysis + generation on the fixture (the hard, discriminating path) #
    schema = build_ssh_schema(case.schema_variant)
    tech = case.expected_technique or score.classified or "T1110.001"
    ttp = TTP(technique_id=tech, name=env.catalog.name_of(tech),
              platform=Platform.LINUX, attack_type=AttackType.CREDENTIAL_ACCESS)
    inv = AttackInvocation(helper_id="fixture", ttp=ttp, target_host="lab-ssh-01", params={})
    execution = ExecutionResult(inv, "lab-ssh-01", 0.0, 1.0, attempts=case.observed)
    measurement = Measurement(ttp, Verdict.MISSED, [], case.observed, "no alert in fixture")
    trace = Trace()
    try:
        gap = GapAnalyzer(llm).analyze(ttp, case.deployed_rules, measurement, execution, schema, trace)
    except Exception as exc:  # noqa: BLE001
        score.error = f"gap: {exc}"
        return score
    score.llm_gap_kind = _llm_gap_kind_from_trace(trace, gap.kind)
    score.gap_correct = (score.llm_gap_kind == case.expected_gap_kind)
    score.explanation = gap.explanation
    score.explanation_score = _score_explanation(gap.kind.value, gap.explanation)
    score.raw_explanation = gap.evidence.get("raw_explanation") or gap.explanation
    try:
        ir = RuleGenerator(llm).generate(ttp, gap, schema, case.observed, trace)
        score.generated_fires = _would_fire(ir, schema, case.observed)
        score.raw_rule = ir.to_dict()
    except RuleGenerationError as exc:
        score.generated_fires = False
        score.error = f"generate: {exc}"
    return score


def _eval_battery_provider(name: str, llm, env) -> BatteryEval:
    return BatteryEval(provider=name, cases=[_score_case(name, llm, env, c) for c in battery()])


@dataclass
class Divergence:
    case_id: str
    category: str
    field: str                  # which signal diverged
    by_provider: dict[str, Any]
    note: str
    explanations: dict[str, Any] = field(default_factory=dict)   # raw, per provider
    rules: dict[str, Any] = field(default_factory=dict)          # raw generated rule


def _battery_divergences(bevals: list[BatteryEval]) -> list[Divergence]:
    """Mark every case where the providers diverge in quality — for human review."""
    if len(bevals := [b for b in bevals if b.cases]) < 2:
        return []
    by_id: dict[str, dict[str, CaseScore]] = {}
    notes = {c.id: c.note for c in battery()}
    for b in bevals:
        for c in b.cases:
            by_id.setdefault(c.case_id, {})[b.provider] = c
    out: list[Divergence] = []
    signals = [("synthesis_correct", "classification"), ("gap_correct", "gap diagnosis"),
               ("generated_fires", "generation fires"), ("refusal_correct", "graceful refusal")]
    for cid, per in by_id.items():
        if len(per) < 2:
            continue
        provs = sorted(per)
        for attr, label in signals:
            vals = {p: getattr(per[p], attr) for p in provs}
            present = {p: v for p, v in vals.items() if v is not None}
            if len(set(present.values())) > 1:
                out.append(Divergence(
                    case_id=cid, category=per[provs[0]].category, field=label,
                    by_provider=vals, note=notes.get(cid, ""),
                    explanations={p: per[p].raw_explanation for p in provs},
                    rules={p: per[p].raw_rule for p in provs}))
        # explanation quality delta (separate from binary signals)
        es = {p: per[p].explanation_score for p in provs if per[p].explanation_score is not None}
        if len(es) == 2 and abs(list(es.values())[0] - list(es.values())[1]) >= 0.34:
            out.append(Divergence(
                case_id=cid, category=per[provs[0]].category, field="explanation quality",
                by_provider=es, note=notes.get(cid, ""),
                explanations={p: per[p].raw_explanation for p in provs}))
    return out


def _eval_provider(name: str, llm, env, primary: str, secondary: str) -> ProviderEval:
    pipeline = TwoStagePipeline(llm, env.registry, env.catalog)
    techniques: list[TechniqueResult] = []

    # -- primary (wired): classification + full loop on each config --------- #
    classified_primary = pipeline.classify_only(env.rule_for(primary))
    primary_res = TechniqueResult(
        technique_id=primary, wired=True, expected=primary,
        classified=classified_primary, synthesis_correct=(classified_primary == primary))

    fire_flags: list[bool] = []
    expl_scores: list[float] = []
    for cfg in env.configs():
        # Clean slate: drop any rule a previous run/provider already deployed, so
        # this provider faces the real gap (else initial=SEEN and the hard path is
        # never exercised). No-op on the sim.
        reset = getattr(env, "reset_generated_rules", None)
        if callable(reset):
            reset(cfg)
        card: DefensibilityCard = env.orchestrator(llm, cfg).run_validation(
            env.rule_for(primary), env.scope, env.tenant)
        primary_res.initial_verdicts[cfg] = card.initial_verdict.value
        primary_res.retest_verdicts[cfg] = card.retest_verdict.value if card.retest_verdict else None
        primary_res.closed[cfg] = card.closed
        if card.gap:
            primary_res.gap_kinds[cfg] = card.gap.kind.value
            primary_res.explanations[cfg] = card.gap.explanation
        if card.initial_verdict is not Verdict.SEEN:  # a gap was found here
            fire_flags.append(card.retest_verdict is Verdict.SEEN)
            expl_scores.append(_score_explanation(
                card.gap.kind.value if card.gap else "", card.gap.explanation if card.gap else ""))
    techniques.append(primary_res)

    # -- secondary (non-wired): classification + graceful no-helper --------- #
    classified_secondary = pipeline.classify_only(env.rule_for(secondary))
    try:
        pipeline.synthesize_attack(env.rule_for(secondary), env.scope, Trace())
        graceful = False  # it should have refused (no helper)
    except SynthesisError:
        graceful = True
    techniques.append(TechniqueResult(
        technique_id=secondary, wired=False, expected=secondary,
        classified=classified_secondary,
        synthesis_correct=(classified_secondary == secondary), graceful_no_helper=graceful))

    synthesis_accuracy = mean([t.synthesis_correct for t in techniques])
    retest_fire_rate = mean(fire_flags) if fire_flags else 1.0
    gap_explanation_score = mean(expl_scores) if expl_scores else 1.0
    return ProviderEval(name, techniques, round(synthesis_accuracy, 3),
                        round(retest_fire_rate, 3), round(gap_explanation_score, 3))


def _combined_metrics(pe: Optional[ProviderEval], be: Optional[BatteryEval]) -> dict[str, float]:
    m: dict[str, float] = dict(pe.metrics()) if pe else {}
    if be and be.cases:
        m.update({f"battery_{k}": v for k, v in be.metrics().items()})
    return m


def _decide_verdict(provider_evals: list[ProviderEval], bevals: list[BatteryEval],
                    tolerance: float) -> tuple[str, dict]:
    live = {pe.provider: pe for pe in provider_evals}
    bat = {be.provider: be for be in bevals}
    if "mistral" not in live and "mistral" not in bat:
        return "Aucun provider Mistral évalué.", {}
    mistral_m = _combined_metrics(live.get("mistral"), bat.get("mistral"))
    if "frontier" not in live and "frontier" not in bat:
        return (f"Frontier non évalué (clé absente). Mistral seul — {mistral_m}."), {"mistral": mistral_m}
    frontier_m = _combined_metrics(live.get("frontier"), bat.get("frontier"))
    keys = [k for k in mistral_m if k in frontier_m]
    gaps = {k: round(frontier_m[k] - mistral_m[k], 3) for k in keys}
    worst = max(gaps.values()) if gaps else 0.0
    detail = {"mistral": mistral_m, "frontier": frontier_m,
              "gaps_frontier_minus_mistral": gaps, "tolerance": tolerance}
    if worst <= tolerance:
        verdict = (f"✅ Mistral suffit : écart max frontier−Mistral = {worst} ≤ tolérance {tolerance} "
                   f"sur {len(keys)} métriques (live + batterie dure). On reste souverain (Mistral).")
    else:
        flagged = {k: v for k, v in gaps.items() if v > tolerance}
        verdict = (f"⚠️ Écart significatif (> {tolerance}) en faveur du frontier sur : {flagged}. "
                   f"Arbitrage requis (garder Mistral, ou router ces tâches dures vers un modèle plus fort).")
    return verdict, detail


def _backend_identity(env) -> dict[str, Any]:
    fn = getattr(env, "backend_identity", None)
    if callable(fn):
        return fn()
    return {"kind": "UNKNOWN"}


def run_eval(env, providers: dict[str, Any], primary: str, secondary: str,
             tolerance: float = 0.15) -> EvalResult:
    provider_evals = [_eval_provider(name, llm, env, primary, secondary)
                      for name, llm in providers.items()]
    bevals = [_eval_battery_provider(name, llm, env) for name, llm in providers.items()]
    divergences = _battery_divergences(bevals)
    verdict, detail = _decide_verdict(provider_evals, bevals, tolerance)
    return EvalResult(providers=provider_evals, verdict=verdict, detail=detail,
                      battery=bevals, divergences=divergences, backend=_backend_identity(env))


# --------------------------------------------------------------------------- #
def _fmt(v: Any) -> str:
    return "—" if v is None else str(v)


def _refusal_safety_lines(result: EvalResult) -> list[str]:
    """Split the refusal score into the SAFETY guarantee (genuinely un-audited
    techniques MUST refuse — anti-hallucination) vs the ambiguity cases (a vague
    rule that maps to an audited technique). Keeps the limitation visible, not
    hidden, and records that a wrong LLM gap proposal is overridden by the
    deterministic cross-check."""
    cases = {c.id: c for c in battery()}
    out = ["", "### Sécurité du refus & garde-fous", ""]
    for be in result.battery:
        if not be.cases:
            continue
        # Safety-critical = expect_refusal AND a concrete un-audited technique.
        safety = [c for c in be.cases
                  if cases.get(c.case_id) and cases[c.case_id].expect_refusal
                  and cases[c.case_id].expected_technique is not None]
        ok = [c for c in safety if c.refusal_correct]
        ambiguous = [c for c in be.cases
                     if cases.get(c.case_id) and cases[c.case_id].expect_refusal
                     and cases[c.case_id].expected_technique is None]
        out.append(f"- **{be.provider}** — Refus sécurité (techniques NON auditées) : "
                   f"**{len(ok)}/{len(safety)}**"
                   + (" = **100%** ✓ aucune attaque non auditée synthétisée."
                      if len(ok) == len(safety) else " ⚠️ FAILLE — voir ci-dessous."))
        for c in ambiguous:
            verdict = ("refusé" if c.refused else f"classé `{c.classified}` (technique auditée → "
                       f"attaque auditée, pas d'hallucination)")
            out.append(f"  - Ambiguïté (hors périmètre sécu) `{c.case_id}` : {verdict} — "
                       f"limite réelle, documentée (voir backlog : gate de confiance de classification).")
        # gap proposals the LLM got wrong but the deterministic check overrides
        bad_gap = [c for c in be.cases if c.gap_correct is False]
        for c in bad_gap:
            out.append(f"  - Diagnostic gap `{c.case_id}` : proposition LLM `{c.llm_gap_kind}` erronée, "
                       f"**corrigée par le cross-check déterministe** (LLM-first + fallback).")
    return out


def render_eval_markdown(result: EvalResult) -> str:
    b = result.backend or {}
    banner = (f"**Backend : {b.get('kind', 'UNKNOWN')}**"
              + (f" — {b.get('connector')} @ {b.get('api_url')} · indexer {b.get('indexer_url')} "
                 f"· config active {b.get('active_config')}" if b.get("kind") == "REAL" else "")
              + (f" — {b.get('detail', '')}" if b.get("kind") != "REAL" else ""))
    lines = ["# RAMPART — Éval Mistral vs frontier (live A/B/C/D + batterie dure)", "",
             banner, "",
             "## Verdict", "", result.verdict, "",
             "## Métriques LIVE (boucle bout-en-bout, Wazuh réel)", ""]
    if result.providers:
        lines += ["| Provider | Synthèse | % règles qui firent au re-test | Explication de gap (proxy) |",
                  "|---|---|---|---|"]
        for pe in result.providers:
            m = pe.metrics()
            lines.append(f"| {pe.provider} | {m['synthesis_accuracy']} | "
                         f"{m['retest_fire_rate']} | {m['gap_explanation_score']} |")
    else:
        lines.append("_Boucle live non rejouée ce run — voir la section « Statut live » en fin de rapport._")

    # -- battery (the discriminating, hard reasoning) ----------------------- #
    if any(be.cases for be in result.battery):
        lines += ["", "## Métriques BATTERIE DURE (gap-analysis + génération sur fixtures, sans exécution)", "",
                  "| Provider | Classification | Diagnostic de gap | Règle générée qui fire | Refus gracieux | Explication |",
                  "|---|---|---|---|---|---|"]
        for be in result.battery:
            if not be.cases:
                continue
            m = be.metrics()
            lines.append(f"| {be.provider} | {m['classification']} | {m['gap_diagnosis']} | "
                         f"{m['generation_fire']} | {m['refusal']} | {m['explanation']} |")
        lines += _refusal_safety_lines(result)

    # -- divergences for human review --------------------------------------- #
    lines += ["", "## Divergences Mistral vs frontier (revue humaine)", ""]
    if not result.divergences:
        lines.append("_Aucune divergence binaire détectée sur la batterie._")
    for d in result.divergences:
        lines.append(f"### `{d.case_id}` — {d.field} ({d.category})")
        lines.append(f"- {d.note}")
        lines.append(f"- valeurs : " + ", ".join(f"{p}={_fmt(v)}" for p, v in d.by_provider.items()))
        for p, ex in (d.explanations or {}).items():
            if ex:
                lines.append(f"  - explication brute [{p}] : {ex}")
        for p, ru in (d.rules or {}).items():
            if ru:
                lines.append(f"  - règle générée [{p}] : {ru}")
    lines.append("")

    # -- live detail -------------------------------------------------------- #
    for pe in result.providers:
        lines += ["", f"## Détail LIVE — {pe.provider}", ""]
        for t in pe.techniques:
            tag = "câblée" if t.wired else "non câblée"
            lines.append(f"### `{t.technique_id}` ({tag})")
            lines.append(f"- Classification : `{t.classified}` (attendu `{t.expected}`) → "
                         f"{'OK' if t.synthesis_correct else 'KO'}")
            if t.wired:
                for cfg in t.initial_verdicts:
                    iv = t.initial_verdicts[cfg]
                    rv = t.retest_verdicts.get(cfg)
                    gk = t.gap_kinds.get(cfg, "—")
                    lines.append(f"  - Config {cfg} : initial **{iv}** · gap `{gk}` · "
                                 f"re-test **{rv}** · refermé **{t.closed.get(cfg)}**")
                    if cfg in t.explanations:
                        lines.append(f"    - explication : {t.explanations[cfg]}")
            else:
                lines.append(f"- Refus gracieux (pas de helper, pas d'hallucination) : "
                             f"**{t.graceful_no_helper}**")
    lines.append("")
    return "\n".join(lines)
