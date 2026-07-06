"""Defensibility report — the buyer-facing output (the North Star).

Deterministic aggregation of the per-TTP DefensibilityCards (the AI value — gap
explanation + generated rule — already lives in the cards and their traces). This
layer is plumbing: per TTP breached? x seen/partial/missed, attack paths under the
radar, a PROVEN-coverage heatmap, prioritised remediation (rules + hardening), and
posture over time. Every derivation stamps `_meta.source = deterministic`.

Honesty rule (the differentiator): a TTP counts as COVERED only if a run *proved*
detection — initial SEEN, or a gap closed by a re-test SEEN. MISSED / PARTIAL-not-
closed = under the radar. Untested techniques are never claimed as covered.
"""
from __future__ import annotations

import json
import os
from typing import Any, Optional

from ..core.meta import MetaSource, Trace
from ..core.models import DefensibilityCard, GapKind, Tenant, Verdict

_VERDICT_MARK = {Verdict.SEEN: "✅ vu", Verdict.PARTIAL: "🟡 partiel", Verdict.MISSED: "❌ raté"}

# Deterministic hardening guidance per gap kind (the LLM already explained the gap
# and generated the rule; this is the operator-facing "what to change").
_HARDENING = {
    GapKind.ABSENT_RULE: "Détection absente : déployer la règle de corrélation générée.",
    GapKind.HIGH_THRESHOLD: "Seuil trop haut : abaisser la fréquence de la règle existante "
                            "au niveau réellement observé.",
    GapKind.SCHEMA_MISMATCH: "Désalignement de schéma : aligner le champ de corrélation sur "
                             "le décodeur du client (ou corriger le décodeur).",
}


def _proven_detected(c: DefensibilityCard) -> bool:
    """Detection PROVEN by a run: initial SEEN, or a gap closed by re-test SEEN."""
    return c.initial_verdict is Verdict.SEEN or c.closed


def _priority(c: DefensibilityCard) -> str:
    if _proven_detected(c):
        return "P3" if c.closed else "P0"  # P0 = already covered, nothing to do
    kind = c.gap.kind if c.gap else None
    if kind in (GapKind.HIGH_THRESHOLD, GapKind.SCHEMA_MISMATCH):
        return "P2"
    if c.initial_verdict is Verdict.PARTIAL:
        return "P2"
    return "P1"  # absent rule / missed -> attack invisible -> top priority


# How the cards were obtained — NEVER blur these (data-honesty rule):
#   real-measured : a live SIEM run proved each verdict end-to-end.
#   sim           : an offline simulation (deterministic engine, fixture SIEM).
#   representative: illustrative cards to show the report's shape / scale — NOT a
#                   measurement; must never be presented as real coverage.
_DATA_SOURCES = {"real-measured", "sim", "representative", "unknown"}


# Where a generated rule may be deployed — the augmentation-of-expert gate (CLAUDE.md:
# auto-deploy closed-loop in LAB only; human-in-the-loop in PROD). The console surfaces this
# per remediation so the buyer sees the loop is "AI drafts -> expert audits -> proof", never
# "AI auto-changes prod".
_AUDIT_GATE = {
    "lab": "closed-loop LAB — règle IA auto-déployée puis re-testée (preuve).",
    "prod": "human-in-the-loop PROD — audit expert requis avant déploiement.",
}


def build_report(cards: list[DefensibilityCard], tenant: Tenant, siem_name: str, *,
                 generated_at: float = 0.0, previous: Optional[dict] = None,
                 trace: Optional[Trace] = None, data_source: str = "unknown",
                 deploy_mode: str = "lab") -> dict[str, Any]:
    if data_source not in _DATA_SOURCES:
        raise ValueError(f"data_source must be one of {_DATA_SOURCES}, got {data_source!r}")
    if deploy_mode not in _AUDIT_GATE:
        raise ValueError(f"deploy_mode must be one of {set(_AUDIT_GATE)}, got {deploy_mode!r}")
    trace = trace if trace is not None else Trace()
    summary = {"seen": 0, "partial": 0, "missed": 0, "closed": 0, "under_radar": 0, "proven": 0}
    findings, under_radar, remediations = [], [], []
    proven_ids, under_radar_ids = [], []
    heat: dict[str, dict[str, int]] = {}

    for c in cards:
        proven = _proven_detected(c)
        radar = c.breached and not proven
        summary[c.initial_verdict.value] = summary.get(c.initial_verdict.value, 0) + 1
        if c.closed:
            summary["closed"] += 1
        if proven:
            summary["proven"] += 1
            proven_ids.append(c.ttp.technique_id)
        if radar:
            summary["under_radar"] += 1
            under_radar_ids.append(c.ttp.technique_id)
            under_radar.append({"technique_id": c.ttp.technique_id, "name": c.ttp.name,
                                "initial_verdict": c.initial_verdict.value,
                                "reason": (c.gap.explanation if c.gap else c.initial_verdict.value)})

        tactic = c.ttp.attack_type.value
        cell = heat.setdefault(tactic, {"proven": 0, "gap": 0, "total": 0})
        cell["total"] += 1
        cell["proven" if proven else "gap"] += 1

        prio = _priority(c)
        if prio != "P0":
            if c.closed:
                action = ("Règle générée et déployée (re-test SEEN) — maintenir et "
                          "surveiller la non-régression.")
            elif c.gap:
                action = _HARDENING.get(c.gap.kind, "Déployer la règle générée pour la technique.")
            else:
                action = "Déployer une règle couvrant la technique."
            ia_authored = bool(c.generated_rule_native)
            remediations.append({
                "technique_id": c.ttp.technique_id, "name": c.ttp.name, "priority": prio,
                "kind": "detection_rule" if ia_authored else "hardening",
                "action": action,
                "rule_native": c.generated_rule_native,
                "status": "refermé" if c.closed else c.remediation_status,
                # Augmentation-of-expert surface: WHO drafted the fix and WHERE it may deploy.
                "authored_by": "IA" if ia_authored else "opérateur",
                "audit_gate": _AUDIT_GATE[deploy_mode] if ia_authored else None,
            })

        findings.append(_card_dict(c, proven, radar))

    summary["total"] = len(cards)
    summary["proven_coverage_pct"] = round(summary["proven"] / len(cards), 3) if cards else 0.0
    trace.record("report_aggregate", MetaSource.DETERMINISTIC, ttps=len(cards),
                 proven=summary["proven"], under_radar=summary["under_radar"])

    heatmap = []
    for tactic, cell in sorted(heat.items()):
        pct = round(cell["proven"] / cell["total"], 3) if cell["total"] else 0.0
        heatmap.append({"tactic": tactic, **cell, "proven_pct": pct})
    trace.record("coverage_classify", MetaSource.DETERMINISTIC, tactics=len(heatmap))

    prio_rank = {"P1": 0, "P2": 1, "P3": 2}
    remediations.sort(key=lambda r: (prio_rank.get(r["priority"], 9), r["technique_id"]))
    trace.record("remediation_prioritize", MetaSource.DETERMINISTIC, items=len(remediations))

    posture = {"generated_at": generated_at, "totals": dict(summary),
               "proven_coverage_pct": summary["proven_coverage_pct"],
               "data_source": data_source,
               "proven_ids": sorted(proven_ids), "under_radar_ids": sorted(under_radar_ids)}
    delta = _posture_delta(previous, posture) if previous else None
    trace.record("posture_snapshot", MetaSource.DETERMINISTIC,
                 proven_coverage_pct=posture["proven_coverage_pct"])

    return {
        "tenant": tenant.id, "siem": siem_name, "generated_at": generated_at,
        "data_source": data_source,
        "summary": summary, "cards": findings, "under_radar": under_radar,
        "heatmap": heatmap, "remediations": remediations,
        "posture": posture, "posture_delta": delta,
        "trace": trace.to_list(),
    }


def _posture_delta(prev: dict, cur: dict) -> dict[str, Any]:
    prev_proven, cur_proven = set(prev.get("proven_ids", [])), set(cur["proven_ids"])
    prev_radar, cur_radar = set(prev.get("under_radar_ids", [])), set(cur["under_radar_ids"])
    return {
        "newly_proven": sorted(cur_proven - prev_proven),
        "regressed_under_radar": sorted(cur_radar - prev_radar),
        "proven_pct_change": round(cur["proven_coverage_pct"] - prev.get("proven_coverage_pct", 0.0), 3),
        "since": prev.get("generated_at", 0.0),
    }


def _card_dict(c: DefensibilityCard, proven: bool, under_radar: bool) -> dict[str, Any]:
    return {
        "technique_id": c.ttp.technique_id,
        "technique": c.ttp.name,
        "tactic": c.ttp.attack_type.value,
        "initial_verdict": c.initial_verdict.value,
        "retest_verdict": c.retest_verdict.value if c.retest_verdict else None,
        "closed": c.closed,
        "proven_detected": proven,
        "under_radar": under_radar,
        "remediation_status": c.remediation_status,
        "deploy_ok": c.deploy_ok,
        "telemetry_remediation": c.telemetry_remediation,
        "gap": None if not c.gap else {"kind": c.gap.kind.value, "explanation": c.gap.explanation},
        "generated_rule": c.generated_rule_native,
        "trace": c.trace.to_list() if c.trace else [],
    }


# --------------------------------------------------------------------------- #
# Posture over time — append-only JSON history (path is config-driven).
# --------------------------------------------------------------------------- #
def posture_path(default: str = "posture_history.json") -> Optional[str]:
    return os.environ.get("RAMPART_POSTURE_FILE") or default


def load_posture_history(path: Optional[str]) -> list[dict[str, Any]]:
    if not path or not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def last_posture(path: Optional[str]) -> Optional[dict[str, Any]]:
    hist = load_posture_history(path)
    return hist[-1] if hist else None


def append_posture(path: Optional[str], posture: dict[str, Any]) -> None:
    """Append one posture snapshot so trend can be computed across runs."""
    if not path:
        return
    hist = load_posture_history(path)
    hist.append(posture)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(hist, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- #
# Report store — persist a built report so the console can reload the LATEST real
# run (real-measured cards survive the process that produced them). Path is
# config-driven; the prove_* scripts write it, the console reads it.
# --------------------------------------------------------------------------- #
def save_report(path: Optional[str], report: dict[str, Any]) -> None:
    """Atomically persist a built report (JSON) for later reload (e.g. the latest
    real-measured prove run). No-op if path is empty."""
    if not path:
        return
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)  # atomic: never serve a half-written report


def load_report(path: Optional[str]) -> Optional[dict[str, Any]]:
    """Load a persisted report, or None if absent/corrupt (never raise — the console
    falls back to 'no run yet')."""
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError):
        return None
    return data if isinstance(data, dict) and "cards" in data else None


def _mark(verdict_value: str | None) -> str:
    if not verdict_value:
        return "—"
    return _VERDICT_MARK.get(Verdict(verdict_value), verdict_value)


_DATA_SOURCE_BANNER = {
    "real-measured": "🟢 DONNÉES RÉELLES — mesurées end-to-end sur le SIEM live.",
    "sim": "🟠 SIMULATION — run hors-ligne (SIEM simulé). PAS une couverture réelle.",
    "representative": "🔵 EXEMPLE REPRÉSENTATIF — cartes illustratives (forme/échelle). "
                      "PAS une mesure, ne reflète aucune couverture réelle.",
    "unknown": "⚪ SOURCE INCONNUE.",
}


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# RAMPART — Rapport de défendabilité", "",
        f"> **{_DATA_SOURCE_BANNER.get(report.get('data_source', 'unknown'))}**", "",
        f"Tenant `{report['tenant']}` · SIEM `{report['siem']}`", "",
        "## Posture", "",
        f"- **Couverture prouvée : {round(s['proven_coverage_pct'] * 100, 1)}%** "
        f"({s['proven']}/{s['total']} TTP détectés et prouvés par un run)",
        f"- Sous le radar : **{s['under_radar']}** · vu {s['seen']} · partiel {s['partial']} "
        f"· raté {s['missed']} · gaps refermés {s['closed']}",
    ]
    d = report.get("posture_delta")
    if d:
        lines.append(f"- Évolution : couverture {d['proven_pct_change']:+} · "
                     f"nouveaux prouvés {d['newly_proven'] or '—'} · "
                     f"régressions sous radar {d['regressed_under_radar'] or '—'}")

    # -- proven-coverage heatmap (by tactic) -------------------------------- #
    lines += ["", "## Heatmap de couverture *prouvée* (par tactique)", "",
              "| Tactique | Prouvé | Gap | Total | Couverture |", "|---|---|---|---|---|"]
    for row in report["heatmap"]:
        lines.append(f"| {row['tactic']} | {row['proven']} | {row['gap']} | {row['total']} | "
                     f"{round(row['proven_pct'] * 100, 1)}% |")

    # -- attack paths under the radar --------------------------------------- #
    lines += ["", "## Chemins d'attaque sous le radar", ""]
    if not report["under_radar"]:
        lines.append("_Aucun : toute technique testée est détectée (couverture prouvée)._")
    for u in report["under_radar"]:
        lines.append(f"- `{u['technique_id']}` {u['name']} — initial **{_mark(u['initial_verdict'])}** "
                     f"· {u['reason']}")

    # -- prioritised remediation -------------------------------------------- #
    lines += ["", "## Remédiation priorisée", ""]
    if not report["remediations"]:
        lines.append("_Rien à remédier : couverture prouvée sur tout le périmètre testé._")
    else:
        lines += ["| Priorité | TTP | Type | Origine | Action | Statut |",
                  "|---|---|---|---|---|---|"]
        for r in report["remediations"]:
            origin = r.get("authored_by", "—")
            if r.get("audit_gate"):
                origin += f" · {r['audit_gate']}"
            lines.append(f"| **{r['priority']}** | `{r['technique_id']}` | {r['kind']} | "
                         f"{origin} | {r['action']} | {r['status']} |")

    # -- per-TTP detail ----------------------------------------------------- #
    lines += ["", "## Détail par TTP", "",
              "| TTP | Verdict initial | Gap | Re-test | Refermé | Prouvé |",
              "|---|---|---|---|---|---|"]
    for c in report["cards"]:
        rv = _mark(c["retest_verdict"]) if c["retest_verdict"] else "—"
        gap = c["gap"]["kind"] if c["gap"] else "—"
        lines.append(f"| `{c['technique_id']}` {c['technique']} | {_mark(c['initial_verdict'])} | "
                     f"{gap} | {rv} | {'oui' if c['closed'] else '—'} | "
                     f"{'oui' if c['proven_detected'] else 'non'} |")
    for c in report["cards"]:
        lines += ["", f"### {c['technique_id']} — {c['technique']} ({c['tactic']})", ""]
        lines.append(f"- Verdict initial : **{_mark(c['initial_verdict'])}** · "
                     f"couverture prouvée : **{'oui' if c['proven_detected'] else 'non'}**")
        if c["gap"]:
            lines.append(f"- Gap : **{c['gap']['kind']}** — {c['gap']['explanation']}")
        if c["generated_rule"]:
            lines += ["- Règle générée (Wazuh natif, ancrée sur le schéma) :", "",
                      "```xml", c["generated_rule"].rstrip(), "```"]
        lines.append(f"- Remédiation : `{c['remediation_status']}`"
                     + ("" if c["deploy_ok"] is None else f" · deploy_ok={c['deploy_ok']}"))
        tr = c.get("telemetry_remediation")
        if tr:
            # Honesty: a NO_TELEMETRY gap is a HEAVIER lift — host-level telemetry, not
            # just a SIEM rule — and the proof is attributed to the source that ACTUALLY ran.
            state = (f"déployée en lab (source **{tr['kind']}**)" if tr.get("ok")
                     else "**non déployée** — remédiation host requise (human-in-the-loop)")
            lines.append(f"- Télémétrie (lift host, pas qu'une règle) : {state}. {tr.get('detail','')}")
        if c["retest_verdict"]:
            lines.append(f"- Re-test après déploiement : **{_mark(c['retest_verdict'])}** "
                         f"→ gap refermé : **{'oui' if c['closed'] else 'non'}**")
        if c["trace"]:
            lines.append(f"- Traçage `_meta.source` : {', '.join(d['_meta']['source'] for d in c['trace'])}")
    lines.append("")
    return "\n".join(lines)
