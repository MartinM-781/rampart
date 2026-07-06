"""Defensibility report — the buyer-facing output, built deterministically.

Pins the honesty rules: PROVEN coverage only (SEEN or closed), under-radar =
breached & not proven, remediation priority by verdict/gap, posture trend, and a
deterministic _meta.source trace on the aggregation.
"""
from rampart_engine.core.meta import MetaSource
from rampart_engine.core.models import (AttackType, DefensibilityCard, GapDiagnosis,
                                        GapKind, Platform, Tenant, TTP, Verdict)
from rampart_engine.report.defensibility import (append_posture, build_report,
                                                 last_posture, load_report, render_markdown,
                                                 save_report)

_TENANT = Tenant(id="tenant__DEMO", name="demo")


def _ttp(tid, tactic=AttackType.CREDENTIAL_ACCESS, name="t"):
    return TTP(tid, name, Platform.LINUX, tactic)


def _card(tid, initial, *, tactic=AttackType.CREDENTIAL_ACCESS, gap_kind=None,
          retest=None, rule=None, status="none", deploy_ok=None):
    gap = GapDiagnosis(gap_kind, f"because {gap_kind.value if gap_kind else 'x'}") if gap_kind else None
    return DefensibilityCard(ttp=_ttp(tid, tactic), breached=True, initial_verdict=initial,
                             gap=gap, generated_rule_native=rule, retest_verdict=retest,
                             remediation_status=status, deploy_ok=deploy_ok)


def _sample_cards():
    return [
        _card("T1110.001", Verdict.SEEN),                                              # proven (baseline)
        _card("T1110.003", Verdict.MISSED, gap_kind=GapKind.ABSENT_RULE,
              retest=Verdict.SEEN, rule="<rule/>", status="deployed", deploy_ok=True), # proven (closed)
        _card("T1078", Verdict.MISSED, tactic=AttackType.PERSISTENCE,
              gap_kind=GapKind.ABSENT_RULE),                                           # under radar P1
        _card("T1556", Verdict.MISSED, gap_kind=GapKind.HIGH_THRESHOLD),               # under radar P2
        _card("T1098", Verdict.PARTIAL, tactic=AttackType.PERSISTENCE),                # under radar P2
    ]


def test_report_store_round_trip(tmp_path):
    rep = build_report(_sample_cards(), _TENANT, "wazuh", generated_at=123.0,
                       data_source="real-measured")
    path = str(tmp_path / "store.json")
    save_report(path, rep)
    back = load_report(path)
    assert back is not None
    assert back["data_source"] == "real-measured" and back["generated_at"] == 123.0
    assert {c["technique_id"] for c in back["cards"]} == {c["technique_id"] for c in rep["cards"]}


def test_load_report_none_when_absent_or_corrupt(tmp_path):
    assert load_report(str(tmp_path / "nope.json")) is None
    bad = tmp_path / "bad.json"; bad.write_text("{not json", encoding="utf-8")
    assert load_report(str(bad)) is None
    nocards = tmp_path / "nc.json"; nocards.write_text('{"x":1}', encoding="utf-8")
    assert load_report(str(nocards)) is None       # not a report (no cards) -> None, never raises


def test_remediation_surfaces_ia_authorship_and_audit_gate():
    # A gap closed by a generated rule = AI-authored fix. The report surfaces WHO drafted it
    # and the deploy gate (LAB auto closed-loop vs PROD human-in-the-loop) — the augmentation-
    # of-expert loop, never "AI auto-changes prod".
    cards = [_card("T1110.003", Verdict.MISSED, gap_kind=GapKind.ABSENT_RULE,
                   retest=Verdict.SEEN, rule="<rule/>", status="deployed", deploy_ok=True)]
    lab = build_report(cards, _TENANT, "wazuh", deploy_mode="lab")["remediations"][0]
    assert lab["authored_by"] == "IA" and "LAB" in lab["audit_gate"]
    prod = build_report(cards, _TENANT, "wazuh", deploy_mode="prod")["remediations"][0]
    assert prod["authored_by"] == "IA" and "PROD" in prod["audit_gate"]
    assert "human-in-the-loop" in prod["audit_gate"]


def test_hardening_remediation_is_not_ia_authored():
    # No generated rule -> operator hardening, no AI-deploy gate.
    cards = [_card("T1556", Verdict.MISSED, gap_kind=GapKind.HIGH_THRESHOLD)]
    rem = build_report(cards, _TENANT, "wazuh")["remediations"][0]
    assert rem["authored_by"] == "opérateur" and rem["audit_gate"] is None


def test_invalid_deploy_mode_rejected():
    import pytest
    with pytest.raises(ValueError):
        build_report(_sample_cards(), _TENANT, "wazuh", deploy_mode="staging")


def test_proven_coverage_counts_only_seen_or_closed():
    r = build_report(_sample_cards(), _TENANT, "wazuh")
    s = r["summary"]
    assert s["proven"] == 2 and s["total"] == 5
    assert s["proven_coverage_pct"] == round(2 / 5, 3)
    assert s["under_radar"] == 3


def test_under_radar_lists_breached_and_unproven():
    r = build_report(_sample_cards(), _TENANT, "wazuh")
    ids = {u["technique_id"] for u in r["under_radar"]}
    assert ids == {"T1078", "T1556", "T1098"}
    assert "T1110.001" not in ids and "T1110.003" not in ids  # proven never under radar


def test_heatmap_groups_by_tactic_with_proven_only():
    r = build_report(_sample_cards(), _TENANT, "wazuh")
    by_tactic = {row["tactic"]: row for row in r["heatmap"]}
    # credential_access: T1110.001 proven, T1110.003 proven, T1556 gap -> 2/3
    assert by_tactic["credential_access"]["proven"] == 2
    assert by_tactic["credential_access"]["gap"] == 1
    # persistence: T1078 gap, T1098 gap -> 0/2
    assert by_tactic["persistence"]["proven"] == 0
    assert by_tactic["persistence"]["total"] == 2


def test_remediation_priority_by_verdict_and_gap():
    r = build_report(_sample_cards(), _TENANT, "wazuh")
    prio = {rem["technique_id"]: rem["priority"] for rem in r["remediations"]}
    assert prio["T1078"] == "P1"        # absent rule, missed -> invisible
    assert prio["T1556"] == "P2"        # high threshold
    assert prio["T1098"] == "P2"        # partial
    assert prio["T1110.003"] == "P3"    # closed -> maintain the deployed rule
    assert "T1110.001" not in prio      # already covered (P0) -> no remediation row
    # P1 sorts first
    assert r["remediations"][0]["priority"] == "P1"


def test_trace_is_deterministic_meta_source():
    r = build_report(_sample_cards(), _TENANT, "wazuh")
    steps = {d["step"] for d in r["trace"]}
    assert {"report_aggregate", "coverage_classify", "remediation_prioritize",
            "posture_snapshot"} <= steps
    assert all(d["_meta"]["source"] == MetaSource.DETERMINISTIC.value for d in r["trace"])


def test_posture_delta_tracks_newly_proven():
    # run 1: T1110.003 not yet closed (under radar) ; run 2: closed (proven)
    cards1 = [_card("T1110.003", Verdict.MISSED, gap_kind=GapKind.ABSENT_RULE)]
    r1 = build_report(cards1, _TENANT, "wazuh", generated_at=100.0)
    cards2 = [_card("T1110.003", Verdict.MISSED, gap_kind=GapKind.ABSENT_RULE,
                    retest=Verdict.SEEN, rule="<rule/>")]
    r2 = build_report(cards2, _TENANT, "wazuh", generated_at=200.0, previous=r1["posture"])
    d = r2["posture_delta"]
    assert d["newly_proven"] == ["T1110.003"]
    assert d["proven_pct_change"] == 1.0
    assert d["since"] == 100.0


def test_posture_persistence_round_trip(tmp_path):
    path = str(tmp_path / "posture.json")
    r = build_report(_sample_cards(), _TENANT, "wazuh", generated_at=42.0)
    append_posture(path, r["posture"])
    assert last_posture(path)["generated_at"] == 42.0
    assert last_posture(path)["proven_coverage_pct"] == round(2 / 5, 3)


def test_markdown_renders_key_sections():
    md = render_markdown(build_report(_sample_cards(), _TENANT, "wazuh"))
    for section in ("Rapport de défendabilité", "Couverture prouvée",
                    "Heatmap de couverture", "sous le radar", "Remédiation priorisée",
                    "Détail par TTP"):
        assert section in md
    assert "P1" in md and "T1078" in md
