"""Console API tests — endpoints + the data-honesty invariant.

The single most important guarantee: a report's data_source is always set and
truthful — a simulation or a representative sample is NEVER labelled (or served)
as real coverage.
"""
import pytest
from fastapi.testclient import TestClient

from console.app import create_app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    # isolate the posture history so /validate calls don't pollute the repo
    monkeypatch.setenv("RAMPART_CONSOLE_POSTURE_FILE", str(tmp_path / "posture.json"))
    return TestClient(create_app())


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_report_404_before_validate(client):
    assert client.get("/report").status_code == 404
    assert client.get("/report.md").status_code == 404


def test_validate_runs_sim_and_labels_it_sim(client):
    r = client.post("/validate")
    assert r.status_code == 200
    rep = r.json()
    assert rep["data_source"] == "sim"            # labelled simulation
    assert rep["data_source"] != "real-measured"  # never mislabelled as real
    assert rep["posture"]["data_source"] == "sim"
    # the loop ran for real: structure is present
    for key in ("summary", "heatmap", "remediations", "posture", "cards", "trace"):
        assert key in rep
    # report is now retrievable
    assert client.get("/report").json()["data_source"] == "sim"


def test_validate_markdown_shows_simulation_banner(client):
    client.post("/validate")
    md = client.get("/report.md").text
    assert "SIMULATION" in md and "PAS une couverture réelle" in md


def test_sample_is_representative_never_real(client):
    rep = client.get("/report/sample").json()
    assert rep["data_source"] == "representative"
    assert rep["data_source"] != "real-measured"
    # representative sample is multi-TTP / multi-tactic (shows scale)
    assert len(rep["cards"]) >= 5
    assert len({c["tactic"] for c in rep["cards"]}) >= 2
    md = client.get("/report/sample.md").text
    assert "EXEMPLE REPRÉSENTATIF" in md and "PAS une mesure" in md


def test_no_report_is_ever_labelled_real_without_a_live_run(client):
    # MVP has no live lab wired into the API -> nothing should claim real-measured.
    client.post("/validate")
    for url in ("/report", "/report/sample"):
        assert client.get(url).json()["data_source"] in {"sim", "representative"}


def test_validate_is_config_driven_and_skips_unwired(tmp_path, monkeypatch):
    # /validate covers a CONFIG-DRIVEN technique set (no hardcoded single TTP). A technique
    # with no wired rule is skipped honestly (never faked); the report builds from what ran.
    monkeypatch.setenv("RAMPART_CONSOLE_POSTURE_FILE", str(tmp_path / "p.json"))
    monkeypatch.setenv("RAMPART_CONSOLE_TECHNIQUES", "T9999,T1110.001")  # T9999 has no rule
    client = TestClient(create_app())
    rep = client.post("/validate").json()
    ids = {c["technique_id"] for c in rep["cards"]}
    assert "T1110.001" in ids and "T9999" not in ids   # bogus skipped, real one ran
    assert rep["summary"]["total"] == len(rep["cards"])  # only what genuinely ran is counted


def test_latest_404_before_any_real_run(tmp_path, monkeypatch):
    monkeypatch.setenv("RAMPART_REPORT_STORE", str(tmp_path / "none.json"))
    client = TestClient(create_app())
    assert client.get("/report/latest").status_code == 404


def test_latest_serves_persisted_real_run(tmp_path, monkeypatch):
    # A prove_breadth run persists a real-measured report; the console reloads it verbatim,
    # labelled real-measured + carrying its measurement timestamp (recency is honest).
    from rampart_engine.core.models import (AttackType, DefensibilityCard, Platform, Tenant,
                                            TTP, Verdict)
    from rampart_engine.report.defensibility import build_report, save_report
    store = str(tmp_path / "last_real_report.json")
    monkeypatch.setenv("RAMPART_REPORT_STORE", store)
    card = DefensibilityCard(ttp=TTP("T1558.003", "Kerberoasting", Platform.LINUX,
                                     AttackType.CREDENTIAL_ACCESS),
                             breached=True, initial_verdict=Verdict.MISSED)
    rep = build_report([card], Tenant("tenant__DEMO", "demo"), "wazuh",
                       generated_at=1000.0, data_source="real-measured")
    save_report(store, rep)
    client = TestClient(create_app())
    got = client.get("/report/latest").json()
    assert got["data_source"] == "real-measured" and got["generated_at"] == 1000.0
    assert got["cards"][0]["technique_id"] == "T1558.003"
    md = client.get("/report/latest.md").text
    assert "DONNÉES RÉELLES" in md


def test_index_serves_console_html(client):
    # Serves the built Vite bundle if present, else the no-build CDN page; both
    # carry the RAMPART title (the SPA action labels live in the JS bundle).
    res = client.get("/")
    assert res.status_code == 200
    assert "RAMPART" in res.text
