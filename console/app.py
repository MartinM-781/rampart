"""RAMPART console API (FastAPI).

Endpoints:
  POST /validate          -> run a validation, build + store the report, return it
  GET  /report[.md]       -> the last validation's report (JSON / markdown)
  GET  /report/sample[.md]-> a REPRESENTATIVE report (illustrative scale, labelled)
  GET  /health            -> liveness
  GET  /                  -> the React single-page console

Data-honesty is enforced structurally: every report carries `data_source`
("real-measured" | "sim" | "representative") and the UI shows it as a banner.
A simulation or representative sample is NEVER presented as real coverage.

Config over code: host/port/posture-file come from env; no hardcoded deployment
values. The MVP `/validate` runs the deterministic offline SIM loop (data_source
"sim"); when a live lab is wired the same endpoint can run it (data_source
"real-measured") without changing the API.
"""
from __future__ import annotations

import os
import sys
import time
from typing import Any, Optional

# Make the engine + repo-root packages importable when run standalone
# (`python -m console.app`), mirroring the scripts. Under pytest, conftest already
# does this; the inserts are idempotent.
_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (_REPO, os.path.join(_REPO, "engine")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Load .env so live mode has TARGET_HOST / WAZUH_* / MISTRAL_API_KEY (config over
# code; same as the scripts). override=False so real env vars still win.
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(_REPO, ".env"), override=False)
except ImportError:
    pass

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from rampart_engine.core.models import (AttackType, DefensibilityCard, GapDiagnosis,
                                        GapKind, Platform, Tenant, TTP, Verdict)
from rampart_engine.core.meta import MetaSource, Trace
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.report.defensibility import (append_posture, build_report,
                                                 last_posture, load_report,
                                                 render_markdown, save_report)

_HERE = os.path.dirname(os.path.abspath(__file__))
_STATIC = os.path.join(_HERE, "static")
_DIST = os.path.join(_HERE, "web", "dist")   # built Vite bundle (one-command launch)


def _posture_file() -> Optional[str]:
    # Default to a console-local history; override via env (config over code).
    return os.environ.get("RAMPART_CONSOLE_POSTURE_FILE") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), ".console_posture.json")


def _report_store() -> str:
    """Path of the latest persisted REAL run (config over code). Defaults to the same
    eval/out file the prove_* scripts write, so a breadth run populates the console."""
    return os.environ.get("RAMPART_REPORT_STORE") or os.path.join(
        _REPO, "eval", "out", "last_real_report.json")


def _techniques() -> list[str]:
    """The set of TTPs a /validate run covers — CONFIG-DRIVEN (no hardcoded single TTP).
    A deployment lists its wired techniques in RAMPART_CONSOLE_TECHNIQUES; default is the
    one TTP the offline sim faithfully runs end-to-end. We only ever report what we ran."""
    raw = os.environ.get("RAMPART_CONSOLE_TECHNIQUES", "T1110.001")
    return [t.strip() for t in raw.split(",") if t.strip()] or ["T1110.001"]


def _deploy_mode() -> str:
    # Where a generated rule may deploy: LAB (auto closed-loop) | PROD (human-in-the-loop).
    m = (os.environ.get("RAMPART_DEPLOY_MODE", "lab") or "lab").strip().lower()
    return m if m in ("lab", "prod") else "lab"


def _run_cards(env, llm, config_label: str, *, reset: bool) -> list:
    """Run each configured technique through the REAL orchestrator on `config_label`,
    aggregating a multi-TTP card list. A technique with no wired rule, or whose run fails,
    is SKIPPED with a log (never faked, never silently counted) so one TTP can't abort the
    report. build_report aggregates whatever genuinely ran."""
    cards = []
    for tid in _techniques():
        try:
            rule = env.rule_for(tid)
        except Exception as exc:  # noqa: BLE001 - unknown/non-wired technique -> skip honestly
            print(f"[console] skip {tid}: no wired rule ({type(exc).__name__}: {exc})", flush=True)
            continue
        if reset:
            env.reset_generated_rules(config_label)
        try:
            cards.append(env.orchestrator(llm, config_label).run_validation(
                rule, env.scope, env.tenant))
        except Exception as exc:  # noqa: BLE001 - one TTP's failure must not kill the report
            print(f"[console] {tid} run failed: {type(exc).__name__}: {exc}", flush=True)
    return cards


# --------------------------------------------------------------------------- #
# Report builders
# --------------------------------------------------------------------------- #
def run_sim_validation(now: Optional[float] = None) -> dict[str, Any]:
    """Run the deterministic offline loop (fixture SIEM) on the gap config for the
    CONFIG-DRIVEN technique set. REAL engine output, but a SIMULATION — labelled
    data_source='sim'."""
    from eval.environments import SimEvalEnvironment  # repo-local tooling
    env = SimEvalEnvironment()
    cards = _run_cards(env, DeterministicMockProvider(), "B", reset=False)
    now = time.time() if now is None else now
    pf = _posture_file()
    report = build_report(cards, env.tenant, "wazuh-sim", generated_at=now,
                          previous=last_posture(pf), data_source="sim",
                          deploy_mode=_deploy_mode())
    append_posture(pf, report["posture"])
    return report


def _rep_card(tid, tac, name, initial, gap=None, retest=None, rule=None, status="none", deploy_ok=None):
    tr = Trace()
    tr.record("classify", MetaSource.LLM)
    tr.record("execute", MetaSource.DETERMINISTIC)
    if gap:
        tr.record("gap_classify", MetaSource.LLM)
        tr.record("generate_rule", MetaSource.LLM)
    expl = {GapKind.ABSENT_RULE: "Aucune règle ne corrèle les échecs répétés.",
            GapKind.HIGH_THRESHOLD: "La règle existe mais son seuil est au-dessus du volume observé.",
            GapKind.SCHEMA_MISMATCH: "La règle groupe sur un champ que le décodeur n'émet pas."}
    g = GapDiagnosis(gap, expl[gap]) if gap else None
    return DefensibilityCard(ttp=TTP(tid, name, Platform.LINUX, tac), breached=True,
                             initial_verdict=initial, gap=g, generated_rule_native=rule,
                             retest_verdict=retest, remediation_status=status,
                             deploy_ok=deploy_ok, trace=tr)


def run_live_validation(now: Optional[float] = None) -> dict[str, Any]:
    """Run the REAL end-to-end loop against the live Wazuh lab on config B (the gap)
    for the wired TTP: attack -> SIEM misses -> gap -> generate -> deploy -> re-test
    -> proven. data_source='real-measured'. Requires the lab up + a Mistral key
    (config-driven). Raises if the lab is unavailable (the UI then tells the user)."""
    from rampart_engine.config import RampartConfig  # lazy: keeps sim path dep-free
    from rampart_engine.llm.cache import LlmCache
    from rampart_engine.llm.factory import build_provider
    from eval.environments import LiveEvalEnvironment
    # The demo scenario is SSH brute-force; default the framework if unset (config over code).
    os.environ.setdefault("RAMPART_FRAMEWORK", "ssh_brute")
    config = RampartConfig.from_env()
    env = LiveEvalEnvironment(config)
    llm = build_provider(config, provider_name="mistral", cache=LlmCache())
    # reset=True: per technique, clean the generated rule so each TTP faces the genuine gap.
    cards = _run_cards(env, llm, "B", reset=True)
    if not cards:
        raise RuntimeError("aucune technique n'a pu être validée en live (voir logs)")
    now = time.time() if now is None else now
    pf = _posture_file()
    report = build_report(cards, env.tenant, "wazuh", generated_at=now,
                          previous=last_posture(pf), data_source="real-measured",
                          deploy_mode=_deploy_mode())
    append_posture(pf, report["posture"])
    save_report(_report_store(), report)  # so /report/latest can reload this real run
    return report


def representative_report(now: Optional[float] = None) -> dict[str, Any]:
    """Illustrative multi-TTP report to show the shape/scale of a populated
    deployment. NOT a measurement — data_source='representative'."""
    rule = ('<group name="rampart,sshd,attack.t1110.001,">\n'
            '  <rule id="100100" level="12" frequency="5" timeframe="300">\n'
            '    <if_matched_sid>5716</if_matched_sid>\n    <same_source_ip />\n  </rule>\n</group>')
    cards = [
        _rep_card("T1110.001", AttackType.CREDENTIAL_ACCESS, "Brute Force SSH", Verdict.SEEN),
        _rep_card("T1110.003", AttackType.CREDENTIAL_ACCESS, "Password Spraying", Verdict.MISSED,
                  GapKind.ABSENT_RULE, Verdict.SEEN, rule, "deployed", True),
        _rep_card("T1556", AttackType.CREDENTIAL_ACCESS, "Modify Auth Process", Verdict.MISSED,
                  GapKind.HIGH_THRESHOLD),
        _rep_card("T1078", AttackType.PERSISTENCE, "Valid Accounts", Verdict.MISSED, GapKind.ABSENT_RULE),
        _rep_card("T1098.004", AttackType.PERSISTENCE, "SSH Authorized Keys", Verdict.MISSED,
                  GapKind.SCHEMA_MISMATCH),
        _rep_card("T1021.004", AttackType.EXECUTION, "Remote SSH", Verdict.PARTIAL),
    ]
    return build_report(cards, Tenant("tenant__DEMO", "demo"), "wazuh", generated_at=now or 0.0,
                        data_source="representative")


# --------------------------------------------------------------------------- #
# App
# --------------------------------------------------------------------------- #
def create_app() -> FastAPI:
    app = FastAPI(title="RAMPART Console", version="0.1.0")
    state: dict[str, Any] = {"report": None}
    if os.path.isdir(os.path.join(_DIST, "assets")):
        app.mount("/assets", StaticFiles(directory=os.path.join(_DIST, "assets")), name="assets")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/validate")
    def validate(mode: str = "sim") -> dict[str, Any]:
        # mode: "live" = real Wazuh lab (real-measured) | "sim" = offline simulation.
        if mode not in ("live", "sim"):
            raise HTTPException(status_code=400, detail="mode must be 'live' or 'sim'")
        try:
            report = run_live_validation() if mode == "live" else run_sim_validation()
        except Exception as exc:  # noqa: BLE001 - live lab unavailable -> tell the UI cleanly
            if mode == "live":
                raise HTTPException(status_code=503,
                                    detail=f"lab live indisponible ({type(exc).__name__}: {exc}). "
                                           f"Démarrer la stack Wazuh, ou utiliser le mode simulation.")
            raise
        state["report"] = report
        return report

    @app.get("/report")
    def report() -> dict[str, Any]:
        if state["report"] is None:
            raise HTTPException(status_code=404, detail="no validation yet — POST /validate first")
        return state["report"]

    @app.get("/report.md")
    def report_md() -> Response:
        if state["report"] is None:
            raise HTTPException(status_code=404, detail="no validation yet — POST /validate first")
        return Response(render_markdown(state["report"]), media_type="text/markdown; charset=utf-8")

    @app.get("/report/latest")
    def report_latest() -> dict[str, Any]:
        # The latest PERSISTED real run (e.g. a prove_breadth campaign). real-measured +
        # carries generated_at so the UI shows WHEN it was measured (honest about recency).
        rep = load_report(_report_store())
        if rep is None:
            raise HTTPException(status_code=404,
                                detail="aucun run réel persisté — lancer un prove_breadth "
                                       "(ou /validate?mode=live) d'abord")
        return rep

    @app.get("/report/latest.md")
    def report_latest_md() -> Response:
        rep = load_report(_report_store())
        if rep is None:
            raise HTTPException(status_code=404, detail="aucun run réel persisté")
        return Response(render_markdown(rep), media_type="text/markdown; charset=utf-8")

    @app.get("/report/sample")
    def report_sample() -> dict[str, Any]:
        return representative_report()

    @app.get("/report/sample.md")
    def report_sample_md() -> Response:
        return Response(render_markdown(representative_report()),
                        media_type="text/markdown; charset=utf-8")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        # Prefer the built Vite bundle; fall back to the no-build CDN page.
        for path in (os.path.join(_DIST, "index.html"), os.path.join(_STATIC, "index.html")):
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    return HTMLResponse(fh.read())
        return HTMLResponse("<h1>RAMPART Console</h1><p>UI non buildée — voir console/README.md.</p>")

    return app


app = create_app()


def main() -> None:  # pragma: no cover - manual run
    import uvicorn
    host = os.environ.get("RAMPART_CONSOLE_HOST", "127.0.0.1")
    port = int(os.environ.get("RAMPART_CONSOLE_PORT", "8800"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":  # pragma: no cover
    main()
