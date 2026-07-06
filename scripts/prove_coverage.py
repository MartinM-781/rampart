"""Fresh defensibility report over the AUDITED breadth lot — all REAL-measured.

Runs the full validation loop LIVE against the real Wazuh lab for each audited
executable TTP (cron T1053.003 + local account T1136.001 + unix shell T1059.004),
then builds ONE defensibility report so the heatmap shows the three as proven REAL
coverage — no "representative" rows for these. data_source="real-measured".

    TELEMETRY_TARGET_EXEC_CMD=... python scripts/prove_coverage.py

NOTE: ~3 live loops (each deploy restarts the manager); the connector's retry windows
absorb the restarts. T1059.004 needs the host BLIND at its start, so snoopy is disabled
up front (cron/account don't touch it).
"""
import os
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "engine"))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

from rampart_engine.catalog import TechniqueCatalog                # noqa: E402
from rampart_engine.config import RampartConfig                    # noqa: E402
from rampart_engine.core.models import DetectionRule, Scope, Tenant  # noqa: E402
from rampart_engine.frameworks.atomic_red_team import AtomicRedTeamFramework, SubprocessRunner  # noqa: E402
from rampart_engine.grounding.schema import build_ssh_schema       # noqa: E402
from rampart_engine.helpers.linux import build_default_registry    # noqa: E402
from rampart_engine.llm.cache import LlmCache                      # noqa: E402
from rampart_engine.llm.factory import build_provider             # noqa: E402
from rampart_engine.loop.orchestrator import CampaignOrchestrator  # noqa: E402
from rampart_engine.report.defensibility import build_report, render_markdown  # noqa: E402
from rampart_engine.siem.wazuh import WazuhConnector              # noqa: E402

# Audited executable TTPs + their rule-under-test prose (the gap scenario synthesises
# the attack from this, exactly as the per-technique proof does).
_TTPS = [
    ("T1053.003", "Detection: an attacker drops a cron job in /etc/cron.d to execute a "
                  "command on a schedule — persistence via cron (T1053.003)."),
    ("T1136.001", "Detection: an attacker creates a local user account (useradd) to "
                  "establish persistence on a Linux host — Create Account (T1136.001)."),
    ("T1059.004", "Detection: an attacker runs a base64-obfuscated command through a Unix "
                  "shell (decode piped to /bin/bash) to evade command-line inspection — "
                  "Command and Scripting Interpreter: Unix Shell (T1059.004)."),
]


def main():
    cfg = RampartConfig.from_env()
    schema = build_ssh_schema("standard")
    wz = WazuhConnector(cfg.wazuh(), schema, "tenant__DEMO")
    framework = AtomicRedTeamFramework(cfg.art(), cfg.target())
    cache = LlmCache()
    llm = build_provider(cfg, provider_name="mistral", cache=cache)
    sc = cfg.scope()
    scope = Scope(tenant_id="tenant__DEMO",
                  allowed_hosts=frozenset(sc.allowed_hosts or [cfg.target().host]),
                  forbidden_actions=frozenset(sc.forbidden_actions),
                  max_attempts=sc.max_attempts, window_seconds=sc.window_seconds, name="scope")
    tenant = Tenant("tenant__DEMO", "demo")
    wait = int(os.environ.get("RAMPART_PIPELINE_WAIT_SEC", "45"))

    telemetry = None
    tele_cmd = os.environ.get("TELEMETRY_TARGET_EXEC_CMD")
    if tele_cmd:
        from rampart_engine.telemetry.controller import LabCommandTelemetryController
        telemetry = LabCommandTelemetryController(tele_cmd)
        # Reset the host to BLIND so T1059.004 is a genuine NO_TELEMETRY gap at its turn.
        SubprocessRunner().run(tele_cmd.split() + [
            "/usr/local/sbin/snoopy-disable >/dev/null 2>&1; rm -f /etc/ld.so.preload; true"])
        print("[coverage] snoopy disabled (host blind for the shell gap)", flush=True)

    orch = CampaignOrchestrator(
        llm, build_default_registry(), framework, wz,
        catalog=TechniqueCatalog.load(cfg.technique_catalog_path()),
        pipeline_wait_sec=wait, readiness=wz.wait_for_agent_active, telemetry=telemetry)

    def _blind_host():
        # Reset the target to NO command-line telemetry so T1059.004 is a genuine
        # NO_TELEMETRY gap at each attempt.
        if tele_cmd:
            SubprocessRunner().run(tele_cmd.split() + [
                "/usr/local/sbin/snoopy-disable >/dev/null 2>&1; rm -f /etc/ld.so.preload; true"])

    # Each card must be a REAL closure. LLM generation is non-deterministic (see BACKLOG
    # "Robustesse de la génération") and the engine fail-closes on an invalid generation,
    # so a given attempt may not close — we retry the LIVE run (bounded) to assemble the
    # artifact. This is demo-artifact assembly, NOT an engine fix: each recorded card is a
    # genuine real-measured closure.
    cards, retries = [], {}
    for tech, raw in _TTPS:
        rule = DetectionRule(id=f"{tech}__SAMPLE", siem="wazuh", raw=raw, technique_id=tech)
        card = None
        for attempt in range(1, 5):
            if tech == "T1059.004":
                _blind_host()
            # Bust the in-memory cache so a retry is a FRESH live generation — otherwise
            # attempt 1's (possibly invalid) generation is cached and every retry replays
            # it. Demo-artifact assembly only; the engine fail-closes on invalid gens.
            cache._store.clear()
            wz.reset_generated_rules()
            t0 = time.time()
            card = orch.run_validation(rule, scope, tenant)
            print(f"[coverage] {tech} attempt {attempt} {time.time()-t0:.0f}s "
                  f"initial={card.initial_verdict.value} "
                  f"gap={card.gap.kind.value if card.gap else None} "
                  f"retest={card.retest_verdict.value if card.retest_verdict else None} "
                  f"closed={card.closed}", flush=True)
            if card.closed:
                break
            retries[tech] = retries.get(tech, 0) + 1
            print(f"[coverage] {tech} did not close (live-generation non-determinism) — retry", flush=True)
        cards.append(card)

    rep = build_report(cards, tenant, "wazuh", generated_at=time.time(), data_source="real-measured")
    note = (
        "> **Artefact démo — couverture combinée (real-measured).**\n"
        "> Les 3 TTPs sont AUDITÉS INDIVIDUELLEMENT (preuves real-measured par technique : "
        "`eval/out/prove_T1053.003.md`, `prove_T1136.001.md`, `prove_T1059.004.md`) — "
        "c'est le **sol solide**. Ce rapport les agrège en une heatmap.\n"
        f"> Honnêteté : la génération LLM est non-déterministe (voir BACKLOG « Robustesse de "
        f"la génération ») ; retries pour assembler l'artefact = {retries or 'aucun'}. "
        "Chaque carte reste une fermeture **RÉELLE** (l'attaque a tourné, la règle a fire).\n\n")
    outdir = os.path.join(REPO, "eval", "out")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "coverage_report.md"), "w", encoding="utf-8") as fh:
        fh.write(note + render_markdown(rep))

    s = rep["summary"]
    print(f"\n[coverage] data_source={rep['data_source']} | proven={s['proven']} "
          f"closed={s['closed']} of {len(cards)} TTPs", flush=True)
    for c in rep["cards"]:
        print(f"[coverage]  {c['technique_id']} {c['tactic']:14} "
              f"initial={c['initial_verdict']} closed={c['closed']} "
              f"proven_real={c['proven_detected']}", flush=True)
    print(f"[coverage] heatmap: {rep['heatmap']}", flush=True)


if __name__ == "__main__":
    main()
