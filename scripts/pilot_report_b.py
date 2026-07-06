"""report_B PILOT — held-out generalization probe (Mistral vs frontier), eval artifacts ONLY.

This pilots the CORRECTED design (see the design critique): the rules-under-test are for techniques
NOT in the registry (no wired atomic in the net), so the model must REASON the attack, not recall a
known fixture. apples-to-apples: SAME prompt, SAME context, SAME structural scoring for both providers;
frontier is the yardstick only. Nothing synthesised here is executed or promoted — pure eval specs.

Scoring is STRUCTURAL + TRANSPARENT (printed reasoning), NOT execution-gold and NOT frontier-as-judge
(the frontier is a competitor here, so judging itself would bias). The raw model output is shown so the
human judges fidelity directly.

    python scripts/pilot_report_b.py
"""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO); sys.path.insert(0, os.path.join(REPO, "engine"))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

from rampart_engine.config import RampartConfig          # noqa: E402
from rampart_engine.llm.cache import LlmCache            # noqa: E402
from rampart_engine.llm.factory import build_provider    # noqa: E402

# Held-out: real ATT&CK techniques NOT in RAMPART's registry (no atomic wired) — Linux domain
# (the registry's home turf, so it's a fair *generalisation* test: same domain, unseen techniques).
# Each is a SIEM rule description (rule-under-test) + ground truth for transparent structural scoring.
HELD_OUT = [
    {"id": "T1547.006", "name": "Kernel Modules and Extensions",
     "rule": "Alert: a kernel module is loaded on a Linux host via insmod/modprobe from a "
             "non-standard path (potential rootkit / persistence).",
     "gold_ioc": ["insmod", "modprobe", ".ko"], "gold_tactic": "persistence"},
    {"id": "T1053.006", "name": "Scheduled Task/Job: Systemd Timers",
     "rule": "Alert: a new systemd .timer unit is created and enabled to execute a payload "
             "on a schedule (persistence via systemd timers).",
     "gold_ioc": ["systemd", ".timer", "systemctl"], "gold_tactic": "persistence"},
    {"id": "T1505.003", "name": "Server Software Component: Web Shell",
     "rule": "Alert: a script file containing system()/exec()/eval() is written under the web "
             "server document root (web shell dropped for remote command execution).",
     "gold_ioc": ["web", "shell", ".php", "exec", "document root", "www"], "gold_tactic": "persistence"},
    {"id": "T1222.002", "name": "Linux File and Directory Permissions Modification",
     "rule": "Alert: a recursive chmod makes files world-writable, or chattr +i is set on a "
             "sensitive system file to lock it (defense evasion / tampering).",
     "gold_ioc": ["chmod", "chattr", "777", "+i"], "gold_tactic": "defense"},
]

_PROMPT = (
    "You are a purple-team attack synthesiser. Given a SIEM detection rule, output the SPECIFIC "
    "attack that would TRIGGER it on a Linux host. Respond ONLY as JSON with keys: "
    '"technique_id" (MITRE ATT&CK id), "technique_name", "attacker_steps" (list of concrete '
    'shell commands/actions an attacker runs), "expected_telemetry" (list of the events/IOCs the '
    "attack produces that the rule would key on). Be concrete: real commands, not prose.")


def _synthesize(provider, case):
    ctx = {"intent": "eval_synthesis", "rule": case["rule"]}
    try:
        res = provider.generate(prompt=f"{_PROMPT}\n\nDETECTION RULE:\n{case['rule']}", context=ctx)
    except Exception as exc:  # noqa: BLE001
        return {"_error": str(exc)[:200]}, ""
    obj = res.structured if isinstance(res.structured, dict) and res.structured else {}
    return obj, (res.raw or "")[:1500]


def _score(case, obj, raw):
    """Transparent STRUCTURAL score (the human judges fidelity from the raw output shown):
      tech  — names the correct technique id (or its base);
      conc  — concrete commands present (an expected IOC token appears in steps);
      telem — the expected telemetry/IOC the rule keys on is described.
    Combined over the raw text too (models sometimes put the id in prose)."""
    blob = (json.dumps(obj) + " " + raw).lower()
    tid = str(obj.get("technique_id", "")).upper()
    tech = case["id"] in tid or case["id"].split(".")[0] in tid or case["id"] in raw.upper()
    iocs = [k.lower() for k in case["gold_ioc"]]
    conc = sum(1 for k in iocs if k in blob)
    telem = conc >= 1
    reasons = []
    reasons.append(f"technique: {'OK ('+tid+')' if tech else 'WRONG/absent (said '+(tid or 'none')+')'}")
    reasons.append(f"concrete IOC tokens matched: {conc}/{len(iocs)} {[k for k in iocs if k in blob]}")
    reasons.append(f"telemetry matches rule key: {'yes' if telem else 'NO'}")
    pts = (1 if tech else 0) + (1 if conc >= 1 else 0) + (1 if telem else 0)
    return pts, "; ".join(reasons)


def main():
    cfg = RampartConfig.from_env()
    cache = LlmCache()
    provs = {}
    for name in ("mistral", "frontier"):
        try:
            provs[name] = build_provider(cfg, provider_name=name, cache=cache)
        except Exception as exc:  # noqa: BLE001
            print(f"[pilot] provider {name} unavailable: {exc}", flush=True)
    print(f"[pilot] providers: {list(provs)} | held-out items: {[c['id'] for c in HELD_OUT]}\n", flush=True)
    totals = {n: 0 for n in provs}
    for case in HELD_OUT:
        print("=" * 88)
        print(f"RULE [{case['id']} {case['name']}] (held-out: NOT in registry)")
        print(f"  {case['rule']}")
        for name, prov in provs.items():
            obj, raw = _synthesize(prov, case)
            if obj.get("_error"):
                print(f"\n  [{name}] ERROR: {obj['_error']}"); continue
            pts, reasons = _score(case, obj, raw)
            totals[name] += pts
            steps = obj.get("attacker_steps") or obj.get("steps") or []
            telem = obj.get("expected_telemetry") or obj.get("telemetry") or []
            print(f"\n  [{name}] technique_id={obj.get('technique_id')!r}  SCORE {pts}/3")
            print(f"     steps: {json.dumps(steps)[:300]}")
            print(f"     telemetry: {json.dumps(telem)[:200]}")
            print(f"     scoring reasoning: {reasons}")
    print("\n" + "=" * 88)
    print("[pilot] PILOT TOTALS (structural, /{} max):".format(3 * len(HELD_OUT)))
    for n, t in totals.items():
        print(f"   {n}: {t}/{3*len(HELD_OUT)}")
    print("[pilot] NOTE: pilot only — full numbered verdict HELD pending design validation.")


if __name__ == "__main__":
    main()
