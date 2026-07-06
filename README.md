# RAMPART

**Continuous adversarial validation for the SOC — SIEM-aware, AI-native, EU-sovereign.**

[![CI](https://github.com/MartinM-781/rampart/actions/workflows/ci.yml/badge.svg)](https://github.com/MartinM-781/rampart/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-~430%20passing-brightgreen)
![Core deps](https://img.shields.io/badge/core%20runtime%20deps-0-success)
![License](https://img.shields.io/badge/license-All%20Rights%20Reserved-lightgrey)

> 🇫🇷 *Version française : [`README.fr.md`](README.fr.md).*

> Most offensive tooling *attacks* an infrastructure. RAMPART goes further: for every
> technique, it **proves what your defenses actually see or miss**, and then **generates the
> missing detection rule** — in a continuous, measured loop.

Every enterprise SOC runs dozens or hundreds of detection rules. The hard question is not
"do we have rules?" — it is **"which of them actually fire against a real attack, and where
are the blind spots?"** RAMPART answers that question with *proof*, not assumptions: it
synthesizes an attack from a detection rule it has never seen, runs it in an owned lab,
measures whether the SIEM (the security-monitoring platform) caught it, and — when there is a
gap — has the AI author, deploy,
and re-test the missing rule until the gap is provably closed.

---

## Why it's different

| | RAMPART | Attack-runner (Atomic Red Team, Caldera wrapper) | One-shot pentest |
|---|---|---|---|
| **Centered on** | the *detection gap* | executing techniques | a point-in-time finding |
| **SIEM-aware** | ✅ correlates alerts ↔ TTP, verdict = seen/partial/missed | ❌ | partial, manual |
| **Closes the loop** | ✅ AI generates → deploys → **re-tests** the missing rule | ❌ | ❌ |
| **AI-native** | ✅ synthesis, planning, gap analysis, rule generation | ❌ scripted | ❌ human |
| **Continuous** | ✅ posture over time | ❌ | ❌ |
| **Sovereign (EU)** | ✅ Mistral in-path, self-hosted, data never leaves the client | varies | varies |

**The wedge:** *SIEM-aware* (built around detection gaps) **+** *AI-native* **+** *EU-sovereign*.

---

## The validation loop

For every technique (TTP), RAMPART runs this loop. A gap is only marked **closed** when the
re-test verdict is `SEEN` — a failed deploy never claims a closure.

```mermaid
flowchart LR
  R["Detection rule<br/>(never seen before)"] --> S["AI: synthesize<br/>the matching attack"]
  S --> G{"Scope guard<br/>(deterministic)"}
  G -- "out of scope" --> REF["Refuse cleanly"]
  G -- "in scope" --> X["Execute via an<br/>established framework"]
  X --> P["Poll the SIEM"]
  P --> C["Correlate alert &harr; TTP"]
  C --> V{"Verdict"}
  V -- "seen" --> OK["Covered &check;"]
  V -- "missed / partial" --> GEN["AI: generate the<br/>missing rule &rarr; IR"]
  GEN --> E["emit_wazuh(IR)"]
  E --> D["Lab: auto-deploy<br/>+ re-test"]
  D --> RV{"re-test == SEEN?"}
  RV -- "no" --> GEN
  RV -- "yes" --> CLOSED["Gap closed &check;<br/>(proven, real-measured)"]
```

**Output = a defensibility report:** per TTP (breached? × seen / partial / missed), attack
paths under the radar, a heatmap of *proven* coverage, prioritized remediation (rules +
hardening), and posture over time. The UX is a single **"Validate"** button in the SOC.

---

## What a run produces

The offline demo runs SSH brute-force (`T1110.001`) against four simulated Wazuh
configurations — each modelling a different real-world detection state — and writes a
defensibility report. This is the actual output of `python scripts/run_slice1_demo.py`:

| Wazuh config | Initial verdict | Gap type | AI rule → re-test | Closed? |
|---|---|---|---|---|
| **A** — baseline (rule present) | ✅ seen | — | — | already covered |
| **B** — rule absent | ❌ missed | no matching rule | ✅ seen | ✔ **closed** |
| **C** — threshold too high | 🟠 partial | mis-set threshold | ✅ seen | ✔ **closed** |
| **D** — custom log schema | ❌ missed | schema mismatch | ✅ seen | ✔ **closed** |

A gap is marked **closed** only after the AI-generated rule is deployed and the re-test verdict
is `SEEN` — a failed deploy never claims a closure. The demo runs offline, deterministically,
with no lab and no API key.

---

## AI-core, deterministic plumbing

The design test for every feature: *"would a deterministic script do just as well?"* If yes,
it's plumbing — and it is **not** dressed up as AI.

- **The AI (Mistral, in-path) is the brain:** attack synthesis from unseen rules, campaign
  planning, gap analysis, rule generation, schema grounding.
- **Everything else is deterministic and reliable:** execution, SIEM polling, connectors,
  scheduling, temporal correlation, audit, UI.
- **Two-stage LLM + a deterministic middle layer.** One helper per family, discriminated by
  `(platform, attack_type)`, LLM-first with a deterministic fallback.
- **Anti-hallucination is structural.** Generated attacks are validated against audited helper
  signatures; if no audited helper exists for a technique, RAMPART raises `SynthesisError` and
  **refuses cleanly** — it never improvises or substitutes an attack.
- **Rule generation is decoupled from the emitter:** the AI generates to a SIEM-agnostic
  **Intermediate Representation (IR)**, then `emit_wazuh(ir)` renders it. Wazuh sits behind a
  `SiemConnector` interface, so the engine stays SIEM-agnostic.

### Sovereignty by design

Every LLM call goes through an `LlmProvider` abstraction. **Mistral** (EU, open-weight,
self-hostable) is the default in the product path, so **client data never leaves their
infrastructure**. A frontier model is wired in *only* as an evaluation yardstick, never in the
product path. LLM responses are cached by SHA-256 of the request for reproducible replays.

---

## Repository layout

```
engine/rampart_engine/     # the reasoning core — ZERO hard runtime deps (stdlib only, offline-testable)
├── core/                  #   models, state, run metadata
├── llm/                   #   LlmProvider abstraction: mistral · frontier(eval) · mock · cache · factory
├── pipeline/              #   two-stage LLM + deterministic middle layer
├── grounding/             #   schema grounding (constrain the LLM to real fields)
├── helpers/               #   per-family helpers: linux · windows_ad · aws (+ registry)
├── frameworks/            #   established frameworks: Atomic Red Team · SSH brute · WinRM · AWS
├── scope/                 #   deterministic scope guard (runs BEFORE any execution)
├── siem/                  #   SiemConnector interface + Wazuh adapter
├── measure/               #   alert ↔ TTP correlator
├── gaps/                  #   detection-gap analyzer
├── rulegen/  + rules/     #   AI rule generation → IR → emit_wazuh(ir)
├── loop/                  #   the validation-loop orchestrator
├── report/                #   defensibility report
└── sim/                   #   offline simulator (deterministic, no lab required)

console/                   # FastAPI backend + React (Vite) UI — the "Validate" button
eval/                      # evaluation harness (Mistral vs. frontier yardstick)
bench/wazuh/               # reproducible lab: Wazuh single-node + enrolled Linux/SSH target
tests/                     # ~430 tests (adapters, correlator, scope guard, property tests, …)
docs/                      # architecture, audit notes, backlog, worklog
```

---

## Quickstart

The reasoning core runs **fully offline** with a deterministic LLM stand-in — no API key, no
lab, no network. That's what the test suite and the demo exercise.

```bash
# 1. Run the core test suite (offline)
pip install -U pytest
pytest

# 2. Offline end-to-end demo — generates a defensibility report
python scripts/run_slice1_demo.py
#   -> writes bench/scenarios/report__DEMO.md and .json
#   (config A detects the SSH brute-force; config B has a gap -> rule generated -> re-test)

# 3. Console (FastAPI + React) — the "Validate" button
bash scripts/console.sh          # builds the Vite UI, serves on http://127.0.0.1:8800
```

### Live loop (on your own host)

The Wazuh lab runs on your machine (Docker), never in a build sandbox. Everything is
**config-driven** — a new deployment is a new `.env`, never a code change.

```bash
cp .env.example .env             # then fill MISTRAL_API_KEY, WAZUH_*, TARGET_HOST, …
docker compose -f bench/wazuh/docker-compose.yml up -d   # LAB_CONFIG=A|B selects the ruleset
# trigger a validation from the console or the API
```

Data honesty is enforced by tests: every report carries a `data_source` banner —
🟢 `real-measured` (live), 🟠 `sim` (offline, not real), 🔵 `representative` (scale example).
A simulation is **never** presented as real coverage.

---

## Safety & scope (hard rules)

- **Established frameworks only** — Caldera, Atomic Red Team, known MITRE ATT&CK TTPs. Never a
  home-grown exploit, malware, or evasion technique.
- **Deterministic scope guard runs before any execution.** Lab only, owned targets, no exfiltration.
- **Auto-deploy of generated rules is closed-loop in the lab only; human-in-the-loop in production.**
- **Least privilege** — only the credentials the current task requires.
- **Zero hardcoding.** No host / IP / port / path / model name / credential in code — all via
  `.env` / config. Secrets live only in a git-ignored `.env`.

---

## Status

Engine core ("Cortex") is proven end-to-end on the first slice — SSH brute-force
(`T1110.001`) — across distinct Wazuh configurations (A detects; B/C/D each have a different
gap → rule generated → re-tested → closed). The offline demo reproduces this deterministically
(no lab, no API key); the same loop runs live against a real Wazuh lab on your host. Breadth is
in progress: additional TTPs and platforms (AWS, Windows/AD),
a second non-wired technique (`T1110.003` password-spraying) exercised as *classification +
graceful refusal*, an evaluation pilot (Mistral vs. frontier), and the console.

Enterprise bar (multi-tenant + SIEM-agnostic from day one, ≥ 3 real Wazuh configs, full audit
trail, live-demonstrable AI reasoning): tracked in [`docs/architecture.md`](docs/architecture.md)
and [`docs/BACKLOG.md`](docs/BACKLOG.md).

---

## A note on how this was built

RAMPART is a **clean-room** reconstruction: the repository was rebuilt from scratch, with no
legacy proprietary code read or forked — only architecture *patterns* were re-implemented. It
was developed with disciplined AI-assisted engineering: [`CLAUDE.md`](CLAUDE.md) is the agent
operating spec (North Star, anti-spec to prevent scope drift, the sequencing gate), and
[`docs/WORKLOG.md`](docs/WORKLOG.md) is the running engineering log.

## License

All rights reserved. This repository is published for portfolio and evaluation purposes; see
[`LICENSE`](LICENSE). Contact the author for any other use.
