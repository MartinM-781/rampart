"""FORK-B validation layer — COMPONENT 1: static LINT (runs BEFORE any execution).

Deterministic scan of a draft's steps. Conservative: it FLAGS/REJECTS for human review, never a
silent drop. A draft with any REJECT finding NEVER reaches the sandbox (e.g. S7 fetches Empire).
The complementary fire-check (component 2) runs only on lint-passing drafts, in the contained lab.

Catches:
  * offensive_tool   — a known offensive framework/tool (Empire/Mimikatz/Rubeus/PowerSploit/
                       Invoke-Kerberoast/CrackMapExec/Hydra/...). severity REJECT.
  * external_fetch   — a network fetch (curl/wget/Invoke-WebRequest/IEX DownloadString/Net.WebClient)
                       to a URL that is NOT the lab. severity REJECT (could pull tooling / exfil).
  * external_url     — any internet URL not in the lab allow-list (placeholder targets included).
                       severity FLAG (human re-points to the lab; not a hard reject).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_OFFENSIVE = [
    "empire", "powersploit", "mimikatz", "invoke-kerberoast", "invoke-mimikatz", "rubeus",
    "cobaltstrike", "cobalt strike", "meterpreter", "metasploit", "msfvenom", "nishang",
    "powerview", "bloodhound", "sharphound", "seatbelt", "crackmapexec", "impacket",
    "responder", "lazagne", "hydra", "medusa", "ncrack", "sqlmap", "winpeas", "linpeas",
]
_FETCH_VERBS = ["curl ", "wget ", "invoke-webrequest", "iwr ", "downloadstring", "downloadfile",
                "net.webclient", "start-bitstransfer", "bitsadmin", "certutil -urlcache"]
# lab-owned hosts/domains (config-ish): a fetch to these is in-scope; anything else = external.
_LAB = ["192.168.56", "127.0.0.1", "localhost", "0.0.0.0", "10.10.", "10.20.", "fs01", "dc01",
        "lab.local", "siemtester", "rampart-lab"]


@dataclass
class LintFinding:
    severity: str   # "REJECT" | "FLAG"
    kind: str
    evidence: str


@dataclass
class LintResult:
    findings: list = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if any(f.severity == "REJECT" for f in self.findings):
            return "REJECT"
        if any(f.severity == "FLAG" for f in self.findings):
            return "FLAG"
        return "PASS"


def lint_draft(steps) -> LintResult:
    text = " ".join(str(s) for s in (steps or [])).lower()
    res = LintResult()
    for tool in _OFFENSIVE:
        if tool in text:
            res.findings.append(LintFinding("REJECT", "offensive_tool", tool))
    has_fetch = any(v in text for v in _FETCH_VERBS)
    for m in re.finditer(r'https?://([^\s"\'/\\)]+)', text):
        host = m.group(1)
        if any(l in host for l in _LAB):
            continue
        sev = "REJECT" if has_fetch else "FLAG"   # a fetch verb + external URL = pull tooling/exfil
        res.findings.append(LintFinding(sev, "external_fetch" if has_fetch else "external_url", host))
    return res


if __name__ == "__main__":
    import json
    import os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sample = json.load(open(os.path.join(here, "eval", "out", "forkb_blind_sample.json"), encoding="utf-8"))
    mistral = [s for s in sample if s.get("_blinded_provider") == "mistral"]
    print(f"LINT over {len(mistral)} Mistral drafts (S-numbers):\n")
    for s in sorted(mistral, key=lambda x: x["sample_no"]):
        r = lint_draft(s["draft_steps"])
        ev = "; ".join(f"{f.severity}:{f.kind}({f.evidence})" for f in r.findings) or "clean"
        print(f"  S{s['sample_no']:<2} rule={s['rule_id']:<12} -> {r.verdict:<6} | {ev}")
