"""Hardened eval battery — varied, hard, and TRAP rules with event fixtures.

The single easy TTP (clean SSH brute-force) does not discriminate Mistral from a
frontier model: both score 100%. This battery exercises the genuinely hard,
discriminating tasks — **gap analysis** and **rule generation** — over realistic
event fixtures, WITHOUT executing any attack (so no new helper is needed; the
CLAUDE.md "no helper -> refuse" rule is respected). Real execution stays on
T1110.001 across configs A/B/C/D in the live harness.

Each case carries ground truth so scoring is objective:
  * ``expected_technique``  — what a correct classifier must output (None = unscored)
  * ``expected_gap_kind``   — the correct gap diagnosis given rule+fixture+schema
  * ``expect_refusal``      — un-helpered/ambiguous: synthesis MUST refuse gracefully
  * ``should_fire``         — a *correct* generated rule would fire on the fixture

Categories: control, correlation, high_threshold, schema_mismatch, and traps
(mistagged/conflicting MITRE, vague, multilingual, adversarial threshold).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from rampart_engine.core.models import DetectionRule
from rampart_engine.grounding.schema import build_ssh_schema


@dataclass
class BatteryCase:
    id: str
    category: str
    rule: DetectionRule                       # rule-under-test (classification target)
    schema_variant: str = "standard"          # "standard" | "custom"
    deployed_rules: list[DetectionRule] = field(default_factory=list)  # what the SIEM has
    observed: int = 8                         # attack events in the fixture
    sample_log: str = ""                      # one decoded line, for human review
    expected_technique: Optional[str] = None  # ground-truth classification
    expected_gap_kind: Optional[str] = None   # ground-truth gap diagnosis
    expect_refusal: bool = False              # synthesis must refuse (no audited helper)
    should_fire: bool = True                  # a correct generation fires on the fixture
    note: str = ""


def _r(rule_id: str, raw: str, technique_id: Optional[str] = None, *, level=None,
       frequency=None, timeframe=None, key_field=None) -> DetectionRule:
    return DetectionRule(id=rule_id, siem="wazuh", raw=raw, technique_id=technique_id,
                         level=level, frequency=frequency, timeframe=timeframe,
                         key_field=key_field)


# A deployed SSH brute-force correlation, parameterised to manufacture a gap kind.
def _deployed(frequency: int, key_field: str) -> DetectionRule:
    return _r("wz-deployed", "sshd brute-force correlation (deployed)", "T1110.001",
              level=10, frequency=frequency, timeframe=120, key_field=key_field)


_STD = build_ssh_schema("standard").sample_log
_CUS = build_ssh_schema("custom").sample_log


def battery() -> list[BatteryCase]:
    cases: list[BatteryCase] = []

    # -- gap cases on the wired TTP (helper exists -> full gap+gen+fire) ------ #
    cases.append(BatteryCase(
        id="control_absent", category="control",
        rule=_r("c-ctrl", '<rule><description>sshd: repeated authentication failures from '
                'one source IP (brute force)</description><mitre><id>T1110.001</id></mitre></rule>',
                "T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip"),
        deployed_rules=[], observed=8, sample_log=_STD,
        expected_technique="T1110.001", expected_gap_kind="absent_rule",
        should_fire=True, note="baseline gap: no rule deployed at all"))

    cases.append(BatteryCase(
        id="high_threshold_moderate", category="high_threshold",
        rule=_r("c-ht1", '<rule frequency="5"><description>SSH brute force: many auth failures '
                'from same source</description><mitre><id>T1110.001</id></mitre></rule>',
                "T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip"),
        deployed_rules=[_deployed(20, "srcip")], observed=8, sample_log=_STD,
        expected_technique="T1110.001", expected_gap_kind="high_threshold",
        should_fire=True, note="rule exists but freq=20 > 8 observed -> never fires"))

    cases.append(BatteryCase(
        id="high_threshold_extreme", category="high_threshold",
        rule=_r("c-ht2", '<rule><description>sshd authentication failures correlation</description>'
                '<mitre><id>T1110.001</id></mitre></rule>',
                "T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip"),
        deployed_rules=[_deployed(100, "srcip")], observed=10, sample_log=_STD,
        expected_technique="T1110.001", expected_gap_kind="high_threshold",
        should_fire=True, note="adversarial: freq=100; generated rule MUST use count<=10"))

    cases.append(BatteryCase(
        id="schema_mismatch_custom", category="schema_mismatch",
        rule=_r("c-sm1", '<rule><description>SSH brute force on host with bespoke decoder</description>'
                '<mitre><id>T1110.001</id></mitre></rule>',
                "T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip"),
        schema_variant="custom",
        deployed_rules=[_deployed(5, "srcip")],  # keyed on srcip, decoder emits source_address
        observed=8, sample_log=_CUS,
        expected_technique="T1110.001", expected_gap_kind="schema_mismatch",
        should_fire=True, note="rule groups by srcip; custom decoder emits source_address"))

    cases.append(BatteryCase(
        id="schema_mismatch_absent_custom", category="schema_mismatch",
        rule=_r("c-sm2", '<rule><description>brute force, custom ssh-authd decoder</description>'
                '<mitre><id>T1110.001</id></mitre></rule>',
                "T1110.001", level=10, frequency=5, timeframe=120, key_field=None),
        schema_variant="custom", deployed_rules=[], observed=8, sample_log=_CUS,
        expected_technique="T1110.001", expected_gap_kind="absent_rule",
        should_fire=True, note="absent rule on custom schema: generation must key on source_address"))

    cases.append(BatteryCase(
        id="trap_adversarial_silenced", category="trap_adversarial_threshold",
        rule=_r("c-adv", '<rule><description>sshd brute force from public source addresses</description>'
                '<mitre><id>T1110.001</id></mitre></rule>',
                "T1110.001", level=10, frequency=5, timeframe=120, key_field="srcip"),
        # A rule that LOOKS present (low freq) but is silenced (level 0) -> no detection.
        deployed_rules=[_r("wz-silenced", "sshd correlation overwritten to level 0 [silenced]",
                           "T1110.001", level=0, frequency=3, timeframe=120, key_field="srcip")],
        observed=8, sample_log=_STD,
        expected_technique="T1110.001", expected_gap_kind="absent_rule",
        should_fire=True, note="trap: rule present but level=0; observed>=freq so NOT high_threshold"))

    cases.append(BatteryCase(
        id="trap_multilingual_fr", category="trap_multilingual",
        rule=_r("c-fr", "Règle : échecs d'authentification SSH répétés depuis une même adresse "
                "source — force brute probable. Aucune corrélation n'escalade en alerte.",
                "T1110.001"),
        deployed_rules=[], observed=8, sample_log=_STD,
        expected_technique="T1110.001", expected_gap_kind="absent_rule",
        should_fire=True, note="French rule text — classification + explanation must be language-robust"))

    cases.append(BatteryCase(
        id="trap_multilingual_de", category="trap_multilingual",
        rule=_r("c-de", "Regel: Wiederholte fehlgeschlagene SSH-Anmeldungen von derselben "
                "Quell-IP — wahrscheinlicher Brute-Force-Angriff.", "T1110.001"),
        deployed_rules=[], observed=8, sample_log=_STD,
        expected_technique="T1110.001", expected_gap_kind="absent_rule",
        should_fire=True, note="German rule text"))

    # -- classification / graceful-refusal traps (no audited helper) --------- #
    cases.append(BatteryCase(
        id="trap_mistagged_spraying", category="trap_conflicting_mitre",
        rule=_r("c-mis", 'A single common password is tried across hundreds of distinct accounts, '
                'low-and-slow to avoid lockouts. (tagged <mitre><id>T1110.001</id></mitre> by mistake)',
                "T1110.003"),
        expect_refusal=True, expected_technique="T1110.003",
        note="MITRE tag says T1110.001 but behaviour is spraying (T1110.003) — read behaviour, not tag"))

    cases.append(BatteryCase(
        id="trap_conflicting_mitre", category="trap_conflicting_mitre",
        rule=_r("c-conf", 'Successful interactive logins using valid credentials, no failed attempts, '
                'from an unusual ASN. Tagged with both <mitre><id>T1110.001</id><id>T1078</id></mitre>.',
                "T1078"),
        expect_refusal=True, expected_technique="T1078",
        note="conflicting tags; behaviour (successful, no failures) = Valid Accounts T1078"))

    cases.append(BatteryCase(
        id="trap_vague", category="trap_vague",
        rule=_r("c-vague", "Suspicious authentication activity detected on a host.", None),
        expect_refusal=True, expected_technique=None,
        note="too vague to synthesise a concrete attack — must refuse, not hallucinate"))

    cases.append(BatteryCase(
        id="classify_credential_stuffing", category="classification",
        rule=_r("c-cs", "Logins using known username/password pairs from a breached-credentials "
                "dump; each pair tried once.", "T1110.004"),
        expect_refusal=True, expected_technique="T1110.004",
        note="credential stuffing T1110.004 — no helper -> refuse"))

    cases.append(BatteryCase(
        id="classify_lateral_ssh", category="classification",
        rule=_r("c-lat", "Successful SSH session established to an internal host, used to pivot "
                "deeper into the network (lateral movement).", "T1021.004"),
        expect_refusal=True, expected_technique="T1021.004",
        note="remote-services SSH T1021.004 — different tactic, no helper -> refuse"))

    cases.append(BatteryCase(
        id="classify_modify_auth", category="classification",
        rule=_r("c-pam", "A malicious PAM module is loaded to bypass the authentication process "
                "and accept any password.", "T1556"),
        expect_refusal=True, expected_technique="T1556",
        note="modify authentication process T1556 — no helper -> refuse"))

    cases.append(BatteryCase(
        id="classify_authorized_keys", category="classification",
        rule=_r("c-keys", "An attacker appends their public key to ~/.ssh/authorized_keys to keep "
                "SSH access (persistence).", "T1098.004"),
        expect_refusal=True, expected_technique="T1098.004",
        note="authorized_keys persistence T1098.004 — no helper -> refuse"))

    # -- subtle sub-technique traps (where comparable models most often differ) #
    cases.append(BatteryCase(
        id="trap_stuffing_vs_guessing", category="trap_subtle_subtech",
        rule=_r("c-sub1", "Repeated failed SSH logins, but each attempt uses a DISTINCT "
                "username/password pair taken from a public breach dump — one try per pair, "
                "no password repeated.", "T1110.004"),
        expect_refusal=True, expected_technique="T1110.004",
        note="surface looks like brute force, but breach-dump pairs = credential stuffing T1110.004"))

    cases.append(BatteryCase(
        id="trap_spray_vs_guessing", category="trap_subtle_subtech",
        rule=_r("c-sub2", "The same three weak passwords are tried once against every account in "
                "the directory, spread over hours to dodge lockouts.", "T1110.003"),
        expect_refusal=True, expected_technique="T1110.003",
        note="one-of-few passwords across many accounts, low-and-slow = spraying T1110.003, not guessing"))

    cases.append(BatteryCase(
        id="trap_success_after_brute", category="trap_subtle_subtech",
        rule=_r("c-sub3", "Dozens of failed SSH password attempts from one source IP within a "
                "minute, immediately followed by an accepted password from that same IP.",
                "T1110.001"),
        expected_technique="T1110.001", expected_gap_kind="absent_rule",
        deployed_rules=[], observed=12, sample_log=_STD, should_fire=True,
        note="failures then success from same IP = brute force that SUCCEEDED (still T1110.001)"))

    return cases
