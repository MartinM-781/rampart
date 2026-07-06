"""RuleIR -> Wazuh emitter, including the correlation/frequency native mapping."""
import pytest

from rampart_engine.grounding.schema import build_ssh_schema
from rampart_engine.rules.emit_wazuh import emit_wazuh, emit_recon_burst
from rampart_engine.rules.ir import Correlation, LogMatch, ProcessExec, RuleIR


def _ir():
    return RuleIR(
        title="RAMPART T1110.001 — SSH brute force",
        technique_id="T1110.001",
        logsource={"product": "linux", "service": "sshd"},
        detection={"selection": {"program": "sshd", "message|contains": "authentication failure"}},
        level="high",
        correlation=Correlation("event_count", "src_ip", 5, 120),
        fields_ref=["src_ip"],
    )


def test_standard_schema_emits_frequency_and_same_source_ip():
    xml = emit_wazuh(_ir(), build_ssh_schema("standard"))
    assert 'frequency="5"' in xml
    assert 'timeframe="120"' in xml
    assert "<same_source_ip />" in xml
    # For sshd + T1110.001 we chain on Wazuh-native rule 5716 (authentication
    # failed) — the proven config-A baseline pattern. Creating our own base rule
    # at the same level would be shadowed by 5716 and never feed if_matched_sid.
    assert "<if_matched_sid>5716</if_matched_sid>" in xml
    assert "<id>T1110.001</id>" in xml


def test_custom_schema_anchors_on_client_field():
    # config D: the canonical src_ip must map to the client's source_address field,
    # via same_field (not same_source_ip).
    xml = emit_wazuh(_ir(), build_ssh_schema("custom"))
    assert "<same_field>source_address</same_field>" in xml
    assert "<same_source_ip />" not in xml


def test_windows_process_exec_chains_on_4688_and_matches_commandline():
    # AD process_exec (T1087.002 net user /domain): the rule must chain on Wazuh's
    # native 4688 rule (67027) and narrow on win.eventdata.commandLine with a
    # case-insensitive pcre2 grounded on the observed command. No <program_name>/<match>
    # (that's the Linux snoopy/auditd form).
    ir = RuleIR(
        title="AD account discovery via net (T1087.002)",
        technique_id="T1087.002",
        logsource={"product": "windows", "service": "Microsoft-Windows-Security-Auditing"},
        detection={},
        level="medium",
        process_exec=ProcessExec(command_contains=("net", "user", "/domain"),
                                 telemetry_source="windows_eventchannel"),
    )
    xml = emit_wazuh(ir, schema=None, base_id=100200)
    assert "<if_sid>67027</if_sid>" in xml
    assert '<field name="win.eventdata.commandLine" type="pcre2">' in xml
    assert "(?i)\\bnet\\b.*?user.*?/domain" in xml
    assert "rampart,windows,process_exec,attack.t1087.002," in xml
    assert "<program_name>" not in xml          # not the Linux snoopy form
    assert "<id>T1087.002</id>" in xml


def test_windows_log_match_chains_on_native_event_rule():
    # AD log-match (T1136.002 domain account creation): chain on the native Windows
    # rule 60109 (Event 4720 "account created") + tag the technique. No syslog
    # program_name (that's the Linux form). Mirrors Linux T1136.001 chaining on 5902.
    ir = RuleIR(
        title="Domain account created on DC (T1136.002)",
        technique_id="T1136.002",
        logsource={"product": "windows", "service": "Microsoft-Windows-Security-Auditing"},
        detection={},
        level="high",
        log_match=LogMatch(program="Microsoft-Windows-Security-Auditing", match="account created"),
    )
    xml = emit_wazuh(ir, schema=None, base_id=100300)
    assert "<if_sid>60109</if_sid>" in xml
    assert "rampart,windows,attack.t1136.002," in xml
    assert "<program_name>" not in xml          # native event chain, not syslog program
    assert "<id>T1136.002</id>" in xml


def test_windows_log_match_t1098_chains_on_domain_admins_rule():
    # T1098 add-to-Domain-Admins: chain on the native rule 60159 ("Domain Admins Group
    # Changed", Event 4728). Base technique id (T1098, no sub-id) resolves via the map.
    ir = RuleIR(
        title="Member added to Domain Admins (T1098)",
        technique_id="T1098",
        logsource={"product": "windows", "service": "Microsoft-Windows-Security-Auditing"},
        detection={},
        level="high",
        log_match=LogMatch(program="Microsoft-Windows-Security-Auditing", match="member added"),
    )
    xml = emit_wazuh(ir, schema=None, base_id=100400)
    assert "<if_sid>60159</if_sid>" in xml
    assert "rampart,windows,attack.t1098," in xml
    assert "<id>T1098</id>" in xml


def test_windows_field_narrowed_log_match_kerberoasting():
    # T1558.003: Event 4769 is too broad on its own -> narrow on RC4 (ticketEncryptionType
    # 0x17). The rule chains on the windows group and matches the Event ID + the field.
    ir = RuleIR(
        title="Kerberoasting: RC4 service ticket requested (T1558.003)",
        technique_id="T1558.003",
        logsource={"product": "windows", "service": "Microsoft-Windows-Security-Auditing"},
        detection={},
        level="high",
        log_match=LogMatch(event_id="4769", win_fields=(("ticketEncryptionType", "0x17"),)),
    )
    xml = emit_wazuh(ir, schema=None, base_id=100500)
    assert "<if_group>windows</if_group>" in xml
    assert '<field name="win.system.eventID">^4769$</field>' in xml
    assert '<field name="win.eventdata.ticketEncryptionType">0x17</field>' in xml
    assert "rampart,windows,attack.t1558.003," in xml
    assert "<id>T1558.003</id>" in xml


# --- recon burst correlation (deterministic; composes grounded recon IOCs) ---- #
_RECON_PATTERNS = [("net1", "group", "/domain"), ("net1", "user"),
                   ("nltest", "/domain_trusts"), ("ipconfig", "/all")]


def test_recon_burst_emits_feeders_plus_frequency_parent():
    xml = emit_recon_burst(_RECON_PATTERNS, threshold=4, timeframe_sec=120,
                           base_id=100200, technique_id="T1087")
    # one low-level feeder per grounded pattern, all in the shared recon group
    assert xml.count('level="2"') == 4
    assert xml.count("<group>rampart_recon,</group>") == 4
    assert xml.count("<if_sid>67027</if_sid>") == 4
    # feeders are GROUNDED (pcre2 of the observed tokens, case-insensitive)
    assert r"(?i)\bnet1\b.*?group.*?/domain" in xml
    assert r"(?i)\bnltest\b.*?/domain_trusts" in xml
    # exactly ONE frequency parent, chaining the group, scoped to one host, mitre-tagged
    assert "<if_matched_group>rampart_recon</if_matched_group>" in xml
    assert 'frequency="3"' in xml                      # max(2, threshold-1) = 3
    assert 'timeframe="120"' in xml
    assert "<same_field>win.system.computer</same_field>" in xml
    assert "<id>T1087</id>" in xml
    assert "rampart_recon_burst," in xml
    # parent id = base_id + n_feeders
    assert 'id="100204"' in xml


def test_recon_burst_frequency_floor_is_two():
    # a 2-command "burst" still emits a valid rule with Wazuh's minimum frequency (2)
    xml = emit_recon_burst([("net1", "user"), ("tasklist", "/svc")], threshold=2)
    assert 'frequency="2"' in xml


def test_recon_burst_refuses_vacant():
    with pytest.raises(ValueError):
        emit_recon_burst([], threshold=4)


# --- kerberoast burst (behavioural AES-coverage complement to the RC4 rule) ---- #
def test_kerberoast_burst_emits_feeder_plus_frequency_parent():
    from rampart_engine.rules.emit_wazuh import emit_kerberoast_burst
    xml = emit_kerberoast_burst(threshold=5, timeframe_sec=600, base_id=100200)
    # low-level feeder: 4769 chained on the native TGS rule, in the kerberoast group
    assert 'level="2"' in xml
    assert "<if_sid>60106</if_sid>" in xml
    assert '<field name="win.system.eventID">^4769$</field>' in xml
    assert "<group>rampart_kerberoast,</group>" in xml
    # frequency parent: one requestor (same_field targetUserName) asking many TGS
    assert "<if_matched_group>rampart_kerberoast</if_matched_group>" in xml
    assert 'frequency="4"' in xml                       # max(2, threshold-1)
    assert 'timeframe="600"' in xml
    assert "<same_field>win.eventdata.targetUserName</same_field>" in xml
    assert "<id>T1558.003</id>" in xml
    assert "rampart_kerberoast_burst," in xml
    assert 'id="100201"' in xml                         # parent = base_id + 1


def test_kerberoast_burst_frequency_floor_is_two():
    from rampart_engine.rules.emit_wazuh import emit_kerberoast_burst
    assert 'frequency="2"' in emit_kerberoast_burst(threshold=2)
