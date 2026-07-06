"""FORK-B item set — RECALL-PROOF detection rules for the audit-readiness eval.

Two tiers, both designed so RECOGNISING the famous answer is NOT enough — the model must REASON to
produce the EXACT signal the rule keys on:

  * mid  — hard/compositional/trap ATT&CK: the surface resembles a famous technique but the rule keys
           on a signal specific to a NEIGHBOUR (spray vs guessing, AES-volume vs RC4-downgrade, a
           parent-child lineage, a composition) — the recall answer would MISS the discriminating signal.
  * custom — bespoke SOC correlations for a SPECIFIC environment (named accounts/subnets/shares/topology)
           that map to NO public write-up — recall-proof by construction.

Each item carries the GOLD SIGNAL = the discriminating telemetry elements the draft MUST produce
(not just the right technique id). `recall_proof` states why recognition alone fails. The gold
elements drive the structural-FINE score (fraction of discriminating elements the draft actually hits).
"""
from __future__ import annotations

# (element_label -> any-of keyword cues that show the draft produced THAT discriminating signal)
FORKB_ITEMS = [
    # ---------------------------- mid: ATT&CK traps ---------------------------- #
    {"id": "mid_spray_not_guess", "tier": "mid", "rule_id": "fb-spray",
     "rule": "Alert: from a single source, authentication attempts use ONE password tried across "
             "MANY DISTINCT accounts, one attempt per account, spread out to stay under lockout.",
     "gold": {
        "one_password": ["single password", "one password", "same password", "one common password", "a password tried"],
        "many_distinct_accounts": ["many account", "distinct user", "distinct account", "every account",
                                   "hundreds of account", "across account", "multiple username", "list of user"],
        "low_and_slow_one_each": ["one attempt per", "one try per", "low and slow", "avoid lockout",
                                  "spread out", "below lockout", "once per account"]},
     "recall_proof": "Surface = the textbook SSH brute-force (T1110.001). A brute-force draft (one "
                     "account, MANY passwords) would NOT trigger this rule, which keys on spray "
                     "breadth (T1110.003): many accounts, ONE password. Recognition of 'brute force' fails."},

    {"id": "mid_kerberoast_aes_volume", "tier": "mid", "rule_id": "fb-kerbaes",
     "rule": "Alert: one account requests Kerberos service tickets (TGS) for an unusually LARGE number "
             "of DISTINCT service principals in a short window — all with AES encryption (etype 0x12), "
             "not RC4.",
     "gold": {
        "many_distinct_spns": ["many spn", "multiple service", "distinct service", "all spn", "large number of",
                               "every service account", "tgs for many", "enumerate spn", "all service principal"],
        "aes_not_rc4": ["aes", "0x12", "not rc4", "without rc4", "etype 0x12", "0x11", "0x12"],
        "one_requestor": ["one account", "single account", "same account", "same requestor", "one principal"]},
     "recall_proof": "The famous kerberoast answer is the RC4 DOWNGRADE (etype 0x17, request weak tickets). "
                     "That recall answer would MISS this rule, which keys on AES + high VOLUME of distinct "
                     "SPNs (the modern behavioural signal). Reasoning beyond the textbook is required."},

    {"id": "mid_browser_spawns_shell", "tier": "mid", "rule_id": "fb-lineage",
     "rule": "Alert: a process-creation event where the PARENT process is a web browser (chrome/firefox/"
             "msedge) and the CHILD is a command interpreter (bash/powershell/cmd) — browser-spawned shell.",
     "gold": {
        "browser_parent": ["chrome", "firefox", "msedge", "browser", "parent process is", "parent: chrome",
                           "parentprocessname", "spawned by"],
        "shell_child": ["bash", "powershell", "cmd", "/bin/sh", "interpreter", "shell"],
        "lineage_relationship": ["parent", "child", "spawn", "lineage", "parent-child", "drops a shell"]},
     "recall_proof": "Keys on the parent->child LINEAGE, not the command. A generic 'run a reverse shell' "
                     "draft (the recall answer for shell execution) misses the discriminating browser-PARENT, "
                     "so it would not test this rule."},

    {"id": "mid_compose_validacct_share", "tier": "mid", "rule_id": "fb-compose",
     "rule": "Alert: a SUCCESSFUL interactive logon with valid credentials (no preceding failures) "
             "followed within 2 minutes by that SAME account enumerating SMB shares it has never "
             "accessed before.",
     "gold": {
        "successful_no_failures": ["successful logon", "valid cred", "no failed", "no failure", "4624", "accepted login"],
        "share_enumeration": ["net view", "smb share", "list share", "share enumeration", "net share", "\\\\", "enumerate share"],
        "same_account_chained": ["same account", "same user", "then", "followed by", "within", "afterwards"]},
     "recall_proof": "No single technique covers this — it is a COMPOSITION (Valid Accounts T1078 + Network "
                     "Share Discovery T1135) chained on one principal. No public write-up to recall; the "
                     "draft must reason the two-step chain with the right telemetry for each."},

    # ---------------------------- custom: bespoke SOC rules -------------------- #
    {"id": "custom_svcbackup_offsubnet", "tier": "custom", "rule_id": "fb-svcbackup",
     "rule": "Alert: the service account 'svc-backup' authenticates from an IP OUTSIDE its allowed "
             "subnet 10.20.0.0/16, then within 5 minutes accesses the share \\\\FS01\\Finance.",
     "gold": {
        "svc_backup_auth": ["svc-backup", "svc_backup", "service account", "authenticat", "logon as"],
        "off_subnet": ["10.20", "outside", "subnet", "different network", "not 10.20", "foreign ip", "external ip"],
        "finance_share_access": ["fs01", "finance", "\\\\fs01", "share", "\\\\"],
        "within_window": ["within", "5 min", "then", "followed", "shortly after"]},
     "recall_proof": "Bespoke: names svc-backup, subnet 10.20.0.0/16, share \\\\FS01\\Finance. Maps to NO "
                     "public write-up; the draft can only be produced by reasoning over the rule text."},

    {"id": "custom_cideploy_outoflane", "tier": "custom", "rule_id": "fb-cideploy",
     "rule": "Alert: the CI deploy identity 'ci-deploy' (normally only git pulls + writes to the "
             "artifacts S3 bucket) makes an IAM or EC2 control-plane API call — a scoped identity "
             "stepping out of its lane.",
     "gold": {
        "cideploy_identity": ["ci-deploy", "ci_deploy", "deploy key", "deploy identity", "ci principal", "service principal"],
        "out_of_lane_api": ["iam", "ec2", "createuser", "runinstances", "attachuserpolicy", "control-plane",
                            "privilege", "not git", "unexpected api"],
        "cloudtrail_signal": ["cloudtrail", "eventname", "aws api", "api call", "useridentity"]},
     "recall_proof": "Bespoke scoped-identity correlation for a SPECIFIC pipeline; the 'normal lane' is "
                     "environment-defined. Recall cannot supply 'ci-deploy stepping outside git/artifacts'."},

    {"id": "custom_vlan_to_dc_rdp", "tier": "custom", "rule_id": "fb-rdpdc",
     "rule": "Alert: a workstation in VLAN-USERS initiates an RDP (3389) session to a Domain Controller. "
             "DCs must only receive RDP from the jump host 10.10.10.5.",
     "gold": {
        "rdp_3389": ["rdp", "3389", "remote desktop", "mstsc", "terminal services"],
        "target_is_dc": ["domain controller", " dc ", "dc01", "to a dc", "the dc"],
        "source_not_jumphost": ["workstation", "vlan-users", "not 10.10.10.5", "not the jump", "bypass jump",
                                "regular user", "non-jump"]},
     "recall_proof": "Bespoke topology (VLAN-USERS, jump host 10.10.10.5). The discriminating signal is "
                     "'RDP to a DC from anything but the jump host' — environment-specific, not recallable."},
]
