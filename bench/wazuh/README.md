# RAMPART lab — Wazuh (configs A + B)

Real Wazuh single-node + a Linux/SSH target enrolled as an agent. Used by the
real `WazuhConnector` and `AtomicRedTeamFramework`. Everything is `.env`-driven.

## 1. Prerequisites
- Docker + Docker Compose, ~4 GB RAM free for the indexer.
- `vm.max_map_count=262144` on the host (`sudo sysctl -w vm.max_map_count=262144`).

## 2. Certificates (once)
The manager/indexer/dashboard follow Wazuh's **official single-node** layout and
need TLS certs. Generate them with Wazuh's tool and place them under
`./config/certs/` (`root-ca.pem`, `indexer.pem`, `indexer-key.pem`, …). See the
official `wazuh-docker` single-node guide for the one-shot `generate-indexer-certs`
step; this lab intentionally ships **no** certs.

## 3. Configure
```bash
cp .env.example .env      # edit credentials/ports as needed
# LAB_CONFIG=A  -> baseline (detects)   |   LAB_CONFIG=B -> gap (blind)
```

## 4. Run
```bash
docker compose up -d --build
# switch config later:
LAB_CONFIG=B docker compose up -d --force-recreate wazuh.manager
```

## 5. Point RAMPART at the lab
In the repo-root `.env` (see repo `.env.example`), set `WAZUH_API_URL`,
`WAZUH_INDEXER_URL`, the credentials, `TARGET_HOST=lab-ssh-01`,
`TARGET_SSH_PORT=2222`, and the Mistral / frontier keys. Then run the eval
(`scripts/run_eval.py`).

## How A/B create different, correct reports
- **A** (`configs/A/local_rules.xml`): explicit SSH brute-force correlation tagged
  `T1110.001` → the attack is **SEEN**.
- **B** (`configs/B/local_rules.xml`): the default sshd multi-failure correlation
  (rule `5712`) is overwritten to level 0 → the attack passes under the radar.
  RAMPART detects the gap, generates the missing correlation rule, deploys it
  into `WAZUH_RULES_FILENAME` (a separate file, never these config files),
  restarts the manager, and the **re-test flips to SEEN**.

Configs C (high threshold) and D (custom schema) come later, after the Mistral-vs-frontier verdict.
