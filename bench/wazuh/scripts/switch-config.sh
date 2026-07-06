#!/usr/bin/env bash
# Switch the RAMPART lab to a Wazuh config (A/B/C/D) and wait until it is ready.
#
# Each config selects a different local_rules.xml mount (see docker-compose.yml,
# LAB_CONFIG). Recreating the manager regenerates /etc/filebeat/filebeat.yml, so
# the TLS workaround is re-applied. We then wait for the enrolled agent to report
# Active so the next attack actually reaches the target.
#
# Usage:  LAB_CONFIG selection is via arg 1.  ./switch-config.sh A
# Env:    COMPOSE_DIR (default: the bench/wazuh dir this script lives in)
#         WAZUH_MANAGER_CONTAINER (default rampart-lab-wazuh.manager-1)
set -e
export MSYS_NO_PATHCONV=1

CFG="${1:?usage: switch-config.sh <A|B|C|D>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$(dirname "$HERE")}"
MGR="${WAZUH_MANAGER_CONTAINER:-rampart-lab-wazuh.manager-1}"

echo "[switch-config] bringing up lab on config ${CFG} ..."
# Force-remove the manager first: `compose up` recreate sometimes fails to STOP a
# busy manager ("did not receive an exit event"), leaving a dangling container.
# Removing it up front means compose just CREATES a fresh one (no stop step).
docker rm -f "$MGR" 2>/dev/null || true
( cd "$COMPOSE_DIR" && LAB_CONFIG="${CFG}" docker compose up -d )

# Re-apply the Filebeat TLS workaround (entrypoint regenerates the config on init).
"${HERE}/fix-filebeat-tls.sh" || true

echo "[switch-config] waiting for agent to become Active ..."
for i in $(seq 1 30); do
  if docker exec "$MGR" /var/ossec/bin/agent_control -l 2>/dev/null | grep -q "Active"; then
    echo "[switch-config] config ${CFG} ready (agent Active)."
    exit 0
  fi
  sleep 5
done
echo "[switch-config] WARNING: agent did not reach Active within timeout (config ${CFG})." >&2
exit 0
