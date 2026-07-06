#!/usr/bin/env bash
# Re-apply the Filebeat TLS-verification workaround on the manager.
#
# Why: the bench's custom opensearch.yml uses certs whose CA is not in the
# manager's default truststore, so Filebeat handshake fails (manager alerts
# never reach the indexer). Disabling ssl.verification_mode is acceptable in
# the lab; in prod the proper CA would be mounted into Filebeat's truststore.
#
# This must be re-run after every `docker compose up -d` (or build) since the
# Wazuh entrypoint regenerates /etc/filebeat/filebeat.yml on init.
set -e
# MSYS_NO_PATHCONV stops Git Bash from translating /etc/... to C:/Program Files/Git/etc/...
export MSYS_NO_PATHCONV=1
MGR="${WAZUH_MANAGER_CONTAINER:-rampart-lab-wazuh.manager-1}"
docker exec "$MGR" sed -i 's|#ssl.verification_mode:|ssl.verification_mode: "none"|' /etc/filebeat/filebeat.yml
docker exec "$MGR" pkill -f filebeat || true
sleep 2
docker exec -d "$MGR" filebeat -e -c /etc/filebeat/filebeat.yml
sleep 3
docker exec "$MGR" filebeat test output 2>&1 | head -5
echo "[fix-filebeat-tls] Filebeat restarted with ssl.verification_mode=none"
