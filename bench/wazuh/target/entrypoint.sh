#!/usr/bin/env bash
# Enroll the Wazuh agent against the manager (from env) and start sshd.
set -e

MANAGER="${WAZUH_MANAGER:-wazuh.manager}"
AGENT_NAME="${WAZUH_AGENT_NAME:-$(hostname)}"

# Point the agent at the manager address.
sed -i "s|<address>.*</address>|<address>${MANAGER}</address>|" /var/ossec/etc/ossec.conf || true

# Register with the manager (agent-auth -A sets the agent name properly in Wazuh 4.x).
# Skip if the key already exists (container restarted without volume loss).
if [ ! -s /var/ossec/etc/client.keys ]; then
    for i in $(seq 1 30); do
        OUT=$(/var/ossec/bin/agent-auth -m "${MANAGER}" -p 1515 -A "${AGENT_NAME}" 2>&1)
        if echo "${OUT}" | grep -q "Valid key received"; then
            echo "[rampart-target] Agent '${AGENT_NAME}' registered"
            break
        elif echo "${OUT}" | grep -q "Duplicate agent"; then
            echo "[rampart-target] Duplicate agent — using existing key if present"
            break
        fi
        echo "[rampart-target] Waiting for manager authd (attempt ${i}/30)…"
        sleep 3
    done
else
    echo "[rampart-target] Key exists, skipping registration"
fi

# Start rsyslog FIRST so sshd auth events land in /var/log/auth.log (the file the
# Wazuh agent tails). imklog is disabled in the image (no /proc/kmsg in a
# container), so rsyslogd stays up. Verify it — a dead syslog = a blind agent.
for i in $(seq 1 5); do
    pgrep -x rsyslogd >/dev/null && { echo "[rampart-target] rsyslogd running"; break; }
    echo "[rampart-target] starting rsyslogd (attempt ${i}/5)…"; rsyslogd || true; sleep 1
done

# Configure Wazuh agent to monitor SSH auth log if not already configured.
if ! grep -q 'auth.log' /var/ossec/etc/ossec.conf; then
    sed -i 's|</ossec_config>|  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n</ossec_config>|' /var/ossec/etc/ossec.conf
fi

# Realtime FIM on the persistence drop-points so a planted artifact is detected
# immediately (the default periodic syscheck scan is far too slow for a re-test):
#   /etc/cron.d  -> cron persistence (T1053.003)
#   /etc/passwd  -> local account creation (T1136.001, useradd)
# Idempotent + self-healing across rebuilds (a persisted cron-only block is extended).
if grep -q 'report_changes="yes">/etc/cron.d</directories>' /var/ossec/etc/ossec.conf; then
    sed -i 's|report_changes="yes">/etc/cron.d</directories>|report_changes="yes">/etc/cron.d,/etc/passwd</directories>|' /var/ossec/etc/ossec.conf
elif ! grep -q '/etc/passwd' /var/ossec/etc/ossec.conf; then
    sed -i 's|</ossec_config>|  <syscheck>\n    <directories realtime="yes" check_all="yes" report_changes="yes">/etc/cron.d,/etc/passwd</directories>\n  </syscheck>\n</ossec_config>|' /var/ossec/etc/ossec.conf
fi

/var/ossec/bin/wazuh-control start || true
service ssh start

echo "[rampart-target] sshd up; agent '${AGENT_NAME}' enrolled to ${MANAGER}"
exec tail -F /var/ossec/logs/ossec.log
