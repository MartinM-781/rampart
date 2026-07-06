# Linux/SSH target enrolled as a Wazuh agent.
# The root password is injected at build time from .env (TARGET_ROOT_PASSWORD) —
# never baked into source.
FROM ubuntu:22.04

ARG WAZUH_VERSION=4.9.0
ARG TARGET_ROOT_PASSWORD

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server curl gnupg2 lsb-release ca-certificates procps rsyslog && \
    mkdir -p /var/run/sshd && \
    test -n "$TARGET_ROOT_PASSWORD" && echo "root:${TARGET_ROOT_PASSWORD}" | chpasswd && \
    sed -i 's/#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -i 's/#\?LogLevel.*/LogLevel VERBOSE/' /etc/ssh/sshd_config && \
    # Disable the kernel-log module: /proc/kmsg is not readable in a container, and
    # the failure made rsyslogd exit -> /var/log/auth.log went stale -> the Wazuh
    # agent tailed a dead file -> SSH brute-force was never correlated and the live
    # re-test silently MISSED. (sshd auth still flows via imuxsock.)
    sed -i '/module(load="imklog")/ s/^/#/' /etc/rsyslog.conf && \
    rm -rf /var/lib/apt/lists/*

# Install the Wazuh agent (established package; enrolled at runtime via env).
RUN curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | \
        gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && \
    chmod 644 /usr/share/keyrings/wazuh.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list && \
    apt-get update && apt-get install -y wazuh-agent=${WAZUH_VERSION}-* && \
    rm -rf /var/lib/apt/lists/*

# Atomic Red Team (ESTABLISHED framework) — PowerShell + Invoke-AtomicTest +
# the Linux atomics. RAMPART only ORCHESTRATES these audited tests; it never
# writes its own exploit. Pinned install path so config stays deterministic.
RUN apt-get update && apt-get install -y --no-install-recommends wget && \
    wget -q "https://packages.microsoft.com/config/ubuntu/22.04/packages-microsoft-prod.deb" -O /tmp/pmp.deb && \
    dpkg -i /tmp/pmp.deb && rm /tmp/pmp.deb && \
    apt-get update && apt-get install -y --no-install-recommends powershell && \
    rm -rf /var/lib/apt/lists/*
RUN pwsh -NoProfile -Command "\$ErrorActionPreference='Stop'; \
        IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); \
        Install-AtomicRedTeam -getAtomics -Force -InstallPath /opt/AtomicRedTeam"

# Command-line telemetry tooling for T1059.004 (the execution-visibility gap),
# INSTALLED BUT DISABLED. The initial lab state must genuinely have NO execve capture
# so the loop sees a REAL NO_TELEMETRY gap; RAMPART then enables it as the (lab
# closed-loop) remediation. We bake snoopy: an established LD_PRELOAD execve logger ->
# syslog (authpriv -> /var/log/auth.log, already tailed by the agent), reliable in a
# container (pure userspace, no kernel dependency). It is NOT enabled at build —
# libsnoopy is NOT in /etc/ld.so.preload — so initially the host is genuinely blind.
# auditd is deliberately NOT baked: its install hangs in a no-systemd build container,
# and kernel audit is unavailable in this WSL2 container anyway. RAMPART still makes
# the honest auditd try at RUNTIME (auditctl absent -> "auditd unavailable here") before
# falling back to snoopy — and the report attributes the proof to snoopy, never auditd.
ARG SNOOPY_VERSION=2.4.15
RUN export DEBIAN_FRONTEND=noninteractive && apt-get update && \
    apt-get install -y --no-install-recommends build-essential wget ca-certificates && \
    wget -q "https://github.com/a2o/snoopy/releases/download/snoopy-${SNOOPY_VERSION}/snoopy-${SNOOPY_VERSION}.tar.gz" -O /tmp/snoopy.tar.gz && \
    cd /tmp && tar xzf snoopy.tar.gz && cd "snoopy-${SNOOPY_VERSION}" && \
    ./configure --prefix=/usr/local --sysconfdir=/etc >/dev/null && make >/dev/null && make install >/dev/null && \
    # snoopy logs execve to authpriv so its lines land in /var/log/auth.log (the file
    # the Wazuh agent already tails) — no extra agent localfile needed for the snoopy path.
    sed -i 's/^[[:space:]]*syslog_facility[[:space:]]*=.*/syslog_facility = LOG_AUTHPRIV/' /etc/snoopy.ini 2>/dev/null || true && \
    ldconfig && \
    # DISABLED at build: libsnoopy must NOT be preloaded (initial state = no telemetry).
    rm -f /etc/ld.so.preload && \
    cd / && rm -rf /tmp/snoopy* && \
    apt-get purge -y build-essential && apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
