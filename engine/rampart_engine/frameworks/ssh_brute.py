"""SSH brute-force framework — lab use only, no ART/PowerShell required.

Implements T1110.001 (Brute Force: Password Guessing) by repeatedly attempting
SSH authentication with a deliberately-wrong key so each attempt produces a
``Failed publickey for USER from HOST`` sshd auth.log entry — the exact
pattern Wazuh rule 5710 matches and that the brute-force correlation (rule 5712
/ config-A equivalent) keys on.

RAMPART never implements a novel attack. SSH key-based auth failure is the
canonical Atomic Red Team T1110.001 test mechanism — here reproduced with the
system ``ssh`` client which is universally available without ART/PowerShell.

Lab use only: the scope guard enforces authorization before execution.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import time
from typing import Optional

from ..config import TargetConfig
from ..core.models import AttackInvocation, ExecutionResult, Scope
from ..scope.guard import ScopeGuard
from .base import Ability, AttackFramework


class SshBruteFramework(AttackFramework):
    """Generates SSH auth failures using a bogus (unauthorized) key.

    Each attempt: ``ssh -i <bogus_key> user@host`` → server logs
    ``Failed publickey for user from IP`` → Wazuh rule 5710 → correlation.
    """

    name = "ssh_brute"

    def __init__(self, target_cfg: TargetConfig, connect_timeout: int = 5) -> None:
        self.target = target_cfg
        self.connect_timeout = connect_timeout
        self._key_path: Optional[str] = None

    def _ensure_bogus_key(self) -> str:
        if self._key_path and os.path.exists(self._key_path) and os.path.getsize(self._key_path) > 0:
            return self._key_path
        # ssh-keygen refuses to overwrite an existing file silently when -q is set,
        # so put the key inside a fresh tempdir (no pre-created file).
        tmpdir = tempfile.mkdtemp(prefix="rampart_bogus_")
        path = os.path.join(tmpdir, "id_rsa")
        result = subprocess.run(
            ["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-f", path, "-q"],
            capture_output=True, timeout=15, check=False,
        )  # noqa: S603
        if result.returncode != 0 or not os.path.exists(path) or os.path.getsize(path) == 0:
            raise RuntimeError(
                f"ssh-keygen failed (rc={result.returncode}): "
                f"{result.stderr.decode('utf-8', 'replace')[:200]}"
            )
        os.chmod(path, 0o600)
        self._key_path = path
        return path

    def list_abilities(self) -> list[Ability]:
        return [Ability(id="ssh_brute.t1110001",
                        technique_id="T1110.001",
                        description="SSH auth failures via bogus pubkey (lab only, T1110.001)")]

    def execute(self, invocation: AttackInvocation, scope: Scope,
                label: str = "initial") -> ExecutionResult:
        # Structural authorization gate — no attack runs out of scope, any caller.
        ScopeGuard().assert_in_scope(invocation, scope)
        params = invocation.params
        host = params.get("target_host") or self.target.host
        port = int(params.get("port") or self.target.ssh_port)
        user = params.get("username") or self.target.ssh_user
        attempts = int(params.get("attempts") or 5)

        key = self._ensure_bogus_key()
        # Use ssh_connect_host if set (e.g. 127.0.0.1 when lab-ssh-01 only resolves
        # inside Docker and the framework runs on the Windows host).
        ssh_host = self.target.ssh_connect_host or host
        # On retest, send a few extra attempts to ensure we clear the correlation
        # threshold even if one event is lost in transit.
        if label == "retest":
            attempts = min(attempts + 3, scope.max_attempts)
        started = time.time()
        count = 0
        for _ in range(attempts):
            self._attempt(ssh_host, port, user, key)
            count += 1
            time.sleep(0.4)

        ended = time.time()
        return ExecutionResult(
            invocation=invocation, host=host, started_at=started, ended_at=ended,
            events=[], success=True, framework=self.name, label=label, attempts=count,
        )

    def _attempt(self, host: str, port: int, user: str, key: str) -> None:
        cmd = [
            "ssh",
            "-i", key,
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", f"ConnectTimeout={self.connect_timeout}",
            "-o", "PasswordAuthentication=no",
            "-o", "PubkeyAuthentication=yes",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "IdentitiesOnly=yes",
            "-o", "PreferredAuthentications=publickey",
            "-p", str(port),
            f"{user}@{host}",
            "true",
        ]
        subprocess.run(cmd, capture_output=True, timeout=self.connect_timeout + 5)  # noqa: S603
