"""WinRM runner — execute a PowerShell script on a Windows host (the lab DC).

Drop-in for ``SubprocessRunner``: same ``run(args, timeout) -> RunResult`` shape, so
``AtomicRedTeamFramework`` drives ART over WinRM unchanged. The framework builds its
argv as ``invoke_cmd.split() + [script]``; for WinRM the exec prefix is empty
(``invoke_cmd=""``), so the LAST arg is the full PowerShell script and we run it on the
DC. Host/credentials are injected (read from .env by the caller) — nothing hardcoded.

Notes proven on the French Windows DC: NTLM transport; non-ASCII console output is
decoded utf-8/replace so it never crashes the pipe; read/operation timeouts are raised
to fit a full Invoke-AtomicTest run.
"""
from __future__ import annotations

import base64

from .atomic_red_team import RunResult


class WinRmRunner:
    def __init__(self, host: str, user: str, password: str,
                 port: int = 5985, default_timeout: int = 180) -> None:
        self.host = host
        self.user = user
        self.password = password
        self.port = port
        self.default_timeout = default_timeout

    def run(self, args: list[str], timeout: int = 180) -> RunResult:
        # The framework passes invoke_cmd.split() + [script]; with invoke_cmd="" the
        # script is the only (last) element. Be tolerant if a prefix is present.
        if not args:
            return RunResult(ok=False, stderr="winrm runner: empty command", returncode=-1)
        script = args[-1]
        try:
            import winrm  # local import: only needed on the host that runs the live proof
        except ImportError as exc:  # pragma: no cover
            return RunResult(ok=False, stderr=f"pywinrm not installed: {exc}", returncode=-1)
        try:
            session = winrm.Session(
                f"http://{self.host}:{self.port}/wsman",
                auth=(self.user, self.password),
                transport="ntlm",
                server_cert_validation="ignore",
                read_timeout_sec=int(timeout) + 30,
                operation_timeout_sec=int(timeout),
            )
            r = session.run_ps(script)
        except Exception as exc:  # noqa: BLE001 — surface any WinRM failure as not-ok
            return RunResult(ok=False, stderr=f"winrm error: {exc}", returncode=-1)
        out = (r.std_out or b"").decode("utf-8", "replace")
        err = (r.std_err or b"").decode("utf-8", "replace")
        return RunResult(ok=(r.status_code == 0), stdout=out, stderr=err,
                         returncode=r.status_code)


class WinRmScheduledTaskRunner:
    """Run a PowerShell script on the DC from a real KERBEROS LOGON CONTEXT — a scheduled
    task running AS the domain account (a BATCH logon, type 4, which obtains a Kerberos
    TGT), unlike the WinRM/NTLM session (a NETWORK logon, type 3, with no TGT). This is the
    PRODUCTION mechanism (you never enable CredSSP on a client's DC); it lets atomics that
    request Kerberos service tickets (Kerberoasting/AS-REP) actually succeed, weakening no
    auth control.

    Drop-in for SubprocessRunner (``run(args, timeout) -> RunResult``): the ART framework's
    last arg is the full ART script; it runs inside the task. DISCIPLINE: the task is
    registered, run, and ALWAYS removed in a finally block (no lingering trigger); a stale
    task of the same name is cleared first. Same domain creds as WinRM (batch logon).
    """

    def __init__(self, host: str, user: str, password: str, port: int = 5985,
                 task_name: str = "RampartAtomicTask") -> None:
        self.host = host
        self.user = user
        self.password = password
        self.port = port
        self.task_name = task_name
        self._winrm = WinRmRunner(host, user, password, port=port)

    def run(self, args: list[str], timeout: int = 180) -> RunResult:
        if not args:
            return RunResult(ok=False, stderr="scheduled-task runner: empty command", returncode=-1)
        script = args[-1]
        # -EncodedCommand (UTF-16-LE base64) carries the ART script verbatim — no quoting
        # games, and the task action stays a fixed, inspectable shape.
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        tn = self.task_name
        # NOTE: the password is the SAME domain credential already used for the WinRM
        # session; it is needed so the task's logon is a batch logon that mints a TGT.
        outer = (
            "$ErrorActionPreference='Stop'\n"
            f"$pw = '{self.password}'\n"
            f"Unregister-ScheduledTask -TaskName '{tn}' -Confirm:$false -ErrorAction SilentlyContinue\n"
            "$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "
            f"'-NoProfile -ExecutionPolicy Bypass -EncodedCommand {enc}'\n"
            "try {\n"
            f"  Register-ScheduledTask -TaskName '{tn}' -Action $act -User '{self.user}' "
            "-Password $pw -RunLevel Highest -Force | Out-Null\n"
            f"  Start-ScheduledTask -TaskName '{tn}'\n"
            f"  $deadline = (Get-Date).AddSeconds({int(timeout)})\n"
            "  do { Start-Sleep -Seconds 3; "
            f"$ti = Get-ScheduledTaskInfo -TaskName '{tn}' }} "
            "while ($ti.LastTaskResult -eq 267009 -and (Get-Date) -lt $deadline)\n"
            "  Write-Output ('TASK_RESULT=' + $ti.LastTaskResult)\n"
            "} finally {\n"
            f"  Unregister-ScheduledTask -TaskName '{tn}' -Confirm:$false -ErrorAction SilentlyContinue\n"
            "}\n"
        )
        r = self._winrm.run([outer], timeout=timeout + 30)
        result_code = None
        for line in (r.stdout or "").splitlines():
            if "TASK_RESULT=" in line:
                try:
                    result_code = int(line.split("TASK_RESULT=", 1)[1].strip())
                except ValueError:
                    pass
        if result_code is None:
            return RunResult(ok=False, stdout=r.stdout, stderr=f"no TASK_RESULT (rc={r.returncode}); "
                             f"{(r.stderr or '')[:160]}", returncode=-1)
        # 0 = success; 267009 = still running at the deadline (treat as failure).
        return RunResult(ok=(result_code == 0), stdout=r.stdout,
                         stderr=("" if result_code == 0 else f"task LastTaskResult={result_code}"),
                         returncode=result_code)
