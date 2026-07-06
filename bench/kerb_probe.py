#!/usr/bin/env python3
"""DE-RISK: does a scheduled task running AS a domain account get a Kerberos TGT
(so KerberosRequestorSecurityToken for an SPN succeeds), unlike the WinRM/NTLM
network-logon session? Config-driven (.env). Cleans up the task + temp files."""
import os, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engine"))
from dotenv import load_dotenv
load_dotenv(pathlib.Path(__file__).resolve().parents[1] / ".env")
from rampart_engine.frameworks.winrm_runner import WinRmRunner

host = os.environ["LAB_WINRM_HOST"]; user = os.environ["LAB_WINRM_USER"]; pw = os.environ["LAB_WINRM_PASSWORD"]

payload = r"""
$ErrorActionPreference='Continue'
klist purge | Out-Null
Add-Type -AssemblyName System.IdentityModel
try {
  $tok = New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'HTTP/svc-test'
  Set-Content -Path C:\Windows\Temp\rampart_kerb_result.txt -Value ('TGS_OK ' + $tok.Id) -Encoding ASCII
} catch {
  Set-Content -Path C:\Windows\Temp\rampart_kerb_result.txt -Value ('TGS_ERR ' + $_.Exception.Message) -Encoding ASCII
}
"""

outer = r"""
$pw = '__PW__'
$payload = @'
__PAYLOAD__
'@
Set-Content -Path C:\Windows\Temp\rampart_kerb_probe.ps1 -Value $payload -Encoding ASCII
Remove-Item C:\Windows\Temp\rampart_kerb_result.txt -ErrorAction SilentlyContinue
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\rampart_kerb_probe.ps1'
try {
  Register-ScheduledTask -TaskName 'RampartKerbProbe' -Action $act -User '__USER__' -Password $pw -RunLevel Highest -Force | Out-Null
  Start-ScheduledTask -TaskName 'RampartKerbProbe'
  Start-Sleep -Seconds 14
  Write-Output ('RESULT=' + ((Get-Content C:\Windows\Temp\rampart_kerb_result.txt -ErrorAction SilentlyContinue) -join ' | '))
} finally {
  Unregister-ScheduledTask -TaskName 'RampartKerbProbe' -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item C:\Windows\Temp\rampart_kerb_probe.ps1,C:\Windows\Temp\rampart_kerb_result.txt -ErrorAction SilentlyContinue
}
"""
script = (outer.replace("__PW__", pw).replace("__USER__", user)
          .replace("__PAYLOAD__", payload.strip("\n")))
r = WinRmRunner(host, user, pw).run([script], timeout=80)
for line in (r.stdout or "").splitlines():
    if "RESULT=" in line:
        print(line.strip())
if "RESULT=" not in (r.stdout or ""):
    print("NO RESULT; rc=", r.returncode, "stderr:", (r.stderr or "")[:200])
