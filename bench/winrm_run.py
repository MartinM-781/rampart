#!/usr/bin/env python3
"""Run a PowerShell command on the lab DC over WinRM. Config-driven (.env).

Usage:
    python bench/winrm_run.py <path-to-ps1-file>
    echo "<ps>" | python bench/winrm_run.py -

Reads LAB_WINRM_HOST / LAB_WINRM_USER / LAB_WINRM_PASSWORD from the repo-root
.env. No hardcoded host/credential. Decodes output as UTF-8 and writes raw
bytes so French-Windows cp1252 console output never crashes the pipe.
"""
import os
import sys
import pathlib

import winrm


def _load_env(path):
    env = {}
    if not path.exists():
        return env
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        env[k.strip()] = v.strip()
    return env


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    env = _load_env(root / ".env")

    host = env.get("LAB_WINRM_HOST") or os.environ.get("LAB_WINRM_HOST")
    user = env.get("LAB_WINRM_USER") or os.environ.get("LAB_WINRM_USER")
    pwd = env.get("LAB_WINRM_PASSWORD") or os.environ.get("LAB_WINRM_PASSWORD")
    if not all([host, user, pwd]):
        sys.stderr.write("missing LAB_WINRM_* in .env\n")
        sys.exit(2)

    if len(sys.argv) < 2:
        sys.stderr.write(__doc__)
        sys.exit(2)
    src = sys.argv[1]
    script = sys.stdin.read() if src == "-" else pathlib.Path(src).read_text(encoding="utf-8")

    session = winrm.Session(
        f"http://{host}:5985/wsman",
        auth=(user, pwd),
        transport="ntlm",
        server_cert_validation="ignore",
    )
    r = session.run_ps(script)
    sys.stdout.buffer.write(r.std_out)
    if r.std_err:
        sys.stdout.buffer.write(b"\n--- STDERR ---\n")
        sys.stdout.buffer.write(r.std_err)
    sys.exit(r.status_code)


if __name__ == "__main__":
    main()
