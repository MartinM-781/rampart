"""Configure the Wazuh `aws-s3` wodle so CloudTrail (S3) is ingested into Wazuh — the AWS
analog of the host event-log / snoopy telemetry source. Without this there is no AWS event
stream, hence no validation loop.

CLEAN-ROOM, config-driven: every value comes from `.env` (AWS_* + the wodle knobs), NOTHING is
hardcoded. Re-running is idempotent — a sentinel-delimited `<ossec_config>` block is replaced,
never duplicated. The block is APPENDED as its own `<ossec_config>` section (Wazuh concatenates
multiple sections), so we never surgically edit the manager's existing config.

Telemetry path: CloudTrail -> S3 bucket -> wodle aws-s3 (boto3 pull, interval ~5m) -> Wazuh
decoders/rules (the shipped `amazon` ruleset) -> alerts in the indexer. NOTE the ~5m wodle
latency + CloudTrail S3 delivery delay: wait before a retest.

Usage:
    python tools/sync_wazuh_aws_wodle.py            # configure + restart manager
    python tools/sync_wazuh_aws_wodle.py --show      # print the managed block (secret masked)

Config (.env):
  AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY        lab creds (least-privilege read of the bucket)
  AWS_ACCOUNT_ID                                   lab account (117647030368)
  AWS_CLOUDTRAIL_BUCKET                            the CloudTrail S3 bucket
  AWS_WODLE_REGIONS    (default: <AWS_DEFAULT_REGION>,us-east-1)  CloudTrail region prefixes to read
                       (us-east-1 included because IAM/global-service events land there)
  AWS_WODLE_INTERVAL   (default: 5m)               wodle poll interval
  AWS_WODLE_ONLY_AFTER (default: today UTC)         only_logs_after — don't ingest months of history
  WAZUH_MANAGER_CONTAINER (default: rampart-lab-wazuh.manager-1)  docker container of the manager
"""
import os
import re
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(REPO, ".env"), override=False)
except ImportError:
    pass

_BEGIN = "<!-- RAMPART-AWS-WODLE:BEGIN (managed by tools/sync_wazuh_aws_wodle.py) -->"
_END = "<!-- RAMPART-AWS-WODLE:END -->"
_OSSEC = "/var/ossec/etc/ossec.conf"


def _req(name):
    v = os.environ.get(name)
    if not v:
        sys.stderr.write(f"[wodle-sync] missing required env {name}\n"); sys.exit(2)
    return v


def _today_utc():
    # YYYY-MMM-DD per Wazuh only_logs_after; computed without Date.now (passable via env too).
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%b-%d")


def _block(mask_secret=False):
    region = os.environ.get("AWS_DEFAULT_REGION", "eu-west-3")
    regions = os.environ.get("AWS_WODLE_REGIONS", f"{region},us-east-1")
    interval = os.environ.get("AWS_WODLE_INTERVAL", "5m")
    only_after = os.environ.get("AWS_WODLE_ONLY_AFTER", _today_utc())
    secret = "***MASKED***" if mask_secret else _req("AWS_SECRET_ACCESS_KEY")
    return (
        f"{_BEGIN}\n"
        f"<ossec_config>\n"
        f'  <wodle name="aws-s3">\n'
        f"    <disabled>no</disabled>\n"
        f"    <interval>{interval}</interval>\n"
        f"    <run_on_start>yes</run_on_start>\n"
        f'    <bucket type="cloudtrail">\n'
        f"      <name>{_req('AWS_CLOUDTRAIL_BUCKET')}</name>\n"
        f"      <aws_account_id>{_req('AWS_ACCOUNT_ID')}</aws_account_id>\n"
        f"      <regions>{regions}</regions>\n"
        f"      <only_logs_after>{only_after}</only_logs_after>\n"
        f"      <access_key>{_req('AWS_ACCESS_KEY_ID')}</access_key>\n"
        f"      <secret_key>{secret}</secret_key>\n"
        f"    </bucket>\n"
        f"  </wodle>\n"
        f"</ossec_config>\n"
        f"{_END}"
    )


def _docker(container, *args, input_bytes=None, check=True):
    r = subprocess.run(["docker", "exec", "-i", container, *args],
                       input=input_bytes, capture_output=True)
    if check and r.returncode != 0:
        sys.stderr.write(f"[wodle-sync] docker exec failed: {r.stderr.decode(errors='replace')[:300]}\n")
        sys.exit(1)
    return r.stdout.decode(errors="replace")


def main():
    if "--show" in sys.argv:
        print(_block(mask_secret=True)); return
    container = os.environ.get("WAZUH_MANAGER_CONTAINER", "rampart-lab-wazuh.manager-1")
    # 1) read current ossec.conf from the manager container
    current = _docker(container, "cat", _OSSEC)
    # 2) strip any prior RAMPART-managed block (idempotent), then append the fresh one
    stripped = re.sub(re.escape(_BEGIN) + r".*?" + re.escape(_END), "", current, flags=re.DOTALL).rstrip()
    new_conf = stripped + "\n\n" + _block() + "\n"
    # 3) docker cp the new config in (clean multi-line write with secrets, no shell-escaping)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False, encoding="utf-8") as fh:
        fh.write(new_conf); tmp = fh.name
    try:
        cp = subprocess.run(["docker", "cp", tmp, f"{container}:{_OSSEC}"], capture_output=True)
        if cp.returncode != 0:
            sys.stderr.write(f"[wodle-sync] docker cp failed: {cp.stderr.decode()[:300]}\n"); sys.exit(1)
    finally:
        os.unlink(tmp)
    _docker(container, "chown", "root:wazuh", _OSSEC)
    _docker(container, "chmod", "640", _OSSEC)
    print(f"[wodle-sync] aws-s3 wodle written to {container}:{_OSSEC} "
          f"(bucket={os.environ.get('AWS_CLOUDTRAIL_BUCKET')})")
    # 4) restart the manager so the wodle starts (run_on_start pulls recent logs immediately)
    print("[wodle-sync] restarting manager…")
    _docker(container, "/var/ossec/bin/wazuh-control", "restart")
    print("[wodle-sync] done. CloudTrail will ingest within the wodle interval (~5m) + S3 delivery lag.")


if __name__ == "__main__":
    main()
