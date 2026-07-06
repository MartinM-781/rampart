"""Real Wazuh adapter (SIEM-agnostic interface, Wazuh implementation).

  * alerts  -> Wazuh indexer (OpenSearch) _search
  * rules   -> Wazuh manager API /rules
  * deploy  -> manager API PUT /rules/files/<file> (+ optional manager restart)

All endpoints / credentials / filenames come from WazuhConfig (.env). The HTTP
transport is injectable so the parsing and request flow are unit-testable
offline; the default transport uses stdlib urllib. Parsing is intentionally
tolerant across Wazuh versions and lives in module functions for testing.

NOTE: not exercised in the build sandbox (no Docker / egress); it runs on the
user's host against the lab in bench/wazuh/.
"""
from __future__ import annotations

import base64
import datetime as _dt
import json
import ssl
import time
import urllib.request
from typing import Any, Optional

from ..config import WazuhConfig
from ..core.models import Alert, DetectionRule
from ..grounding.schema import LogSchema
from .base import DeployResult, SiemConnector


# --------------------------------------------------------------------------- #
# Transport (injectable)
# --------------------------------------------------------------------------- #
class UrllibTransport:
    def __init__(self, verify_tls: bool = False, timeout: int = 30) -> None:
        self.timeout = timeout
        self._ctx = ssl.create_default_context()
        if not verify_tls:
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE

    def request(self, method: str, url: str, headers: Optional[dict] = None,
                body: Optional[str] = None) -> tuple[int, str]:
        data = body.encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as resp:  # noqa: S310
                    return resp.status, resp.read().decode("utf-8")
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < 3:
                    time.sleep(15 * (attempt + 1))
                    continue
                return exc.code, exc.read().decode("utf-8", "replace")


def _basic_auth(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _iso(epoch: float) -> str:
    return _dt.datetime.utcfromtimestamp(epoch).strftime("%Y-%m-%dT%H:%M:%S.000Z")


# --------------------------------------------------------------------------- #
# Pure parsers (unit-tested offline)
# --------------------------------------------------------------------------- #
def parse_alert_hits(hits: list[dict], default_host: str) -> list[Alert]:
    alerts: list[Alert] = []
    for hit in hits:
        src = hit.get("_source", hit)
        rule = src.get("rule", {})
        mitre = rule.get("mitre", {})
        ids = mitre.get("id", []) if isinstance(mitre, dict) else []
        agent = src.get("agent", {})
        alerts.append(Alert(
            id=str(hit.get("_id", rule.get("id", ""))),
            rule_id=str(rule.get("id", "")),
            level=int(rule.get("level", 0) or 0),
            timestamp=0.0,
            host=str(agent.get("name", default_host)),
            technique_id=(ids[0] if ids else None),
            fields={k: v for k, v in src.get("data", {}).items()} if isinstance(src.get("data"), dict) else {},
            description=str(rule.get("description", "")),
        ))
    return alerts


def parse_rule_items(items: list[dict]) -> list[DetectionRule]:
    rules: list[DetectionRule] = []
    for item in items:
        mitre = item.get("mitre", {})
        ids = mitre.get("id", []) if isinstance(mitre, dict) else []
        rules.append(DetectionRule(
            id=str(item.get("id", "")),
            siem="wazuh",
            raw=json.dumps(item, ensure_ascii=False),
            technique_id=(ids[0] if ids else None),
            level=item.get("level"),
            frequency=item.get("frequency"),
            timeframe=item.get("timeframe"),
            key_field=None,
        ))
    return rules


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #
class WazuhConnector(SiemConnector):
    def __init__(self, cfg: WazuhConfig, schema: LogSchema, tenant_id: str,
                 transport: Optional[UrllibTransport] = None) -> None:
        self.cfg = cfg
        self.schema = schema
        self.tenant_id = tenant_id
        self.name = "wazuh"
        self.http = transport or UrllibTransport(verify_tls=cfg.verify_tls, timeout=90)
        self._token: Optional[str] = None

    # -- reads ---------------------------------------------------------- #
    def fetch_schema(self) -> LogSchema:
        return self.schema

    def _manager_token(self, retry_window_sec: int = 180, interval: int = 5) -> str:
        if self._token:
            return self._token
        # A manager restart (the path reset_generated_rules() and deploy_rule() both
        # take) goes through phases before the API is usable:
        #   1. connection refused / SSL EOF  — the API socket is down (OSError raised);
        #   2. HTTP 500 "daemons not ready" (error 1017), or 502/503 at the gateway;
        #   3. HTTP 200 with a token.
        # All of 1-2 are transient: poll the authenticate endpoint until phase 3, then
        # fail LOUD on a real error (bad creds -> 401) or if it's still down at the
        # deadline. Same fail-loud-but-tolerant contract as wait_for_agent_active.
        deadline = time.time() + max(0, retry_window_sec)
        while True:
            try:
                status, text = self.http.request(
                    "POST", f"{self.cfg.api_url}/security/user/authenticate",
                    headers={"Authorization": _basic_auth(self.cfg.api_user, self.cfg.api_password)})
            except OSError as exc:  # URLError / SSLError / ConnectionRefused — API socket down mid-restart
                if time.time() >= deadline:
                    raise RuntimeError(f"Wazuh auth unreachable after {retry_window_sec}s: {exc}")
                time.sleep(interval)
                continue
            if status == 200:
                self._token = json.loads(text)["data"]["token"]
                return self._token
            transient = (status in (502, 503)
                         or "not ready" in text.lower()
                         or '"error": 1017' in text)
            if not transient or time.time() >= deadline:
                raise RuntimeError(f"Wazuh auth failed ({status}): {text}")
            time.sleep(interval)

    def fetch_rules(self, retry_window_sec: int = 90, interval: int = 5) -> list[DetectionRule]:
        # /rules parses the full ruleset and is heavy: right after a manager
        # (re)start it can answer 500 "Timeout executing API request" (error 3021)
        # while the startup scans (SCA / rootcheck / vulnerability-scanner) load the
        # manager, or 502/503 while the gateway comes up. Transient -> retry within a
        # bounded window, then fail LOUD. Same fail-loud-but-tolerant contract as
        # _manager_token (a real error like 401/404 raises immediately).
        deadline = time.time() + max(0, retry_window_sec)
        while True:
            try:
                status, text = self.http.request(
                    "GET", f"{self.cfg.api_url}/rules?limit=500",
                    headers={"Authorization": f"Bearer {self._manager_token()}"})
            except OSError as exc:  # connection blip mid-restart — transient within the window
                if time.time() >= deadline:
                    raise RuntimeError(f"Wazuh /rules unreachable after {retry_window_sec}s: {exc}")
                time.sleep(interval)
                continue
            if status == 200:
                items = json.loads(text).get("data", {}).get("affected_items", [])
                return parse_rule_items(items)
            transient = (status in (502, 503)
                         or "timeout executing api request" in text.lower()
                         or '"error": 3021' in text)
            if not transient or time.time() >= deadline:
                raise RuntimeError(f"Wazuh /rules failed ({status}): {text}")
            time.sleep(interval)

    def fetch_alerts(self, host: str, since: float, until: Optional[float] = None) -> list[Alert]:
        query: dict[str, Any] = {
            "size": 500,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": _iso(since)}}},
                {"term": {"agent.name": host}},
            ]}},
        }
        status, text = self.http.request(
            "POST", f"{self.cfg.indexer_url}/{self.cfg.alerts_index}/_search",
            headers={"Authorization": _basic_auth(self.cfg.indexer_user, self.cfg.indexer_password),
                     "Content-Type": "application/json"},
            body=json.dumps(query))
        if status != 200:
            raise RuntimeError(f"Wazuh indexer search failed ({status}): {text}")
        hits = json.loads(text).get("hits", {}).get("hits", [])
        return parse_alert_hits(hits, host)

    def fetch_command_lines(self, host: str, contains: str, since: float,
                            max_events: int = 200) -> list[str]:
        """Read the command lines the SIEM ingested for the host's process-creation
        telemetry (Windows Event ID 4688 -> ``win.eventdata.commandLine``), newest
        first, keeping those that contain ``contains`` (case-insensitive). This is how
        RAMPART GROUNDS a process_exec rule on the REAL observed command when the
        command telemetry is ALREADY present (the Windows analog of reading snoopy's
        auth.log on Linux) — no host access needed, the SIEM already has it.

        Substring filtering is done client-side so it never depends on whether the
        indexer maps commandLine as keyword vs analysed text (version-tolerant)."""
        query: dict[str, Any] = {
            "size": int(max_events),
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": _iso(since)}}},
                {"term": {"agent.name": host}},
                {"term": {"data.win.system.eventID": "4688"}},
            ]}},
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["data.win.eventdata.commandLine"],
        }
        status, text = self.http.request(
            "POST", f"{self.cfg.indexer_url}/{self.cfg.alerts_index}/_search",
            headers={"Authorization": _basic_auth(self.cfg.indexer_user, self.cfg.indexer_password),
                     "Content-Type": "application/json"},
            body=json.dumps(query))
        if status != 200:
            raise RuntimeError(f"Wazuh indexer command-line search failed ({status}): {text}")
        hits = json.loads(text).get("hits", {}).get("hits", [])
        needle = (contains or "").lower()
        cmds: list[str] = []
        for hit in hits:
            cl = (((hit.get("_source", {}) or {}).get("data", {}) or {})
                  .get("win", {}) or {}).get("eventdata", {}).get("commandLine")
            if not cl or (needle and needle not in cl.lower()):
                continue
            if cl not in cmds:
                cmds.append(cl)   # already newest-first from the sort
        return cmds

    def fetch_events(self, host: str, event_id: str, since: float,
                     max_events: int = 200) -> list[dict]:
        """Read the decoded ``win.eventdata`` of the host's events of a given Windows Event
        ID (newest first). Used to GROUND a field-narrowed log-match rule on the REAL
        observed event (e.g. the 4769 service-ticket request: serviceName + encryption
        type) — the log-match analog of fetch_command_lines for process_exec. No host
        access needed; the SIEM already decoded it."""
        query: dict[str, Any] = {
            "size": int(max_events),
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": _iso(since)}}},
                {"term": {"agent.name": host}},
                {"term": {"data.win.system.eventID": str(event_id)}},
            ]}},
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["data.win.eventdata"],
        }
        status, text = self.http.request(
            "POST", f"{self.cfg.indexer_url}/{self.cfg.alerts_index}/_search",
            headers={"Authorization": _basic_auth(self.cfg.indexer_user, self.cfg.indexer_password),
                     "Content-Type": "application/json"},
            body=json.dumps(query))
        if status != 200:
            raise RuntimeError(f"Wazuh indexer event search failed ({status}): {text}")
        hits = json.loads(text).get("hits", {}).get("hits", [])
        out: list[dict] = []
        for hit in hits:
            ed = (((hit.get("_source", {}) or {}).get("data", {}) or {})
                  .get("win", {}) or {}).get("eventdata")
            if isinstance(ed, dict):
                out.append(ed)
        return out

    # -- write (lab closed-loop) ---------------------------------------- #
    def deploy_rule(self, ir, rendered: str) -> DeployResult:
        status, text = self.http.request(
            "PUT", f"{self.cfg.api_url}/rules/files/{self.cfg.rules_filename}?overwrite=true",
            headers={"Authorization": f"Bearer {self._manager_token()}",
                     "Content-Type": "application/octet-stream"},
            body=rendered)
        if status not in (200, 201):
            return DeployResult(ok=False, detail=f"upload failed ({status}): {text[:200]}")
        if self.cfg.reload_manager:
            r_status, r_text = self.http.request(
                "PUT", f"{self.cfg.api_url}/manager/restart",
                headers={"Authorization": f"Bearer {self._manager_token()}"})
            if r_status != 200:
                return DeployResult(ok=False, detail=f"restart failed ({r_status}): {r_text[:200]}")
            # Wait for manager to finish reloading AND for the agent to reconnect.
            time.sleep(30)
            self._token = None  # force token refresh after restart
        return DeployResult(ok=True, detail=f"deployed {self.cfg.rules_filename}")

    def reset_generated_rules(self) -> DeployResult:
        """Delete the RAMPART-generated rules file so the gap re-opens. Idempotent:
        a 404 (file already absent) is treated as success. Reloads the manager so
        the deletion takes effect before the next validation."""
        status, text = self.http.request(
            "DELETE", f"{self.cfg.api_url}/rules/files/{self.cfg.rules_filename}",
            headers={"Authorization": f"Bearer {self._manager_token()}"})
        if status not in (200, 404):
            return DeployResult(ok=False, detail=f"reset failed ({status}): {text[:200]}")
        if self.cfg.reload_manager:
            r_status, r_text = self.http.request(
                "PUT", f"{self.cfg.api_url}/manager/restart",
                headers={"Authorization": f"Bearer {self._manager_token()}"})
            if r_status != 200:
                return DeployResult(ok=False, detail=f"restart failed ({r_status}): {r_text[:200]}")
            time.sleep(30)
            self._token = None
        return DeployResult(ok=True, detail=f"reset {self.cfg.rules_filename} (was {status})")

    def wait_for_agent_active(self, agent_name: str, timeout: int = 150, interval: int = 5) -> bool:
        """Poll the manager API until the named agent reports Active, so an attack
        is never launched while the agent is reconnecting after a manager restart
        (which is what silently dropped the re-test correlation). Returns True if
        Active within ``timeout``, else False (the caller records it; we never
        fake the verdict)."""
        deadline = time.time() + max(0, timeout)
        while True:
            try:
                status, text = self.http.request(
                    "GET", f"{self.cfg.api_url}/agents?limit=500&select=name,status",
                    headers={"Authorization": f"Bearer {self._manager_token()}"})
            except OSError:  # API socket still down mid-restart — not yet ready, keep polling
                status, text = 0, ""
            if status == 200:
                try:
                    items = json.loads(text).get("data", {}).get("affected_items", [])
                except json.JSONDecodeError:
                    items = []
                for it in items:
                    if it.get("name") == agent_name and str(it.get("status", "")).lower() == "active":
                        return True
            if time.time() >= deadline:
                return False
            time.sleep(interval)
