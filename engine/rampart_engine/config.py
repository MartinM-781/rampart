"""Configuration — config over code.

No host, IP, port, path, container name, model name or credential is hard-coded
anywhere in the engine. Every deployment-specific value is read from the
environment (see .env.example). A different client / Wazuh / target / model is a
new .env, never a code change. Required values raise ``ConfigError`` at the
point of use if missing (so the offline core, which never calls these accessors,
needs no environment at all).

Policy values that are not deployment identities (window length, attempt budget,
TLS verification, eval tolerance) may carry a neutral default.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping, Optional


class ConfigError(RuntimeError):
    pass


def _req(env: Mapping[str, str], key: str) -> str:
    val = env.get(key)
    if not val:
        raise ConfigError(f"missing required environment variable: {key}")
    return val


def _opt(env: Mapping[str, str], key: str, default: Optional[str] = None) -> Optional[str]:
    val = env.get(key)
    return val if val not in (None, "") else default


def _bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw in (None, ""):
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    return int(raw) if raw not in (None, "") else default


def _float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    return float(raw) if raw not in (None, "") else default


def _list(env: Mapping[str, str], key: str, default: str = "") -> list[str]:
    raw = env.get(key, default) or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class LlmConfig:
    provider: str            # "mistral" | "frontier" | "mock"
    mistral_api_key: Optional[str]
    mistral_model: Optional[str]
    mistral_endpoint: Optional[str]
    frontier_api_key: Optional[str]
    frontier_model: Optional[str]
    frontier_endpoint: Optional[str]
    frontier_temperature: Optional[float]   # None -> omit (claude-* rejects it)
    frontier_json_mode: str                 # "json_object" | "none"
    frontier_max_tokens: Optional[int]
    cache: bool


@dataclass(frozen=True)
class WazuhConfig:
    api_url: str
    api_user: str
    api_password: str
    indexer_url: str
    indexer_user: str
    indexer_password: str
    alerts_index: str
    rules_filename: str
    verify_tls: bool
    reload_manager: bool


@dataclass(frozen=True)
class TargetConfig:
    host: str          # Wazuh agent name (used for alert filtering and scope enforcement)
    ssh_port: int
    ssh_user: str
    ssh_connect_host: Optional[str] = None  # actual SSH destination (may differ from agent name)


@dataclass(frozen=True)
class ArtConfig:
    invoke_cmd: str          # exec prefix that ends in `pwsh ... -Command`, e.g.
                             # "docker exec rampart-lab-target-ssh-1 pwsh -NoProfile -Command"
    atomics_path: str        # -PathToAtomicsFolder on the target
    # NB: there is intentionally NO 'cleanup' flag. Cleanup of a planted artifact is
    # a SAFETY invariant, not a configurable option — the framework always cleans up
    # after running a test (a flag that could leave a backdoor was a foot-gun). The
    # post-cleanup verification is per-helper (invocation.cleanup_verify), run via
    # invoke_cmd — not a global config value.
    module_path: str = "/opt/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1"


@dataclass(frozen=True)
class ScopeConfig:
    allowed_hosts: list[str]
    forbidden_actions: list[str]
    max_attempts: int
    window_seconds: int


@dataclass(frozen=True)
class EvalConfig:
    providers: list[str]
    primary_technique: str       # wired (full loop)
    secondary_technique: str     # non-wired (classification only)
    verdict_tolerance: float     # max acceptable metric gap before flagging frontier


class RampartConfig:
    def __init__(self, env: Mapping[str, str]) -> None:
        self.env = dict(env)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "RampartConfig":
        return cls(os.environ if env is None else env)

    # -- accessors (raise only when a required value is actually needed) -- #
    def llm(self) -> LlmConfig:
        return LlmConfig(
            provider=_opt(self.env, "RAMPART_LLM_PROVIDER", "mistral"),
            mistral_api_key=_opt(self.env, "MISTRAL_API_KEY"),
            mistral_model=_opt(self.env, "MISTRAL_MODEL"),
            mistral_endpoint=_opt(self.env, "MISTRAL_ENDPOINT"),
            frontier_api_key=_opt(self.env, "EVAL_FRONTIER_API_KEY"),
            frontier_model=_opt(self.env, "EVAL_FRONTIER_MODEL"),
            frontier_endpoint=_opt(self.env, "EVAL_FRONTIER_ENDPOINT"),
            frontier_temperature=(
                float(_opt(self.env, "EVAL_FRONTIER_TEMPERATURE"))   # type: ignore[arg-type]
                if _opt(self.env, "EVAL_FRONTIER_TEMPERATURE") is not None else None),
            frontier_json_mode=_opt(self.env, "EVAL_FRONTIER_JSON_MODE", "none"),
            frontier_max_tokens=(_int(self.env, "EVAL_FRONTIER_MAX_TOKENS", 0) or None),
            cache=_bool(self.env, "RAMPART_LLM_CACHE", True),
        )

    def wazuh(self) -> WazuhConfig:
        return WazuhConfig(
            api_url=_req(self.env, "WAZUH_API_URL"),
            api_user=_req(self.env, "WAZUH_API_USER"),
            api_password=_req(self.env, "WAZUH_API_PASSWORD"),
            indexer_url=_req(self.env, "WAZUH_INDEXER_URL"),
            indexer_user=_req(self.env, "WAZUH_INDEXER_USER"),
            indexer_password=_req(self.env, "WAZUH_INDEXER_PASSWORD"),
            alerts_index=_opt(self.env, "WAZUH_ALERTS_INDEX", "wazuh-alerts-*"),
            rules_filename=_req(self.env, "WAZUH_RULES_FILENAME"),
            verify_tls=_bool(self.env, "WAZUH_VERIFY_TLS", False),
            reload_manager=_bool(self.env, "WAZUH_RELOAD_MANAGER", True),
        )

    def target(self) -> TargetConfig:
        return TargetConfig(
            host=_req(self.env, "TARGET_HOST"),
            ssh_port=_int(self.env, "TARGET_SSH_PORT", 22),
            ssh_user=_req(self.env, "TARGET_SSH_USER"),
            ssh_connect_host=_opt(self.env, "TARGET_SSH_HOST"),
        )

    def art(self) -> ArtConfig:
        return ArtConfig(
            invoke_cmd=_req(self.env, "ART_INVOKE_CMD"),
            atomics_path=_req(self.env, "ART_ATOMICS_PATH"),
            module_path=_opt(self.env, "ART_MODULE_PATH",
                             "/opt/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1"),
        )

    def scope(self) -> ScopeConfig:
        return ScopeConfig(
            allowed_hosts=_list(self.env, "SCOPE_ALLOWED_HOSTS"),
            forbidden_actions=_list(self.env, "SCOPE_FORBIDDEN_ACTIONS",
                                    "destroy,exfiltrate,lateral_move"),
            max_attempts=_int(self.env, "SCOPE_MAX_ATTEMPTS", 50),
            window_seconds=_int(self.env, "SCOPE_WINDOW_SECONDS", 300),
        )

    def eval(self) -> EvalConfig:
        return EvalConfig(
            providers=_list(self.env, "EVAL_PROVIDERS", "mistral,frontier"),
            primary_technique=_opt(self.env, "EVAL_PRIMARY_TECHNIQUE", "T1110.001"),
            secondary_technique=_opt(self.env, "EVAL_SECONDARY_TECHNIQUE", "T1110.003"),
            verdict_tolerance=float(_opt(self.env, "EVAL_VERDICT_TOLERANCE", "0.15")),
        )

    def technique_catalog_path(self) -> Optional[str]:
        return _opt(self.env, "RAMPART_TECHNIQUE_CATALOG")

    def min_classification_confidence(self) -> float:
        # Below this stage-1 confidence, the pipeline refuses (rule too ambiguous to act on).
        # 0.0 disables the gate. Config over code: tune per deployment without touching code.
        return _float(self.env, "RAMPART_MIN_CLASSIFY_CONFIDENCE", 0.0)

    def rulegen_max_attempts(self) -> int:
        # Bounded retries on a MALFORMED rule generation (corrective re-prompt). >=1.
        # Data-honesty refusals are never retried regardless of this value.
        return max(1, _int(self.env, "RAMPART_RULEGEN_MAX_ATTEMPTS", 3))
