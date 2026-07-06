"""Wire dialect is per-provider and config-driven, and the eval resets the gap.

Two defects observed when wiring Claude (Anthropic's OpenAI-compat layer) as the
frontier etalon, both fixed and locked here:

  * The shared transport hardcoded ``temperature`` and
    ``response_format: json_object`` — both rejected by ``claude-opus-4-8`` via the
    compat layer. They are now injected per provider (Mistral keeps them; the
    frontier omits them), driven by ``EVAL_FRONTIER_*`` config.
  * The live eval reused the rule a previous run/provider had already deployed, so
    Config B's gap was already closed (initial=SEEN) and the hard path was never
    exercised. The harness now resets the generated rules before each provider.
"""
from rampart_engine.config import RampartConfig
from rampart_engine.llm.factory import build_provider
from rampart_engine.llm.mistral import MistralProvider
from rampart_engine.llm.openai_compatible import _extract_json
from rampart_engine.llm.mock import DeterministicMockProvider
from rampart_engine.sim import LabBus, config_B

from eval.environments import SimEvalEnvironment
from eval.harness import _eval_provider


# --- JSON fence tolerance (json_mode="none" path) --------------------------- #
def test_extract_json_strips_markdown_fences():
    assert _extract_json('{"a": 1}') == '{"a": 1}'
    assert _extract_json('```json\n{"a": 1}\n```') == '{"a": 1}'
    assert _extract_json('```\n{"a": 1}\n```') == '{"a": 1}'
    assert _extract_json('   {"a": 1}   ') == '{"a": 1}'


# --- dialect is per-provider ------------------------------------------------ #
def _mistral_env():
    return {"MISTRAL_API_KEY": "k", "MISTRAL_MODEL": "mistral-large-latest",
            "MISTRAL_ENDPOINT": "https://example/v1/chat/completions",
            "RAMPART_LLM_CACHE": "false"}


def test_mistral_keeps_temperature_and_json_object():
    p = MistralProvider("k", "mistral-large-latest", "https://example")
    payload = p._build_payload("sys", "user")
    assert payload["temperature"] == 0.0
    assert payload["response_format"] == {"type": "json_object"}
    assert "max_tokens" not in payload


def test_frontier_omits_temperature_and_response_format_by_default():
    env = {"EVAL_FRONTIER_API_KEY": "k", "EVAL_FRONTIER_MODEL": "claude-opus-4-8",
           "EVAL_FRONTIER_ENDPOINT": "https://api.anthropic.com/v1/chat/completions",
           "RAMPART_LLM_CACHE": "false"}
    p = build_provider(RampartConfig(env), provider_name="frontier")
    payload = p._build_payload("sys", "user")
    assert "temperature" not in payload          # claude-opus-4-8 rejects it
    assert "response_format" not in payload       # compat layer wants json_schema
    assert payload["model"] == "claude-opus-4-8"


def test_frontier_dialect_is_config_overridable():
    env = {"EVAL_FRONTIER_API_KEY": "k", "EVAL_FRONTIER_MODEL": "gpt-4o",
           "EVAL_FRONTIER_ENDPOINT": "https://api.openai.com/v1/chat/completions",
           "EVAL_FRONTIER_TEMPERATURE": "0.2", "EVAL_FRONTIER_JSON_MODE": "json_object",
           "EVAL_FRONTIER_MAX_TOKENS": "2048", "RAMPART_LLM_CACHE": "false"}
    p = build_provider(RampartConfig(env), provider_name="frontier")
    payload = p._build_payload("sys", "user")
    assert payload["temperature"] == 0.2
    assert payload["response_format"] == {"type": "json_object"}
    assert payload["max_tokens"] == 2048


# --- reset contract --------------------------------------------------------- #
def test_sim_siem_inherits_reset_noop():
    # FixtureSiem has no persistent generated file; the default no-op must succeed.
    res = config_B(LabBus()).reset_generated_rules()
    assert res.ok and res.detail == "no-op"


class _SpyEnv(SimEvalEnvironment):
    """Records that the gap was reset before each orchestrator full-loop."""
    def __init__(self):
        super().__init__()
        self.events: list[str] = []

    def reset_generated_rules(self, config_label: str) -> None:
        self.events.append(f"reset:{config_label}")

    def orchestrator(self, llm, config_label: str):
        self.events.append(f"run:{config_label}")
        return super().orchestrator(llm, config_label)


def test_harness_resets_before_each_provider_run():
    env = _SpyEnv()
    _eval_provider("mock", DeterministicMockProvider(), env, "T1110.001", "T1110.003")
    # every "run:<cfg>" must be immediately preceded by "reset:<cfg>"
    assert env.events, "no orchestrator runs happened"
    for i, ev in enumerate(env.events):
        if ev.startswith("run:"):
            cfg = ev.split(":", 1)[1]
            assert env.events[i - 1] == f"reset:{cfg}", f"run {cfg} not preceded by its reset"
