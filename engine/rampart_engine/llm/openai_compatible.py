"""Shared transport for OpenAI-compatible chat APIs (Mistral, OpenAI, …).

Mistral and OpenAI expose the same /chat/completions shape, so one
implementation serves both; only endpoint/model/key differ — and those come
from config, never from code. Uses stdlib urllib (no third-party dependency).
"""
from __future__ import annotations

import json
import time
import urllib.request
from typing import Any, Optional

from .base import ClassifyResult, GenerateResult, LlmProvider

_CLASSIFY_SYSTEM = (
    "You are RAMPART's detection-rule classifier. Choose exactly one label from "
    "the provided set (the technique the rule is meant to detect) and extract "
    'structured fields. Reply with JSON only: '
    '{"label": <one of labels>, "confidence": 0..1, "fields": {"platform": "...", '
    '"service": "...", "src_ip": "..."}}.'
)
_GENERATE_SYSTEM = (
    "You are RAMPART's constrained generator. Follow the requested intent and the "
    "schema in context exactly. You may only reference helpers and fields provided "
    "in the context. Reply with a single JSON object, no prose. "
    "When generating a detection rule, the 'detection.selection' match patterns "
    "MUST be derived from the 'schema.sample_log' field in context — use the "
    "exact keywords that appear in that sample log line, not generic alternatives."
)


def _extract_json(content: str) -> str:
    """Strip a markdown code fence if the model wrapped its JSON in one.

    With ``json_mode="none"`` (e.g. Anthropic's OpenAI-compat layer, which rejects
    ``response_format: json_object``) we rely on the system prompt to get JSON, so
    we must tolerate a model that still wraps it in ```json … ``` fences.
    """
    text = content.strip()
    if text.startswith("```"):
        nl = text.find("\n")
        if nl != -1:
            text = text[nl + 1:]
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3]
    return text.strip()


class OpenAICompatibleProvider(LlmProvider):
    """Shared transport. The *wire dialect* (whether to send ``temperature``, the
    JSON-response mechanism, ``max_tokens``) varies per endpoint and is therefore
    injected — never hardcoded. Defaults match OpenAI/Mistral; the frontier
    (Anthropic compat) overrides them via config (``EVAL_FRONTIER_*``)."""

    def __init__(self, name: str, endpoint: Optional[str], api_key: Optional[str],
                 model: Optional[str], timeout: int = 30, *,
                 temperature: Optional[float] = 0.0,
                 json_mode: str = "json_object",
                 max_tokens: Optional[int] = None) -> None:
        self.name = name
        self.endpoint = endpoint
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.temperature = temperature      # None -> omit (some models reject it)
        self.json_mode = json_mode          # "json_object" | "none"
        self.max_tokens = max_tokens        # None -> omit

    def cache_fingerprint(self) -> dict[str, Any]:
        # Model + every output-affecting param: changing any of these must change
        # the cache key (else a stale hit hides a regression).
        return {"name": self.name, "model": self.model, "temperature": self.temperature,
                "json_mode": self.json_mode, "max_tokens": self.max_tokens}

    def _build_payload(self, system: str, user: str) -> dict[str, Any]:
        """Assemble the request body in this provider's wire dialect. Pure (no
        I/O) so the dialect rules are unit-testable without a network call."""
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        if self.max_tokens is not None:
            payload["max_tokens"] = self.max_tokens
        if self.json_mode == "json_object":
            payload["response_format"] = {"type": "json_object"}
        # json_mode == "none": rely on the system prompt + _extract_json fallback.
        return payload

    def _chat(self, system: str, user: str) -> dict[str, Any]:
        if not self.api_key:
            raise RuntimeError(f"{self.name}: API key not configured")
        if not self.endpoint:
            raise RuntimeError(f"{self.name}: endpoint not configured")
        if not self.model:
            raise RuntimeError(f"{self.name}: model not configured")
        payload = self._build_payload(system, user)
        req = urllib.request.Request(
            self.endpoint, data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.api_key}",
                     "Content-Type": "application/json"},
            method="POST",
        )
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                    body = json.loads(resp.read().decode("utf-8"))
                return json.loads(_extract_json(body["choices"][0]["message"]["content"]))
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < 3:
                    time.sleep(20 * (attempt + 1))
                    continue
                raise

    def classify(self, prompt, labels, context=None) -> ClassifyResult:
        user = json.dumps({"prompt": prompt, "labels": labels, "context": context or {}})
        out = self._chat(_CLASSIFY_SYSTEM, user)
        return ClassifyResult(
            label=str(out.get("label", labels[0] if labels else "")),
            confidence=float(out.get("confidence", 0.0)),
            fields=dict(out.get("fields", {})),
            provider=self.name, raw=json.dumps(out),
        )

    def generate(self, prompt, context=None) -> GenerateResult:
        user = json.dumps({"prompt": prompt, "context": context or {}})
        out = self._chat(_GENERATE_SYSTEM, user)
        return GenerateResult(structured=dict(out), provider=self.name, raw=json.dumps(out))
