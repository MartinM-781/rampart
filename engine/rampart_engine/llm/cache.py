"""Keyed LLM cache for reproducibility and cost control.

Key = SHA-256(namespace | provider | fingerprint | method | prompt | extra),
where ``fingerprint`` is the provider's model + output-affecting params. So a
stale hit can NEVER mask a model/param change — that is a hard requirement for
using the eval as a regression suite.

Persistence is opt-in (config over code):
  * ``RAMPART_LLM_CACHE_DIR``  -> file-backed cache (reproducible, fast replays).
    Unset -> in-memory only (default; cheap unit tests stay isolated).
  * ``RAMPART_LLM_CACHE_NS``   -> namespace token. Bump it to BUST the whole cache
    when re-validating the *model* (provider-side drift) rather than the code.
A cache hit is surfaced via ``cached=True`` so the pipeline stamps
`_meta.source = cache`.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, replace
from typing import Any, Optional

from .base import ClassifyResult, GenerateResult, LlmProvider


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, default=str, ensure_ascii=False)


def _serialize(value: Any) -> dict[str, Any]:
    if isinstance(value, ClassifyResult):
        return {"__t__": "classify", **asdict(value)}
    if isinstance(value, GenerateResult):
        return {"__t__": "generate", **asdict(value)}
    raise TypeError(f"uncacheable value type: {type(value)!r}")


def _deserialize(d: dict[str, Any]) -> Any:
    d = dict(d)
    t = d.pop("__t__", None)
    if t == "classify":
        return ClassifyResult(**d)
    if t == "generate":
        return GenerateResult(**d)
    raise ValueError(f"unknown cached type tag: {t!r}")


class LlmCache:
    def __init__(self, path: Optional[str] = None, namespace: Optional[str] = None) -> None:
        self._store: dict[str, Any] = {}
        self._dir = path or os.environ.get("RAMPART_LLM_CACHE_DIR") or None
        self._ns = namespace if namespace is not None else os.environ.get("RAMPART_LLM_CACHE_NS", "")
        self._file: Optional[str] = None
        if self._dir:
            os.makedirs(self._dir, exist_ok=True)
            self._file = os.path.join(self._dir, "llm_cache.json")
            self._load()

    def key(self, provider: str, method: str, prompt: str, extra: Any) -> str:
        # namespace first so bumping it busts every entry.
        blob = "\x1f".join([self._ns, provider, method, prompt, _canonical(extra)])
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def get(self, key: str) -> Optional[Any]:
        hit = self._store.get(key)
        if hit is None:
            return None
        # In-memory entries are live objects; file-backed entries are dicts.
        return _deserialize(hit) if isinstance(hit, dict) and "__t__" in hit else hit

    def set(self, key: str, value: Any) -> None:
        if self._file:
            self._store[key] = _serialize(value)
            self._flush()
        else:
            self._store[key] = value

    def _load(self) -> None:
        if self._file and os.path.exists(self._file):
            try:
                with open(self._file, encoding="utf-8") as fh:
                    self._store = json.load(fh)
            except (json.JSONDecodeError, OSError):
                self._store = {}  # corrupt/partial cache -> start clean, never crash

    def _flush(self) -> None:
        if not self._file:
            return
        tmp = self._file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._store, fh, ensure_ascii=False)
        os.replace(tmp, self._file)  # atomic: never leave a half-written cache

    def __len__(self) -> int:  # handy in tests
        return len(self._store)


class CachingLlmProvider(LlmProvider):
    """Transparent caching decorator around any provider."""

    def __init__(self, inner: LlmProvider, cache: Optional[LlmCache] = None) -> None:
        self.inner = inner
        # NB: LlmCache defines __len__, so an empty cache is falsy — use an
        # explicit None check, never `cache or LlmCache()`.
        self.cache = LlmCache() if cache is None else cache
        self.name = inner.name

    def cache_fingerprint(self) -> dict[str, Any]:
        return self.inner.cache_fingerprint()

    def _extra(self, base: dict[str, Any]) -> dict[str, Any]:
        # Fold the model + params into the key so they can never be cached over.
        return {**base, "__fp__": self.inner.cache_fingerprint()}

    def classify(self, prompt, labels, context=None) -> ClassifyResult:
        k = self.cache.key(self.name, "classify", prompt,
                           self._extra({"labels": labels, "context": context}))
        hit = self.cache.get(k)
        if hit is not None:
            return replace(hit, cached=True)
        res = self.inner.classify(prompt, labels, context)
        self.cache.set(k, res)
        return res

    def generate(self, prompt, context=None) -> GenerateResult:
        k = self.cache.key(self.name, "generate", prompt, self._extra({"context": context}))
        hit = self.cache.get(k)
        if hit is not None:
            return replace(hit, cached=True)
        res = self.inner.generate(prompt, context)
        self.cache.set(k, res)
        return res
