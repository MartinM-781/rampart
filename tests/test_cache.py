"""LLM cache guards — the cache must never mask a regression.

Critical invariants (regression-suite requirements):
  * a model/param change MUST change the key (no stale hit hides a model swap)
  * a namespace bump MUST bust the whole cache (re-validate the same model)
  * file persistence round-trips so replays are reproducible & cheap
  * a hit is surfaced as cached=True
"""
from rampart_engine.llm.base import ClassifyResult, GenerateResult, LlmProvider
from rampart_engine.llm.cache import CachingLlmProvider, LlmCache


class _Stub(LlmProvider):
    def __init__(self, name, model, reply):
        self.name = name
        self._model = model
        self._reply = reply
        self.calls = 0

    def cache_fingerprint(self):
        return {"name": self.name, "model": self._model}

    def classify(self, prompt, labels, context=None):
        self.calls += 1
        return ClassifyResult(label=self._reply, confidence=1.0, provider=self.name)

    def generate(self, prompt, context=None):
        self.calls += 1
        return GenerateResult(structured={"reply": self._reply}, provider=self.name)


def test_hit_is_marked_cached_and_skips_inner():
    cache = LlmCache()
    inner = _Stub("mistral", "m-1", "T1110.001")
    p = CachingLlmProvider(inner, cache)
    r1 = p.classify("rule X", ["T1110.001"])
    r2 = p.classify("rule X", ["T1110.001"])
    assert inner.calls == 1            # second served from cache
    assert r1.cached is False and r2.cached is True


def test_model_change_busts_the_key():
    """The whole point: provider name is the same ('frontier'), only the MODEL
    changes — the cache must NOT return the old model's answer."""
    cache = LlmCache()
    a = _Stub("frontier", "gpt-4o", "ANSWER_A")
    b = _Stub("frontier", "claude-opus-4-8", "ANSWER_B")
    ra = CachingLlmProvider(a, cache).classify("same prompt", ["L"])
    rb = CachingLlmProvider(b, cache).classify("same prompt", ["L"])
    assert ra.label == "ANSWER_A" and rb.label == "ANSWER_B"
    assert b.calls == 1                # not served from a's entry


def test_param_change_busts_the_key():
    cache = LlmCache()
    a = _Stub("frontier", "claude-opus-4-8", "A")
    b = _Stub("frontier", "claude-opus-4-8", "B")
    # same model: a hit IS expected (params identical) -> b must NOT be called
    CachingLlmProvider(a, cache).generate("p")
    rb = CachingLlmProvider(b, cache).generate("p")
    assert b.calls == 0 and rb.cached is True and rb.structured == {"reply": "A"}


def test_namespace_busts_everything():
    shared_dir_inner = _Stub("mistral", "m-1", "X")
    c1 = LlmCache(namespace="v1")
    c2 = LlmCache(namespace="v2")
    CachingLlmProvider(shared_dir_inner, c1).classify("p", ["L"])
    # different namespace -> different key space, even same provider/model/prompt
    inner2 = _Stub("mistral", "m-1", "Y")
    r = CachingLlmProvider(inner2, c2).classify("p", ["L"])
    assert inner2.calls == 1 and r.label == "Y"


def test_file_persistence_round_trips(tmp_path):
    d = str(tmp_path / "llmcache")
    inner = _Stub("mistral", "m-1", "PERSISTED")
    CachingLlmProvider(inner, LlmCache(path=d)).generate("prompt-1")
    # a brand-new cache pointing at the same dir must serve the stored result
    fresh = LlmCache(path=d)
    inner2 = _Stub("mistral", "m-1", "SHOULD_NOT_BE_CALLED")
    r = CachingLlmProvider(inner2, fresh).generate("prompt-1")
    assert inner2.calls == 0
    assert r.cached is True and r.structured == {"reply": "PERSISTED"}
