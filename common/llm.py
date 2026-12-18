"""Azure OpenAI access through LangChain (chat model + embeddings).

Uses an API key from .env during development, or managed identity on Azure
(USE_MANAGED_IDENTITY=true) - no keys in code or images.
When no model is configured, get_chat_model() returns None and every agent falls back to
deterministic rules, so the system still works (with less explanation quality).
"""
from __future__ import annotations

import threading
import time
from functools import lru_cache

from .config import get_settings
from .log import current_agent, event, get_logger

log = get_logger("llm")


def _usage(response) -> dict:
    """Token counts from a LangChain LLMResult (Azure OpenAI reports them per call)."""
    usage = dict((getattr(response, "llm_output", None) or {}).get("token_usage") or {})
    if not usage:
        for gens in getattr(response, "generations", []) or []:
            for g in gens:
                meta = getattr(getattr(g, "message", None), "usage_metadata", None) or {}
                usage = {"prompt_tokens": meta.get("input_tokens", 0), "completion_tokens": meta.get("output_tokens", 0),
                         "total_tokens": meta.get("total_tokens", 0)}
    return {"tokens": int(usage.get("total_tokens") or 0), "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0)}


def llm_event_handler():
    """LangChain callback: one `llm_call` log line per model call (agent, time, tokens, success or error)."""
    from langchain_core.callbacks import BaseCallbackHandler

    class _LLMEvents(BaseCallbackHandler):
        def __init__(self):
            self._start: dict = {}

        def on_chat_model_start(self, serialized, messages, *, run_id, **kw):
            self._start[run_id] = time.perf_counter()

        def on_llm_start(self, serialized, prompts, *, run_id, **kw):
            self._start[run_id] = time.perf_counter()

        def _ms(self, run_id) -> float:
            return round((time.perf_counter() - self._start.pop(run_id, time.perf_counter())) * 1000, 2) + 0.0

        def on_llm_end(self, response, *, run_id, **kw):
            event(log, "llm_call", agent=current_agent.get() or "other", model=get_settings().chat_deployment,
                  outcome="success", duration_ms=self._ms(run_id), **_usage(response))

        def on_llm_error(self, error, *, run_id, **kw):
            import logging

            event(log, "llm_call", logging.WARNING, agent=current_agent.get() or "other", model=get_settings().chat_deployment,
                  outcome="failure", duration_ms=self._ms(run_id), error_type=type(error).__name__, tokens=0)

    return _LLMEvents()


def _token_provider():
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider

    return get_bearer_token_provider(DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")


@lru_cache
def get_chat_model():
    s = get_settings()
    if not s.llm_enabled:
        return None
    from langchain_openai import AzureChatOpenAI

    kwargs = dict(
        azure_endpoint=s.aoai_endpoint,
        azure_deployment=s.chat_deployment,
        api_version=s.aoai_api_version,
        max_retries=3,  # retry with backoff on 429 (see troubleshooting guide)
        timeout=120,
        callbacks=[llm_event_handler()],  # llm_call log lines for Kibana
    )
    if s.llm_temperature:  # reasoning models reject temperature, so only send it when asked
        kwargs["temperature"] = float(s.llm_temperature)
    if s.use_managed_identity:
        kwargs["azure_ad_token_provider"] = _token_provider()
    else:
        kwargs["api_key"] = s.aoai_api_key
    log.info("Azure OpenAI chat model: deployment=%s", s.chat_deployment)
    return AzureChatOpenAI(**kwargs)


@lru_cache
def get_embeddings():
    s = get_settings()
    if not s.embeddings_enabled:
        return None
    from langchain_openai import AzureOpenAIEmbeddings

    kwargs = dict(azure_endpoint=s.aoai_endpoint, azure_deployment=s.embed_deployment, api_version=s.aoai_api_version)
    if s.use_managed_identity:
        kwargs["azure_ad_token_provider"] = _token_provider()
    else:
        kwargs["api_key"] = s.aoai_api_key
    return AzureOpenAIEmbeddings(**kwargs)


def model_name() -> str:
    s = get_settings()
    return f"azure-openai:{s.chat_deployment}" if s.llm_enabled else "none (rules only)"


class Budget:
    """Per-scan limits on LLM calls and (approximate) tokens - cost control (Phase 13)."""

    def __init__(self, max_calls: int | None = None, max_tokens: int = 400_000):
        self.max_calls = max_calls if max_calls is not None else get_settings().max_llm_calls
        self.max_tokens = max_tokens
        self.calls = 0
        self.tokens = 0
        self._lock = threading.Lock()

    def allow(self, text_chars: int) -> bool:
        with self._lock:
            est = text_chars // 4
            if self.calls >= self.max_calls or self.tokens + est > self.max_tokens:
                return False
            self.calls += 1
            self.tokens += est
            return True

    def as_dict(self) -> dict:
        return {"llm_calls": self.calls, "approx_tokens": self.tokens}


def usage_tokens(msg) -> int:
    """Real token usage reported by Azure OpenAI on a LangChain message (0 if unknown)."""
    meta = getattr(msg, "usage_metadata", None) or {}
    return int(meta.get("total_tokens", 0))
