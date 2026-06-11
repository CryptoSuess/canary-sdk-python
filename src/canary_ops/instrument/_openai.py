"""
Duck-typed OpenAI instrumentation — works with openai>=1.0 (sync + async).
No openai import required; all access is via duck-typing.
"""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, AsyncIterator, Iterator

if TYPE_CHECKING:
    from .._client import Canary


def wrap_openai(canary: "Canary", client: Any) -> Any:
    """
    Wrap an ``openai.OpenAI`` or ``openai.AsyncOpenAI`` client.
    Returns the same client object with completions patched in-place via Proxy.

    Captures ``chat.completions.create`` (sync) and async variants, including
    streaming responses (``stream=True``).
    """
    _patch_completions(canary, client)
    return client


def _patch_completions(canary: "Canary", client: Any) -> None:
    try:
        completions = client.chat.completions
    except AttributeError:
        return

    original_create = completions.create

    def create(*args: Any, **kwargs: Any) -> Any:  # type: ignore[return]
        model: str = kwargs.get("model", "") or (args[0] if args else "")
        messages = kwargs.get("messages", [])
        prompt_text = _messages_to_text(messages)
        stream: bool = kwargs.get("stream", False)
        start = time.monotonic()

        if stream:
            raw = original_create(*args, **kwargs)
            return _wrap_sync_stream(canary, raw, model, prompt_text, start)

        resp = original_create(*args, **kwargs)
        latency_ms = int((time.monotonic() - start) * 1000)
        _track_completion(canary, resp, model, prompt_text, latency_ms)
        return resp

    async def acreate(*args: Any, **kwargs: Any) -> Any:  # type: ignore[return]
        model: str = kwargs.get("model", "") or (args[0] if args else "")
        messages = kwargs.get("messages", [])
        prompt_text = _messages_to_text(messages)
        stream: bool = kwargs.get("stream", False)
        start = time.monotonic()

        if stream:
            raw = await original_create(*args, **kwargs)
            return _wrap_async_stream(canary, raw, model, prompt_text, start)

        resp = await original_create(*args, **kwargs)
        latency_ms = int((time.monotonic() - start) * 1000)
        _track_completion(canary, resp, model, prompt_text, latency_ms)
        return resp

    # Determine whether client is async by checking the method signature
    import asyncio
    import inspect

    if inspect.iscoroutinefunction(original_create):
        completions.create = acreate
    else:
        completions.create = create


def _track_completion(
    canary: "Canary",
    resp: Any,
    model: str,
    prompt_text: str,
    latency_ms: int,
) -> None:
    from .._client import TelemetryEvent

    try:
        usage = resp.usage
        tokens_in = getattr(usage, "prompt_tokens", None)
        tokens_out = getattr(usage, "completion_tokens", None)
    except AttributeError:
        tokens_in = tokens_out = None

    # Track prompt
    canary.track_prompt(prompt_text, model=model or None, tokens_in=tokens_in)

    # Collect response text
    response_text = ""
    try:
        for choice in resp.choices:
            msg = getattr(choice, "message", None) or getattr(choice, "delta", None)
            if msg:
                response_text += getattr(msg, "content", "") or ""
    except Exception:  # noqa: BLE001
        pass

    canary.track_response(
        response_text,
        model=model or None,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        latency_ms=latency_ms,
    )


def _wrap_sync_stream(
    canary: "Canary",
    stream: Any,
    model: str,
    prompt_text: str,
    start: float,
) -> Iterator[Any]:
    canary.track_prompt(prompt_text, model=model or None)

    accumulated = ""
    tokens_in = tokens_out = None

    try:
        for chunk in stream:
            try:
                for choice in chunk.choices:
                    delta = getattr(choice, "delta", None)
                    if delta:
                        accumulated += getattr(delta, "content", "") or ""
            except Exception:  # noqa: BLE001
                pass
            try:
                usage = chunk.usage
                if usage:
                    tokens_in = getattr(usage, "prompt_tokens", None)
                    tokens_out = getattr(usage, "completion_tokens", None)
            except Exception:  # noqa: BLE001
                pass
            yield chunk
    finally:
        latency_ms = int((time.monotonic() - start) * 1000)
        canary.track_response(
            accumulated,
            model=model or None,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency_ms,
        )


async def _wrap_async_stream(
    canary: "Canary",
    stream: Any,
    model: str,
    prompt_text: str,
    start: float,
) -> AsyncIterator[Any]:
    canary.track_prompt(prompt_text, model=model or None)

    accumulated = ""
    tokens_in = tokens_out = None

    try:
        async for chunk in stream:
            try:
                for choice in chunk.choices:
                    delta = getattr(choice, "delta", None)
                    if delta:
                        accumulated += getattr(delta, "content", "") or ""
            except Exception:  # noqa: BLE001
                pass
            try:
                usage = chunk.usage
                if usage:
                    tokens_in = getattr(usage, "prompt_tokens", None)
                    tokens_out = getattr(usage, "completion_tokens", None)
            except Exception:  # noqa: BLE001
                pass
            yield chunk
    finally:
        latency_ms = int((time.monotonic() - start) * 1000)
        canary.track_response(
            accumulated,
            model=model or None,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency_ms,
        )


def _messages_to_text(messages: Any) -> str:
    if not messages:
        return ""
    parts = []
    for msg in messages:
        if isinstance(msg, dict):
            role = msg.get("role", "")
            content = msg.get("content", "") or ""
        else:
            role = getattr(msg, "role", "")
            content = getattr(msg, "content", "") or ""
        if isinstance(content, list):
            # vision messages — extract text parts
            content = " ".join(
                p.get("text", "") if isinstance(p, dict) else getattr(p, "text", "")
                for p in content
                if (isinstance(p, dict) and p.get("type") == "text")
                   or (hasattr(p, "type") and p.type == "text")
            )
        parts.append(f"{role}: {content}")
    return "\n".join(parts)
