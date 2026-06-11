"""
Duck-typed Anthropic instrumentation — works with anthropic>=0.18 (sync + async).
No anthropic import required; all access is via duck-typing.
"""
from __future__ import annotations

import inspect
import time
from typing import TYPE_CHECKING, Any, AsyncIterator, Iterator

if TYPE_CHECKING:
    from .._client import Canary


def wrap_anthropic(canary: "Canary", client: Any) -> Any:
    """
    Wrap an ``anthropic.Anthropic`` or ``anthropic.AsyncAnthropic`` client.
    Patches ``messages.create`` in-place. Handles streaming (``stream=True``).
    """
    _patch_messages(canary, client)
    return client


def _patch_messages(canary: "Canary", client: Any) -> None:
    try:
        messages = client.messages
    except AttributeError:
        return

    original_create = messages.create

    def create(*args: Any, **kwargs: Any) -> Any:  # type: ignore[return]
        model: str = kwargs.get("model", "") or ""
        msgs = kwargs.get("messages", [])
        system = kwargs.get("system", "")
        prompt_text = _build_prompt(msgs, system)
        stream: bool = kwargs.get("stream", False)
        start = time.monotonic()

        if stream:
            raw = original_create(*args, **kwargs)
            return _wrap_sync_stream(canary, raw, model, prompt_text, start)

        resp = original_create(*args, **kwargs)
        latency_ms = int((time.monotonic() - start) * 1000)
        _track_message(canary, resp, model, prompt_text, latency_ms)
        return resp

    async def acreate(*args: Any, **kwargs: Any) -> Any:  # type: ignore[return]
        model: str = kwargs.get("model", "") or ""
        msgs = kwargs.get("messages", [])
        system = kwargs.get("system", "")
        prompt_text = _build_prompt(msgs, system)
        stream: bool = kwargs.get("stream", False)
        start = time.monotonic()

        if stream:
            raw = await original_create(*args, **kwargs)
            return _wrap_async_stream(canary, raw, model, prompt_text, start)

        resp = await original_create(*args, **kwargs)
        latency_ms = int((time.monotonic() - start) * 1000)
        _track_message(canary, resp, model, prompt_text, latency_ms)
        return resp

    if inspect.iscoroutinefunction(original_create):
        messages.create = acreate
    else:
        messages.create = create


def _track_message(
    canary: "Canary",
    resp: Any,
    model: str,
    prompt_text: str,
    latency_ms: int,
) -> None:
    try:
        usage = resp.usage
        tokens_in = getattr(usage, "input_tokens", None)
        tokens_out = getattr(usage, "output_tokens", None)
    except AttributeError:
        tokens_in = tokens_out = None

    canary.track_prompt(prompt_text, model=model or None, tokens_in=tokens_in)

    response_text = _extract_content(resp)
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
        for event in stream:
            event_type = getattr(event, "type", None)
            if event_type == "content_block_delta":
                delta = getattr(event, "delta", None)
                if delta:
                    accumulated += getattr(delta, "text", "") or ""
            elif event_type == "message_delta":
                usage = getattr(event, "usage", None)
                if usage:
                    tokens_out = getattr(usage, "output_tokens", None)
            elif event_type == "message_start":
                msg = getattr(event, "message", None)
                if msg:
                    usage = getattr(msg, "usage", None)
                    if usage:
                        tokens_in = getattr(usage, "input_tokens", None)
            yield event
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
        async for event in stream:
            event_type = getattr(event, "type", None)
            if event_type == "content_block_delta":
                delta = getattr(event, "delta", None)
                if delta:
                    accumulated += getattr(delta, "text", "") or ""
            elif event_type == "message_delta":
                usage = getattr(event, "usage", None)
                if usage:
                    tokens_out = getattr(usage, "output_tokens", None)
            elif event_type == "message_start":
                msg = getattr(event, "message", None)
                if msg:
                    usage = getattr(msg, "usage", None)
                    if usage:
                        tokens_in = getattr(usage, "input_tokens", None)
            yield event
    finally:
        latency_ms = int((time.monotonic() - start) * 1000)
        canary.track_response(
            accumulated,
            model=model or None,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency_ms,
        )


def _extract_content(resp: Any) -> str:
    try:
        parts = []
        for block in resp.content:
            if getattr(block, "type", None) == "text":
                parts.append(getattr(block, "text", "") or "")
        return "".join(parts)
    except Exception:  # noqa: BLE001
        return ""


def _build_prompt(messages: Any, system: str = "") -> str:
    parts = []
    if system:
        parts.append(f"system: {system}")
    for msg in (messages or []):
        if isinstance(msg, dict):
            role = msg.get("role", "")
            content = msg.get("content", "") or ""
        else:
            role = getattr(msg, "role", "")
            content = getattr(msg, "content", "") or ""
        if isinstance(content, list):
            content = " ".join(
                (b.get("text", "") if isinstance(b, dict) else getattr(b, "text", ""))
                for b in content
                if (isinstance(b, dict) and b.get("type") == "text")
                   or (hasattr(b, "type") and b.type == "text")
            )
        parts.append(f"{role}: {content}")
    return "\n".join(parts)
