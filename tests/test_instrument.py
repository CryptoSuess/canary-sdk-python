"""Tests for OpenAI and Anthropic instrumentation wrappers."""
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from canary_ops import Canary
from canary_ops.instrument._openai import _messages_to_text, wrap_openai
from canary_ops.instrument._anthropic import _build_prompt, wrap_anthropic


def _make_canary(**kwargs) -> Canary:
    return Canary(
        api_key="sk-canary-test",
        agent_id="test-agent",
        flush_interval_ms=999_999,
        flush_on_exit=False,
        **kwargs,
    )


# ── Helpers ────────────────────────────────────────────────────────────────────


class TestMessagesToText:
    def test_simple_messages(self):
        msgs = [
            {"role": "user", "content": "Hello"},
            {"role": "assistant", "content": "Hi there"},
        ]
        result = _messages_to_text(msgs)
        assert "user: Hello" in result
        assert "assistant: Hi there" in result

    def test_empty_messages(self):
        assert _messages_to_text([]) == ""
        assert _messages_to_text(None) == ""  # type: ignore[arg-type]


class TestBuildPrompt:
    def test_with_system(self):
        result = _build_prompt([{"role": "user", "content": "Hi"}], system="You are helpful")
        assert "system: You are helpful" in result
        assert "user: Hi" in result

    def test_without_system(self):
        result = _build_prompt([{"role": "user", "content": "Hello"}])
        assert "system:" not in result


# ── OpenAI wrapper ─────────────────────────────────────────────────────────────


def _mock_openai_response(content="Hello!", tokens_in=10, tokens_out=5, model="gpt-4o"):
    resp = MagicMock()
    resp.usage.prompt_tokens = tokens_in
    resp.usage.completion_tokens = tokens_out
    choice = MagicMock()
    choice.message.content = content
    resp.choices = [choice]
    return resp


def _mock_openai_client(response):
    client = MagicMock()
    client.chat.completions.create.return_value = response
    # Mark as sync
    import inspect
    client.chat.completions.create.__wrapped__ = None
    return client


class TestWrapOpenAI:
    def test_sync_completion_tracks_events(self):
        canary = _make_canary()
        resp = _mock_openai_response()
        client = _mock_openai_client(resp)

        wrapped = wrap_openai(canary, client)
        result = wrapped.chat.completions.create(
            model="gpt-4o",
            messages=[{"role": "user", "content": "Hi"}],
        )

        assert result is resp
        assert canary.queue_length == 2  # prompt + response

    def test_sync_completion_records_latency(self):
        canary = _make_canary()
        resp = _mock_openai_response()
        client = _mock_openai_client(resp)
        wrap_openai(canary, client)

        client.chat.completions.create(
            model="gpt-4o",
            messages=[{"role": "user", "content": "Hi"}],
        )

        with canary._lock:
            events = list(canary._queue)
        response_event = next(e for e in events if e["type"] == "response")
        assert "latency_ms" in response_event

    def test_response_scan_with_guard(self):
        """When guard.responses=True, a secret in the response should fire a threat."""
        from canary_ops._types import GuardConfig

        canary = _make_canary(guard=GuardConfig(local=True, remote=False, responses=True))
        resp = _mock_openai_response(content="Here is your key: -----BEGIN RSA PRIVATE KEY-----")
        client = _mock_openai_client(resp)
        wrap_openai(canary, client)

        # Should not raise (non-streaming fires-and-continues for guard.responses)
        client.chat.completions.create(
            model="gpt-4o",
            messages=[{"role": "user", "content": "Hi"}],
        )


# ── Anthropic wrapper ──────────────────────────────────────────────────────────


def _mock_anthropic_response(text="Hello!", tokens_in=10, tokens_out=5):
    resp = MagicMock()
    resp.usage.input_tokens = tokens_in
    resp.usage.output_tokens = tokens_out
    block = MagicMock()
    block.type = "text"
    block.text = text
    resp.content = [block]
    return resp


def _mock_anthropic_client(response):
    client = MagicMock()
    client.messages.create.return_value = response
    return client


class TestWrapAnthropic:
    def test_sync_completion_tracks_events(self):
        canary = _make_canary()
        resp = _mock_anthropic_response()
        client = _mock_anthropic_client(resp)

        wrapped = wrap_anthropic(canary, client)
        result = wrapped.messages.create(
            model="claude-3-5-sonnet-20241022",
            messages=[{"role": "user", "content": "Hi"}],
            max_tokens=100,
        )

        assert result is resp
        assert canary.queue_length == 2  # prompt + response

    def test_tracks_tokens(self):
        canary = _make_canary()
        resp = _mock_anthropic_response(tokens_in=42, tokens_out=17)
        client = _mock_anthropic_client(resp)
        wrap_anthropic(canary, client)

        client.messages.create(
            model="claude-3-5-sonnet-20241022",
            messages=[{"role": "user", "content": "Count"}],
            max_tokens=50,
        )

        with canary._lock:
            events = list(canary._queue)
        response_event = next(e for e in events if e["type"] == "response")
        assert response_event["tokens_in"] == 42
        assert response_event["tokens_out"] == 17
