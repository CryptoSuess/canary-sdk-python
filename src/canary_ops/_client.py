from __future__ import annotations

import atexit
import contextlib
import dataclasses
import datetime
import random
import string
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Dict, Generator, List, Optional, TypeVar, Union

from ._patterns import run_local_scan
from ._pricing import compute_cost
from ._redact import redact
from ._transport import TransportError, post_json
from ._types import (
    CanaryConfig,
    CanaryToken,
    DetectedThreat,
    FirewallAction,
    GuardConfig,
    PlantTokenOptions,
    RedactionConfig,
    RetryConfig,
    ScanContextOptions,
    ScanOptions,
    ScanResponseOptions,
    ScanResult,
    TelemetryEvent,
)

F = TypeVar("F", bound=Callable[..., Any])

_BLOCKING_ACTIONS = {"block", "quarantine"}


class CanaryNotInitializedError(RuntimeError):
    pass


class CanaryBlockedError(RuntimeError):
    def __init__(self, message: str, scan_result: Optional[ScanResult] = None) -> None:
        super().__init__(message)
        self.scan_result = scan_result


class CanaryApiError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


class Canary:
    """
    Main Canary SDK client.

    Usage::

        from canary_ops import Canary

        canary = Canary(api_key="sk-canary-...", agent_id="my-agent")
        canary.track_prompt("Hello, world!")
    """

    def __init__(
        self,
        api_key: str,
        agent_id: str,
        base_url: str = "https://canary-ops.base44.app/api/functions",
        flush_interval_ms: int = 5_000,
        max_batch_size: int = 20,
        session_id: Optional[str] = None,
        debug: bool = False,
        on_error: Optional[Callable[[Exception], None]] = None,
        flush_on_exit: bool = True,
        sample_rate: float = 1.0,
        capture_content: bool = True,
        max_content_length: int = 10_000,
        redaction: Union[RedactionConfig, bool] = True,
        before_send: Optional[Callable[[Dict[str, Any]], Any]] = None,
        timeout_ms: int = 10_000,
        retry: Optional[RetryConfig] = None,
        guard: Optional[GuardConfig] = None,
        fail_open: bool = True,
        environment: Optional[str] = None,
        release: Optional[str] = None,
    ) -> None:
        self._cfg = CanaryConfig(
            api_key=api_key,
            agent_id=agent_id,
            base_url=base_url.rstrip("/"),
            flush_interval_ms=flush_interval_ms,
            max_batch_size=max_batch_size,
            session_id=session_id,
            debug=debug,
            on_error=on_error,
            flush_on_exit=flush_on_exit,
            sample_rate=sample_rate,
            capture_content=capture_content,
            max_content_length=max_content_length,
            redaction=redaction,
            before_send=before_send,
            timeout_ms=timeout_ms,
            retry=retry,
            guard=guard or GuardConfig(),
            fail_open=fail_open,
            environment=environment,
            release=release,
        )
        self._queue: deque[Dict[str, Any]] = deque()
        self._lock = threading.Lock()
        self._shutdown = threading.Event()
        self._timer: Optional[threading.Thread] = None
        self._start_flush_loop()
        if flush_on_exit:
            atexit.register(self.shutdown)

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _log(self, msg: str) -> None:
        if self._cfg.debug:
            print(f"[canary-ops] {msg}")

    def _on_error(self, exc: Exception) -> None:
        if self._cfg.on_error:
            try:
                self._cfg.on_error(exc)
            except Exception:  # noqa: BLE001
                pass
        else:
            self._log(f"error: {exc}")

    def _resolve_redaction(self) -> Optional[RedactionConfig]:
        r = self._cfg.redaction
        if r is True:
            return RedactionConfig()
        if r is False or r is None:
            return None
        return r

    def _apply_redaction(self, text: str) -> str:
        cfg = self._resolve_redaction()
        if cfg is None:
            return text
        return redact(text, cfg)

    def _truncate(self, text: str) -> str:
        limit = self._cfg.max_content_length
        if len(text) <= limit:
            return text
        return text[:limit] + "…[truncated]"

    def _build_event_dict(self, event: TelemetryEvent) -> Dict[str, Any]:
        d: Dict[str, Any] = {"type": event.type}
        d["timestamp"] = event.timestamp or datetime.datetime.now(datetime.timezone.utc).isoformat()
        d["agent_id"] = self._cfg.agent_id
        if self._cfg.session_id:
            d["session_id"] = self._cfg.session_id
        if self._cfg.environment:
            d["environment"] = self._cfg.environment
        if self._cfg.release:
            d["release"] = self._cfg.release

        if self._cfg.capture_content and event.content is not None:
            content = self._truncate(self._apply_redaction(event.content))
            d["content"] = content
        if event.tokens_in is not None:
            d["tokens_in"] = event.tokens_in
        if event.tokens_out is not None:
            d["tokens_out"] = event.tokens_out
        if event.cost_usd is not None:
            d["cost_usd"] = event.cost_usd
        if event.latency_ms is not None:
            d["latency_ms"] = event.latency_ms
        if event.model is not None:
            d["model"] = event.model
        if event.tool_name is not None:
            d["tool_name"] = event.tool_name
        if event.tool_input is not None and self._cfg.capture_content:
            d["tool_input"] = event.tool_input
        if event.tool_output is not None and self._cfg.capture_content:
            d["tool_output"] = event.tool_output
        if event.error_message is not None:
            d["error_message"] = event.error_message
        if event.metadata:
            d["metadata"] = event.metadata

        # Auto-cost
        if d.get("cost_usd") is None and event.model and event.tokens_in and event.tokens_out:
            cost = compute_cost(event.model, event.tokens_in, event.tokens_out)
            if cost is not None:
                d["cost_usd"] = cost

        return d

    def _enqueue(self, event: TelemetryEvent) -> None:
        # Sampling (errors always pass)
        if event.type != "error" and self._cfg.sample_rate < 1.0:
            if random.random() > self._cfg.sample_rate:
                return

        d = self._build_event_dict(event)

        # before_send hook
        if self._cfg.before_send:
            result = self._cfg.before_send(d)
            if result is None or result is False:
                return
            if isinstance(result, dict):
                d = result

        with self._lock:
            self._queue.append(d)
            if len(self._queue) >= self._cfg.max_batch_size:
                self._flush_locked()

    def _flush_locked(self) -> None:
        if not self._queue:
            return
        batch = list(self._queue)
        self._queue.clear()
        threading.Thread(target=self._send_batch, args=(batch,), daemon=True).start()

    def _send_batch(self, batch: List[Dict[str, Any]]) -> None:
        try:
            post_json(
                url=f"{self._cfg.base_url}/ingestEvents",
                payload={"events": batch},
                api_key=self._cfg.api_key,
                timeout_ms=self._cfg.timeout_ms,
                retry=self._cfg.retry,
            )
            self._log(f"flushed {len(batch)} event(s)")
        except Exception as exc:  # noqa: BLE001
            self._on_error(exc)

    def _start_flush_loop(self) -> None:
        interval_s = self._cfg.flush_interval_ms / 1000.0

        def loop() -> None:
            while not self._shutdown.wait(interval_s):
                with self._lock:
                    self._flush_locked()

        t = threading.Thread(target=loop, daemon=True)
        t.start()
        self._timer = t

    # ── Queue info ─────────────────────────────────────────────────────────────

    @property
    def queue_length(self) -> int:
        with self._lock:
            return len(self._queue)

    # ── Track methods ──────────────────────────────────────────────────────────

    def track(self, event: TelemetryEvent) -> None:
        self._enqueue(event)

    def track_prompt(
        self,
        content: str,
        *,
        model: Optional[str] = None,
        tokens_in: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._enqueue(TelemetryEvent(type="prompt", content=content, model=model, tokens_in=tokens_in, metadata=metadata))

    def track_response(
        self,
        content: str,
        *,
        model: Optional[str] = None,
        tokens_in: Optional[int] = None,
        tokens_out: Optional[int] = None,
        latency_ms: Optional[int] = None,
        cost_usd: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._enqueue(TelemetryEvent(
            type="response",
            content=content,
            model=model,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency_ms,
            cost_usd=cost_usd,
            metadata=metadata,
        ))

    def track_tool_call(
        self,
        tool_name: str,
        tool_input: Any = None,
        tool_output: Any = None,
        *,
        latency_ms: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._enqueue(TelemetryEvent(
            type="tool_call",
            tool_name=tool_name,
            tool_input=tool_input,
            tool_output=tool_output,
            latency_ms=latency_ms,
            metadata=metadata,
        ))

    def track_error(
        self,
        error_message: str,
        *,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._enqueue(TelemetryEvent(type="error", error_message=error_message, metadata=metadata))

    # ── Firewall ───────────────────────────────────────────────────────────────

    def scan(self, prompt: str, opts: Optional[ScanOptions] = None) -> ScanResult:
        """
        Scan a prompt for threats. Returns a ScanResult.
        Does NOT raise — use guard() if you want auto-raise on block.
        """
        opts = opts or ScanOptions()
        cfg = self._cfg.guard or GuardConfig()
        use_local = opts.local if opts.local is not None else cfg.local
        use_remote = opts.remote if opts.remote is not None else cfg.remote

        threats: List[DetectedThreat] = []
        local_action: FirewallAction = "allow"

        if use_local:
            hits = run_local_scan(prompt)
            for pattern, _match in hits:
                threats.append(DetectedThreat(
                    rule_id=pattern.id,
                    rule_name=pattern.name,
                    action=pattern.action,  # type: ignore[arg-type]
                    threat_type=pattern.threat_type,
                    score=pattern.score,
                    source="local",
                ))
                if _severity(pattern.action) > _severity(local_action):
                    local_action = pattern.action  # type: ignore[assignment]

            if local_action in _BLOCKING_ACTIONS and cfg.block_on_local:
                return ScanResult(allowed=False, action=local_action, threats=threats)

        if use_remote:
            try:
                resp = post_json(
                    url=f"{self._cfg.base_url}/scanPrompt",
                    payload={
                        "prompt": prompt if self._cfg.capture_content else "",
                        "agent_id": self._cfg.agent_id,
                        "session_id": opts.session_id or self._cfg.session_id,
                        "source": opts.source,
                    },
                    api_key=self._cfg.api_key,
                    timeout_ms=self._cfg.timeout_ms,
                    retry=self._cfg.retry,
                )
                remote_threats = resp.get("threats", [])
                for t in remote_threats:
                    threats.append(DetectedThreat(
                        rule_id=t.get("rule_id", "remote"),
                        rule_name=t.get("rule_name", "Remote scan"),
                        action=t.get("action", "warn"),
                        threat_type=t.get("threat_type", "unknown"),
                        score=t.get("score"),
                        reason=t.get("reason"),
                        source="remote",
                    ))
                remote_action: str = resp.get("action", "allow")
                final_action = local_action if _severity(local_action) >= _severity(remote_action) else remote_action  # type: ignore[assignment]
                allowed = final_action not in _BLOCKING_ACTIONS
                return ScanResult(allowed=allowed, action=final_action, threats=threats)  # type: ignore[arg-type]
            except TransportError:
                if not self._cfg.fail_open:
                    return ScanResult(allowed=False, action="block", threats=threats, degraded=True)
                return ScanResult(
                    allowed=local_action not in _BLOCKING_ACTIONS,
                    action=local_action,
                    threats=threats,
                    degraded=True,
                )

        allowed = local_action not in _BLOCKING_ACTIONS
        return ScanResult(allowed=allowed, action=local_action, threats=threats)

    def guard(self, prompt: str, opts: Optional[ScanOptions] = None) -> str:
        """
        Scan a prompt and return it unchanged if safe.
        Raises CanaryBlockedError if the firewall blocks it.
        """
        result = self.scan(prompt, opts)
        if not result.allowed:
            raise CanaryBlockedError("Prompt blocked by Canary firewall", scan_result=result)
        return prompt

    def scan_response(self, text: str, opts: Optional[ScanResponseOptions] = None) -> ScanResult:
        """Scan an LLM response for output-side threats (PII, secrets, exfiltration)."""
        opts = opts or ScanResponseOptions()
        use_remote = opts.remote if opts.remote is not None else (self._cfg.guard or GuardConfig()).remote

        threats: List[DetectedThreat] = []
        local_action: FirewallAction = "allow"

        # Local secret scan
        from ._patterns import SECRET_LEAK_PATTERNS
        for pattern in SECRET_LEAK_PATTERNS:
            if pattern.pattern.search(text):
                threats.append(DetectedThreat(
                    rule_id=pattern.id,
                    rule_name=pattern.name,
                    action=pattern.action,  # type: ignore[arg-type]
                    threat_type=pattern.threat_type,
                    score=pattern.score,
                    source="local",
                ))
                if _severity(pattern.action) > _severity(local_action):
                    local_action = pattern.action  # type: ignore[assignment]

        if use_remote:
            try:
                resp = post_json(
                    url=f"{self._cfg.base_url}/scanResponse",
                    payload={
                        "text": text if self._cfg.capture_content else "",
                        "agent_id": self._cfg.agent_id,
                        "session_id": opts.session_id or self._cfg.session_id,
                        "context": opts.context,
                    },
                    api_key=self._cfg.api_key,
                    timeout_ms=self._cfg.timeout_ms,
                    retry=self._cfg.retry,
                )
                remote_threats = resp.get("threats", [])
                for t in remote_threats:
                    threats.append(DetectedThreat(
                        rule_id=t.get("rule_id", "remote"),
                        rule_name=t.get("rule_name", "Remote scan"),
                        action=t.get("action", "warn"),
                        threat_type=t.get("threat_type", "unknown"),
                        score=t.get("score"),
                        reason=t.get("reason"),
                        source="remote",
                    ))
                remote_action = resp.get("action", "allow")
                final_action = local_action if _severity(local_action) >= _severity(remote_action) else remote_action  # type: ignore[assignment]
                allowed = final_action not in _BLOCKING_ACTIONS
                result = ScanResult(allowed=allowed, action=final_action, threats=threats)  # type: ignore[arg-type]
            except TransportError:
                result = ScanResult(
                    allowed=local_action not in _BLOCKING_ACTIONS,
                    action=local_action,
                    threats=threats,
                    degraded=True,
                )
        else:
            allowed = local_action not in _BLOCKING_ACTIONS
            result = ScanResult(allowed=allowed, action=local_action, threats=threats)

        if opts.throw_on_unsafe and not result.allowed:
            raise CanaryBlockedError("Response blocked by Canary firewall", scan_result=result)
        return result

    def plant_token(self, opts: Optional[PlantTokenOptions] = None) -> CanaryToken:
        """Plant a synthetic canary token. Inject token_value into your context to detect exfiltration."""
        opts = opts or PlantTokenOptions()
        try:
            resp = post_json(
                url=f"{self._cfg.base_url}/plantCanaryToken",
                payload={
                    "agent_id": self._cfg.agent_id,
                    "token_type": opts.token_type,
                    "session_id": opts.session_id or self._cfg.session_id,
                    "context_hint": opts.context_hint,
                },
                api_key=self._cfg.api_key,
                timeout_ms=self._cfg.timeout_ms,
                retry=self._cfg.retry,
            )
            return CanaryToken(
                token_id=resp["token_id"],
                token_value=resp["token_value"],
                token_type=resp["token_type"],
            )
        except TransportError as exc:
            raise CanaryApiError(str(exc), status=exc.status) from exc

    def scan_context(
        self,
        docs: List[str],
        opts: Optional[ScanContextOptions] = None,
    ) -> List[ScanResult]:
        """Scan RAG-retrieved documents for embedded injection attacks before injecting into a prompt."""
        opts = opts or ScanContextOptions()
        from concurrent.futures import ThreadPoolExecutor, as_completed

        scan_opts = ScanOptions(session_id=opts.session_id, source="context")
        results: Dict[int, ScanResult] = {}

        with ThreadPoolExecutor(max_workers=opts.concurrency) as executor:
            futures = {executor.submit(self.scan, doc, scan_opts): i for i, doc in enumerate(docs)}
            for future in as_completed(futures):
                idx = futures[future]
                try:
                    results[idx] = future.result()
                except Exception as exc:  # noqa: BLE001
                    results[idx] = ScanResult(allowed=True, action="allow", degraded=True)
                    self._on_error(exc)

        return [results[i] for i in range(len(docs))]

    # ── Tracing ────────────────────────────────────────────────────────────────

    @contextlib.contextmanager
    def trace(self, name: str) -> Generator[None, None, None]:
        """Context manager that records an arbitrary step as a system-type span."""
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed_ms = int((time.monotonic() - start) * 1000)
            self._enqueue(TelemetryEvent(
                type="system",
                tool_name=name,
                latency_ms=elapsed_ms,
            ))

    # ── wrap_fetch ─────────────────────────────────────────────────────────────

    def wrap_fetch(self, fn: F) -> F:
        """
        Wrap any callable that makes an HTTP request.
        Records latency and errors. The wrapped callable has the same signature.
        """
        import functools

        @functools.wraps(fn)  # type: ignore[misc]
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            start = time.monotonic()
            try:
                result = fn(*args, **kwargs)
                elapsed_ms = int((time.monotonic() - start) * 1000)
                self._enqueue(TelemetryEvent(type="tool_call", tool_name=fn.__name__, latency_ms=elapsed_ms))
                return result
            except Exception as exc:
                elapsed_ms = int((time.monotonic() - start) * 1000)
                self._enqueue(TelemetryEvent(type="error", tool_name=fn.__name__, error_message=str(exc), latency_ms=elapsed_ms))
                raise

        return wrapper  # type: ignore[return-value]

    # ── Instrumentation ────────────────────────────────────────────────────────

    def wrap_openai(self, client: Any) -> Any:
        from .instrument._openai import wrap_openai
        return wrap_openai(self, client)

    def wrap_anthropic(self, client: Any) -> Any:
        from .instrument._anthropic import wrap_anthropic
        return wrap_anthropic(self, client)

    # ── Flush / shutdown ───────────────────────────────────────────────────────

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def shutdown(self) -> None:
        self._shutdown.set()
        self.flush()


# ── Helpers ────────────────────────────────────────────────────────────────────

_ACTION_SEVERITY: Dict[str, int] = {
    "allow": 0,
    "log": 1,
    "warn": 2,
    "redact": 3,
    "quarantine": 4,
    "block": 5,
}


def _severity(action: str) -> int:
    return _ACTION_SEVERITY.get(action, 0)
