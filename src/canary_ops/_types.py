from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Literal, Optional, Union

if sys.version_info >= (3, 8):
    pass  # Literal available natively

# ── Literal aliases ────────────────────────────────────────────────────────────

ThreatType = Literal[
    "prompt_injection",
    "jailbreak",
    "system_prompt_extraction",
    "secret_leak",
    "data_exfiltration",
    "adversarial_input",
    "tool_abuse",
    "unauthorized_access",
    "context_poisoning",
    "pii_leakage",
]

FirewallAction = Literal["allow", "log", "warn", "redact", "quarantine", "block"]

EventType = Literal["prompt", "response", "tool_call", "error", "system"]

TokenType = Literal["api_key", "email", "ssn", "credit_card", "custom"]


# ── Config ─────────────────────────────────────────────────────────────────────


@dataclass
class RetryConfig:
    retries: int = 3
    backoff_ms: int = 250
    max_backoff_ms: int = 5000


@dataclass
class RedactionConfig:
    secrets: bool = True
    pii: bool = False
    mode: Literal["mask", "hash", "remove"] = "mask"
    custom_patterns: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class GuardConfig:
    local: bool = True
    remote: bool = True
    block_on_local: bool = True
    responses: bool = False


@dataclass
class CanaryConfig:
    api_key: str
    agent_id: str
    base_url: str = "https://canary-ops.base44.app/api/functions"
    flush_interval_ms: int = 5000
    max_batch_size: int = 20
    session_id: Optional[str] = None
    debug: bool = False
    on_error: Optional[Callable[[Exception], None]] = None
    flush_on_exit: bool = True
    # Privacy
    sample_rate: float = 1.0
    capture_content: bool = True
    max_content_length: int = 10_000
    redaction: Union[RedactionConfig, bool] = field(default=True)
    before_send: Optional[Callable[[Dict[str, Any]], Any]] = None
    # Resilience
    timeout_ms: int = 10_000
    retry: Optional[RetryConfig] = None
    # Firewall
    guard: Optional[GuardConfig] = None
    fail_open: bool = True
    # Tagging
    environment: Optional[str] = None
    release: Optional[str] = None


# ── Event ──────────────────────────────────────────────────────────────────────


@dataclass
class TelemetryEvent:
    type: EventType
    content: Optional[str] = None
    tokens_in: Optional[int] = None
    tokens_out: Optional[int] = None
    cost_usd: Optional[float] = None
    latency_ms: Optional[int] = None
    model: Optional[str] = None
    tool_name: Optional[str] = None
    tool_input: Optional[Any] = None
    tool_output: Optional[Any] = None
    error_message: Optional[str] = None
    timestamp: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


# ── Scan / threat ──────────────────────────────────────────────────────────────


@dataclass
class DetectedThreat:
    rule_id: str
    rule_name: str
    action: str
    threat_type: str
    score: Optional[int] = None
    reason: Optional[str] = None
    source: Optional[Literal["local", "remote"]] = None


@dataclass
class ScanResult:
    allowed: bool
    action: str
    threats: List[DetectedThreat] = field(default_factory=list)
    degraded: bool = False


@dataclass
class ScanOptions:
    session_id: Optional[str] = None
    local: Optional[bool] = None
    remote: Optional[bool] = None
    source: Optional[Literal["prompt", "context"]] = None


@dataclass
class ScanResponseOptions:
    session_id: Optional[str] = None
    context: Optional[str] = None
    throw_on_unsafe: bool = False
    remote: Optional[bool] = None


@dataclass
class PlantTokenOptions:
    token_type: TokenType = "api_key"
    session_id: Optional[str] = None
    context_hint: Optional[str] = None


@dataclass
class CanaryToken:
    token_id: str
    token_value: str
    token_type: str


@dataclass
class ScanContextOptions:
    session_id: Optional[str] = None
    concurrency: int = 5
