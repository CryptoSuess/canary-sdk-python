"""
canary-ops-sdk — The Operating System for AI Security.

Quick start::

    from canary_ops import Canary

    canary = Canary(api_key="sk-canary-...", agent_id="my-agent")
    canary.track_prompt("Hello, world!")
    canary.flush()
"""
from ._client import (
    Canary,
    CanaryApiError,
    CanaryBlockedError,
    CanaryNotInitializedError,
)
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
    TokenType,
)
from .instrument import wrap_anthropic, wrap_openai

__version__ = "0.1.0"

__all__ = [
    # Main client
    "Canary",
    # Errors
    "CanaryNotInitializedError",
    "CanaryBlockedError",
    "CanaryApiError",
    # Types
    "CanaryConfig",
    "TelemetryEvent",
    "ScanResult",
    "ScanOptions",
    "ScanResponseOptions",
    "PlantTokenOptions",
    "ScanContextOptions",
    "CanaryToken",
    "TokenType",
    "DetectedThreat",
    "FirewallAction",
    "RedactionConfig",
    "GuardConfig",
    "RetryConfig",
    # Standalone instrumentors
    "wrap_openai",
    "wrap_anthropic",
    # Version
    "__version__",
]
