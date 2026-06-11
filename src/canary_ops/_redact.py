from __future__ import annotations

import hashlib
import re
from typing import List, Pattern, Tuple

from ._types import RedactionConfig

# ── Secret patterns ────────────────────────────────────────────────────────────

_SECRET_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("openai_key", re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[a-zA-Z0-9\-]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret_key", re.compile(r"(?<![A-Z0-9])[A-Za-z0-9/+=]{40}(?![A-Z0-9])")),
    ("github_token", re.compile(r"\bghp_[a-zA-Z0-9]{36}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[a-zA-Z0-9\-]{10,}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[a-zA-Z0-9\-_=+/]{20,}\b", re.IGNORECASE)),
    (
        "jwt",
        re.compile(
            r"\beyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b"
        ),
    ),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ),
]

# ── PII patterns ───────────────────────────────────────────────────────────────

_PII_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("email", re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")),
    ("phone_us", re.compile(r"\b(?:\+1\s?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}\b")),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    (
        "credit_card",
        re.compile(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|[25][1-7][0-9]{14}|6(?:011|5[0-9]{2})[0-9]{12}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11})\b"
        ),
    ),
    (
        "ip_address",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
    ),
]


def _mask(name: str, value: str) -> str:
    visible = min(4, len(value) // 4)
    return value[:visible] + "***" + f"[{name}]"


def _hash_value(name: str, value: str) -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()[:8]
    return f"[{name}:{digest}]"


def redact(text: str, config: RedactionConfig) -> str:
    active: List[Tuple[str, Pattern[str]]] = []
    if config.secrets:
        active.extend(_SECRET_PATTERNS)
    if config.pii:
        active.extend(_PII_PATTERNS)
    for cp in config.custom_patterns:
        pattern = cp.get("pattern")
        if isinstance(pattern, re.Pattern):
            active.append((cp.get("name", "custom"), pattern))
        elif isinstance(pattern, str):
            active.append((cp.get("name", "custom"), re.compile(pattern)))

    for name, rx in active:
        def replace(m: re.Match[str], _name: str = name) -> str:  # noqa: E731
            if config.mode == "remove":
                return ""
            if config.mode == "hash":
                return _hash_value(_name, m.group(0))
            return _mask(_name, m.group(0))

        text = rx.sub(replace, text)

    return text
