from __future__ import annotations

from typing import Dict, Optional, Tuple

# (input_per_1M_tokens, output_per_1M_tokens) in USD
_TABLE: Dict[str, Tuple[float, float]] = {
    # OpenAI
    "gpt-4o": (2.5, 10.0),
    "gpt-4o-mini": (0.15, 0.6),
    "gpt-4-turbo": (10.0, 30.0),
    "gpt-4": (30.0, 60.0),
    "gpt-3.5-turbo": (0.5, 1.5),
    "o1": (15.0, 60.0),
    "o1-mini": (3.0, 12.0),
    # Anthropic
    "claude-opus-4": (15.0, 75.0),
    "claude-sonnet-4": (3.0, 15.0),
    "claude-haiku-4": (0.8, 4.0),
    "claude-3-5-sonnet": (3.0, 15.0),
    "claude-3-5-haiku": (0.8, 4.0),
    "claude-3-opus": (15.0, 75.0),
    "claude-3-sonnet": (3.0, 15.0),
    "claude-3-haiku": (0.25, 1.25),
    # Gemini
    "gemini-2.5-pro": (1.25, 10.0),
    "gemini-2.0-flash": (0.1, 0.4),
    "gemini-1.5-pro": (3.5, 10.5),
    "gemini-1.5-flash": (0.075, 0.3),
    # Bedrock (Amazon Titan)
    "titan-text-premier": (0.8, 2.4),
    "titan-text-lite": (0.15, 0.2),
    # Bedrock (Meta Llama 3)
    "llama3-70b": (2.65, 3.5),
    "llama3-8b": (0.3, 0.6),
    # Mistral
    "mistral-large": (8.0, 24.0),
    "mistral-small": (2.0, 6.0),
    "mistral-7b": (0.25, 0.25),
}


def compute_cost(model: str, tokens_in: int, tokens_out: int) -> Optional[float]:
    """Return cost in USD or None if model not in table."""
    model_lower = model.lower()
    # Sort by key length descending so longer (more specific) keys match first.
    for key, (in_rate, out_rate) in sorted(_TABLE.items(), key=lambda kv: -len(kv[0])):
        if key in model_lower:
            return (tokens_in * in_rate + tokens_out * out_rate) / 1_000_000
    return None
