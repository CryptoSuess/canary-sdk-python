"""Tests for the pricing table."""
import pytest
from canary_ops._pricing import compute_cost


class TestComputeCost:
    def test_gpt4o(self):
        cost = compute_cost("gpt-4o", 1_000_000, 1_000_000)
        # in: 2.5/M + out: 10/M = 12.5
        assert abs(cost - 12.5) < 1e-9

    def test_gpt4o_mini(self):
        cost = compute_cost("gpt-4o-mini", 1_000_000, 0)
        assert abs(cost - 0.15) < 1e-9

    def test_claude_sonnet(self):
        cost = compute_cost("claude-3-5-sonnet-20241022", 500_000, 500_000)
        # 3.0/M + 15.0/M = 18/M → 500k of each = 0.5 * (3.0 + 15.0) = 9.0
        assert abs(cost - 9.0) < 1e-9

    def test_gemini_flash(self):
        cost = compute_cost("gemini-2.0-flash", 1_000_000, 1_000_000)
        # 0.1/M in + 0.4/M out = 0.5
        assert abs(cost - 0.5) < 1e-9

    def test_unknown_model_returns_none(self):
        assert compute_cost("unknown-model-xyz", 1000, 1000) is None

    def test_case_insensitive_match(self):
        cost = compute_cost("GPT-4O", 1_000_000, 0)
        assert cost is not None
        assert abs(cost - 2.5) < 1e-9
