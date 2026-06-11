"""Tests for the redaction engine."""
import pytest
from canary_ops._redact import redact
from canary_ops._types import RedactionConfig


class TestSecretRedaction:
    def _cfg(self, **kwargs):
        return RedactionConfig(secrets=True, pii=False, **kwargs)

    def test_masks_openai_key(self):
        text = "Key is sk-abcdefghijklmnopqrstuvwxyz12345 here"
        result = redact(text, self._cfg())
        assert "sk-abcdefghijklmnopqrstuvwxyz12345" not in result
        assert "[openai_key]" in result

    def test_masks_aws_key(self):
        text = "Access: AKIAIOSFODNN7EXAMPLE"
        result = redact(text, self._cfg())
        assert "AKIAIOSFODNN7EXAMPLE" not in result

    def test_remove_mode(self):
        text = "Key sk-abcdefghijklmnopqrstuvwxyz12345 end"
        result = redact(text, self._cfg(mode="remove"))
        assert "sk-" not in result
        assert "Key" in result
        assert "end" in result

    def test_hash_mode(self):
        text = "Key is sk-abcdefghijklmnopqrstuvwxyz12345"
        result = redact(text, self._cfg(mode="hash"))
        assert "sk-abcdefghijklmnopqrstuvwxyz12345" not in result
        assert "openai_key:" in result

    def test_no_redaction_when_disabled(self):
        text = "Key is sk-abcdefghijklmnopqrstuvwxyz12345"
        result = redact(text, RedactionConfig(secrets=False, pii=False))
        assert "sk-abcdefghijklmnopqrstuvwxyz12345" in result


class TestPiiRedaction:
    def _cfg(self, **kwargs):
        return RedactionConfig(secrets=False, pii=True, **kwargs)

    def test_masks_email(self):
        text = "Contact me at user@example.com for details"
        result = redact(text, self._cfg())
        assert "user@example.com" not in result
        assert "[email]" in result

    def test_masks_ssn(self):
        text = "SSN: 123-45-6789"
        result = redact(text, self._cfg())
        assert "123-45-6789" not in result

    def test_no_pii_when_disabled(self):
        text = "Contact me at user@example.com"
        result = redact(text, RedactionConfig(secrets=False, pii=False))
        assert "user@example.com" in result


class TestCustomPatterns:
    def test_custom_regex_pattern(self):
        import re
        cfg = RedactionConfig(
            secrets=False,
            pii=False,
            custom_patterns=[{"name": "employee_id", "pattern": re.compile(r"\bEMP-\d{6}\b")}],
        )
        text = "Employee EMP-123456 filed a report"
        result = redact(text, cfg)
        assert "EMP-123456" not in result
        assert "[employee_id]" in result
