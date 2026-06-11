# Changelog

## 0.1.0

### Added

- Initial release: Python SDK for Canary AI Security.
- **`Canary`** class — main client with background batch flushing, redaction, firewall, and cost auto-computation.
- **`track_prompt()`**, **`track_response()`**, **`track_tool_call()`**, **`track_error()`** — telemetry event tracking.
- **`scan(prompt)`** — local + remote prompt firewall returning a `ScanResult`.
- **`guard(prompt)`** — raises `CanaryBlockedError` on blocked prompts.
- **`scan_response(text)`** — output-side guardrails: secret/PII regex + remote LLM-as-judge.
- **`plant_token()`** — synthetic canary token generation; auto-detected by `scan_response`.
- **`scan_context(docs)`** — parallel RAG document scanning (OWASP LLM04).
- **`trace(name)`** — context manager for recording arbitrary async steps as spans.
- **`wrap_fetch(fn)`** — decorator wrapping any callable with latency + error tracking.
- **`wrap_openai(client)`** — instrument `openai.OpenAI` / `openai.AsyncOpenAI` (sync + streaming + async).
- **`wrap_anthropic(client)`** — instrument `anthropic.Anthropic` / `anthropic.AsyncAnthropic` (sync + streaming + async).
- **19 local threat patterns** — ported from JS SDK: injection, jailbreak, system-prompt extraction, data exfiltration, leet-speak / encoding evasion.
- **Redaction engine** — masks/hashes/removes secrets (OpenAI, AWS, GitHub, Anthropic, Slack, Google, bearer tokens, JWTs, private keys) and optional PII (email, phone, SSN, credit card, IP).
- **Auto cost** — built-in pricing table for OpenAI, Anthropic, Gemini, Bedrock, and Mistral models.
- **Resilient transport** — `urllib`-based HTTP with retry + exponential backoff + jitter + circuit breaker.
- Zero runtime dependencies. Python 3.8+.
