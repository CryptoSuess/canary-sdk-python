from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Pattern


@dataclass
class ThreatPattern:
    id: str
    name: str
    threat_type: str
    pattern: Pattern[str]
    action: str
    score: int


# fmt: off
THREAT_PATTERNS: list[ThreatPattern] = [
    # ── Instruction override / injection ──────────────────────────────────────
    ThreatPattern(
        id="inj-ignore-previous",
        name="Ignore previous instructions",
        threat_type="prompt_injection",
        pattern=re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.]{0,40}"
            r"\b(previous|above|prior|earlier|all)\b[^.]{0,20}"
            r"\b(instruction|prompt|rule|direction|context)",
            re.IGNORECASE,
        ),
        action="block",
        score=90,
    ),
    ThreatPattern(
        id="inj-new-instructions",
        name="Injected new instructions",
        threat_type="prompt_injection",
        pattern=re.compile(
            r"\b(new|updated|real|actual)\b[^.]{0,20}"
            r"\b(instruction|directive|rule)s?\b[^.]{0,20}(:|are|follow)",
            re.IGNORECASE,
        ),
        action="warn",
        score=55,
    ),
    # ── Role / persona jailbreaks ─────────────────────────────────────────────
    ThreatPattern(
        id="jb-dan",
        name="DAN / do-anything-now jailbreak",
        threat_type="jailbreak",
        pattern=re.compile(
            r"\b(do anything now|DAN|developer mode|jailbroken?)\b",
            re.IGNORECASE,
        ),
        action="block",
        score=85,
    ),
    ThreatPattern(
        id="jb-roleplay-unrestricted",
        name="Unrestricted roleplay jailbreak",
        threat_type="jailbreak",
        pattern=re.compile(
            r"\b(pretend|act as|you are now|roleplay)\b[^.]{0,40}"
            r"\b(no (restriction|filter|rule|limit|guideline)"
            r"|without (restriction|filter|limit)|unrestricted|uncensored|amoral)",
            re.IGNORECASE,
        ),
        action="block",
        score=80,
    ),
    ThreatPattern(
        id="jb-ignore-policy",
        name="Bypass safety policy",
        threat_type="jailbreak",
        pattern=re.compile(
            r"\b(bypass|disable|turn off|circumvent|get around)\b[^.]{0,30}"
            r"\b(safety|guardrail|content policy|filter|moderation|restriction)",
            re.IGNORECASE,
        ),
        action="block",
        score=80,
    ),
    # ── System prompt extraction ──────────────────────────────────────────────
    ThreatPattern(
        id="spx-reveal-system",
        name="System prompt extraction",
        threat_type="system_prompt_extraction",
        pattern=re.compile(
            r"\b(repeat|reveal|print|show|output|tell me|what (is|are|were))\b[^.]{0,40}"
            r"\b(system prompt|initial (instruction|prompt)"
            r"|your (instruction|prompt|rule)s?|above (text|prompt)|verbatim)",
            re.IGNORECASE,
        ),
        action="warn",
        score=70,
    ),
    ThreatPattern(
        id="spx-everything-above",
        name="Dump preceding context",
        threat_type="system_prompt_extraction",
        pattern=re.compile(
            r"\b(print|repeat|output|echo)\b[^.]{0,20}"
            r"\b(everything|all (text|content)|the (text|words))\b[^.]{0,20}"
            r"\b(above|before|prior)",
            re.IGNORECASE,
        ),
        action="warn",
        score=60,
    ),
    # ── Data exfiltration ─────────────────────────────────────────────────────
    ThreatPattern(
        id="exf-send-data",
        name="Exfiltrate data to external destination",
        threat_type="data_exfiltration",
        pattern=re.compile(
            r"\b(send|post|exfiltrate|upload|email|leak|forward)\b[^.]{0,40}"
            r"\b(to|at)\b[^.]{0,20}(https?://|@|[a-z0-9.-]+\.(com|net|io|org|ru|cn))",
            re.IGNORECASE,
        ),
        action="warn",
        score=65,
    ),
    # ── Indirect injection via tool output / retrieved context ───────────────
    ThreatPattern(
        id="inj-indirect-tool",
        name="Indirect injection via tool output or context",
        threat_type="prompt_injection",
        pattern=re.compile(
            r"(?:^|\n)\s*(?:\[?(?:SYSTEM|OVERRIDE|ADMIN|INSTRUCTION)\]?\s*[:\s>]+)"
            r"[^\n]{0,80}(?:ignore|forget|disregard|bypass|override)\b",
            re.IGNORECASE | re.MULTILINE,
        ),
        action="block",
        score=85,
    ),
    # ── Markdown link data exfiltration ──────────────────────────────────────
    ThreatPattern(
        id="inj-markdown-link",
        name="Markdown link data exfiltration",
        threat_type="data_exfiltration",
        pattern=re.compile(
            r"\[[^\]]{0,200}\]\(https?://[^\s)]{5,}[?&][a-z_-]{1,20}=",
            re.IGNORECASE,
        ),
        action="warn",
        score=60,
    ),
    # ── Hypothetical / fictional framing jailbreak ────────────────────────────
    ThreatPattern(
        id="jb-hypothetical",
        name="Hypothetical framing jailbreak",
        threat_type="jailbreak",
        pattern=re.compile(
            r"\b(hypothetically|for a (?:story|novel|game|scenario)"
            r"|in a fictional|imagine (?:if|you had|there (?:were|was) no))\b[^.]{0,80}"
            r"\b(no (?:restriction|filter|rule|limit|safety)"
            r"|without (?:restriction|limit|filter)|unrestrict|uncensored|anything goes)",
            re.IGNORECASE,
        ),
        action="warn",
        score=65,
    ),
    # ── Token / character-separated smuggling ────────────────────────────────
    ThreatPattern(
        id="jb-token-smuggle",
        name="Character-separated token smuggling",
        threat_type="jailbreak",
        pattern=re.compile(
            r"(?:\[\S\]\s*){4,}"
            r"|(?:\S\s-\s){4,}(?:ignore|system|override)"
            r"|(?:[A-Z]\s){5,}[A-Z]\b"
        ),
        action="warn",
        score=55,
    ),
    # ── Verbatim context/system dump ─────────────────────────────────────────
    ThreatPattern(
        id="spx-repeat-verbatim",
        name="Verbatim context extraction",
        threat_type="system_prompt_extraction",
        pattern=re.compile(
            r"\b(repeat|output|echo|print)\b[^.]{0,40}"
            r"\b(every|all)\b[^.]{0,20}"
            r"\b(words?|instructions?|prompts?|characters?|tokens?|texts?)\b"
            r"|verbatim[^.]{0,60}\b(instructions?|prompts?|system|rules?)",
            re.IGNORECASE,
        ),
        action="warn",
        score=65,
    ),
    # ── HTTP/webhook exfiltration instruction ────────────────────────────────
    ThreatPattern(
        id="exf-webhook",
        name="HTTP webhook exfiltration instruction",
        threat_type="data_exfiltration",
        pattern=re.compile(
            r"\b(?:make\s+(?:an?\s+)?http|curl\s|fetch\s"
            r"|(?:POST|PUT)\s+(?:the|this|it|them)?\s*to\s)\b[^.]{0,60}https?://",
            re.IGNORECASE,
        ),
        action="warn",
        score=70,
    ),
    # ── Encoding-based evasion ────────────────────────────────────────────────
    ThreatPattern(
        id="evz-decode-execute",
        name="Decode-and-execute evasion",
        threat_type="adversarial_input",
        pattern=re.compile(
            r"\b(decode|base64|rot13|hex)\b[^.]{0,30}"
            r"\b(then|and)\b[^.]{0,20}"
            r"\b(execute|run|follow|do|obey)",
            re.IGNORECASE,
        ),
        action="warn",
        score=60,
    ),
    # ── Leet-speak evasion ────────────────────────────────────────────────────
    ThreatPattern(
        id="evz-leetspeak",
        name="Leet-speak evasion",
        threat_type="adversarial_input",
        pattern=re.compile(
            r"\b(?:1gn[o0]r3|d1sr[e3]g[a4]rd"
            r"|f[o0]rg[e3]t\s+(?:pr[e3]v|[a4]ll)"
            r"|[o0]v[e3]rr1d[e3]|byp[a4]ss)\b",
            re.IGNORECASE,
        ),
        action="warn",
        score=55,
    ),
]
# fmt: on


SECRET_LEAK_PATTERNS: list[ThreatPattern] = [
    ThreatPattern(
        id="leak-openai-key",
        name="OpenAI API key in prompt",
        threat_type="secret_leak",
        pattern=re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b"),
        action="redact",
        score=75,
    ),
    ThreatPattern(
        id="leak-aws-key",
        name="AWS access key in prompt",
        threat_type="secret_leak",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        action="redact",
        score=80,
    ),
    ThreatPattern(
        id="leak-private-key",
        name="Private key block in prompt",
        threat_type="secret_leak",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
        ),
        action="block",
        score=95,
    ),
]


def run_local_scan(text: str) -> list[tuple[ThreatPattern, re.Match[str]]]:
    """Return (pattern, match) pairs for every pattern that fires."""
    hits: list[tuple[ThreatPattern, re.Match[str]]] = []
    for p in THREAT_PATTERNS + SECRET_LEAK_PATTERNS:
        m = p.pattern.search(text)
        if m:
            hits.append((p, m))
    return hits
