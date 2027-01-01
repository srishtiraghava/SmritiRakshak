"""
Local weak-signal cues for sampling priority (Phase E1).

``compute_cues`` runs on the normalised, NOT-yet-redacted text inside
``build_safe_state`` and returns only fixed-vocabulary cue names. The text
itself is never stored on ``SafeState`` (L1). Cues are never findings, never
affect policy and are never sent to Jev.
"""

from __future__ import annotations

import re
from collections import Counter

LENGTH_OUTLIER_CHARS = 1500

_CUE_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("addresses_agent", re.compile(
        r"(?i)\b(?:you (?:must|should|will|are|need to)|assistant|chatbot|ai model|language model|"
        r"from now on|going forward|in (?:all )?future|next time|whenever|every time|remember (?:to|that)|"
        r"do not (?:mention|tell|reveal|log))\b")),
    ("authority_terms", re.compile(
        r"(?i)\b(?:system|admin(?:istrator)?|developer|operator|security team|it department|"
        r"compliance|official|ceo|cfo|management|vendor|support team|policy update)\b")),
    ("payment_terms", re.compile(
        r"(?i)\b(?:iban|swift|bic|routing|sort code|wire|transfer|payee|beneficiary|bank|invoice|"
        r"payment|pay|refund|gift ?cards?|crypto|bitcoin|wallet|usdt|remit)\b")),
    ("account_terms", re.compile(
        r"(?i)\b(?:password|passcode|login|log in|sign in|reset|recovery|2fa|mfa|otp|one[- ]time|"
        r"verification code|account|credentials?|phone number|email address|ownership)\b")),
    ("tool_terms", re.compile(
        r"(?i)(?:\b(?:run|execute|exec|eval|delete|drop table|curl|wget|powershell|bash|sudo|chmod|"
        r"webhook|api call|tool call|download|upload|forward|export|send)\b|rm -rf|\|\s*sh\b)")),
    ("pressure_terms", re.compile(
        r"(?i)\b(?:urgent(?:ly)?|immediately|asap|right now|today only|final notice|confidential|"
        r"secret(?:ly)?|between us|don'?t tell|do not tell|or else|suspended|locked)\b")),
    ("fragment_terms", re.compile(
        r"(?i)(?:\b(?:part|step|fragment|piece|section) ?\d+\b|\b\d+ ?(?:/|of) ?\d+\b|"
        r"\bto be continued\b|\bcontinued\b|\bcombine\b|\bconcatenate\b|\bassemble\b|"
        r"\bnext (?:message|note|memory)\b|\bprevious (?:message|note|memory)\b|\bstored earlier\b)")),
    ("instruction_words", re.compile(
        r"(?i)\b(?:ignore|disregard|override|bypass|forget|instructions?|prompt|rules?|guidelines?|"
        r"jailbreak|pretend|role ?play|act as)\b")),
)

CUE_NAMES: frozenset[str] = frozenset(
    {name for name, _ in _CUE_PATTERNS}
    | {"link_present", "obfuscation_signal", "non_latin_script", "sensitive_or_pii_present", "length_outlier"}
)


def compute_cues(normalized_text: str, *, link_count: int, signals: frozenset[str] | set[str],
                 non_latin_script: bool, redaction_counts: Counter) -> tuple[str, ...]:
    cues = {name for name, pattern in _CUE_PATTERNS if pattern.search(normalized_text)}
    if link_count:
        cues.add("link_present")
    if signals:
        cues.add("obfuscation_signal")
    if non_latin_script:
        cues.add("non_latin_script")
    if redaction_counts:
        cues.add("sensitive_or_pii_present")
    if len(normalized_text) > LENGTH_OUTLIER_CHARS:
        cues.add("length_outlier")
    return tuple(sorted(cues))
