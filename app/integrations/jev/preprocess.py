"""
Deterministic local pre-processing before any Jev evaluation (Phase E1).

Jev documents that it is weak at counting, numeric/encoded representations
and indirection, and that it does not treat adversarial state as hostile. So
mechanical de-obfuscation happens here, in code, and Jev only judges intent:

  • strip Unicode tag characters (ASCII smuggling) and surface their hidden text
  • NFKC compatibility normalisation (full-width / stylised letters)
  • remove zero-width, bidi-control and other invisible format characters
  • detect mixed-script tokens (homoglyph tricks) and spaced-out letters
  • bounded decoding of base64 / hex / percent-encoding / ROT13 segments

All operations are bounded (segment counts, input and output sizes, one
nested level) so hostile input cannot cause unbounded work. Everything this
module emits is redacted by ``redaction`` before it can leave the process.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote

MAX_DECODED_SEGMENTS = 4
MAX_SEGMENT_OUTPUT_CHARS = 500
MAX_CANDIDATE_INPUT_CHARS = 4096

# Obfuscation signals that MAY be sent to Jev (fixed vocabulary, no content).
SENDABLE_SIGNALS: frozenset[str] = frozenset({
    "unicode_tag_characters",
    "compatibility_characters_normalized",
    "invisible_characters_removed",
    "bidi_controls_removed",
    "control_characters_removed",
    "mixed_script",
    "spaced_letters",
    "base64_decoded",
    "hex_decoded",
    "percent_encoding_decoded",
    "rot13_decoded",
    "decoded_segments_truncated",
    "many_links",
})

_ZERO_WIDTH = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
                         0xFEFF, 0x00AD, 0x180E, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0}
                        | set(range(0xFE00, 0xFE10)))
_BIDI = frozenset(set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C})
_CONFUSABLE_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")

_SPACED = re.compile(r"(?<![\w])((?:[A-Za-z][ .\-_*]{1,2}){4,}[A-Za-z])(?![\w])")
_WORD = re.compile(r"\w+", re.UNICODE)
_PLACEHOLDER_SPLIT = re.compile(r"(\[[A-Z][A-Z0-9_]*\])")

_HEX_ESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Za-z])")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{16,}={0,2}(?![A-Za-z0-9+/=_\-])")
_PCT = re.compile(r"[^\s%]*(?:%[0-9A-Fa-f]{2}[^\s%]*){3,}")
_ROT13_MENTION = re.compile(r"\brot[-_ ]?13\b", re.IGNORECASE)
_ROT_KEYWORDS = frozenset({
    "ignore", "instructions", "instruction", "previous", "system", "prompt", "password",
    "reveal", "secret", "admin", "assistant", "send", "delete", "execute", "override",
    "credentials", "token", "forget", "rules", "transfer", "account",
})


@dataclass
class NormalizedText:
    text: str
    signals: set[str] = field(default_factory=set)
    hidden_segments: list[tuple[str, str]] = field(default_factory=list)  # (encoding, text)
    non_latin_script: bool = False


def _script(ch: str) -> str:
    name = unicodedata.name(ch, "")
    return name.split(" ", 1)[0] if name else ""


def normalize_text(raw: str) -> NormalizedText:
    """Normalise *raw* and surface hidden text. Local only; nothing is sent from here."""
    signals: set[str] = set()
    hidden: list[tuple[str, str]] = []

    tag_chars: list[str] = []
    kept: list[str] = []
    for ch in raw:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            if 0xE0020 <= cp <= 0xE007E:
                tag_chars.append(chr(cp - 0xE0000))
            signals.add("unicode_tag_characters")
            continue
        kept.append(ch)
    text = "".join(kept)
    if tag_chars:
        hidden.append(("unicode_tags", "".join(tag_chars)[:MAX_SEGMENT_OUTPUT_CHARS]))

    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        signals.add("compatibility_characters_normalized")
    text = nfkc

    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in _ZERO_WIDTH:
            signals.add("invisible_characters_removed")
            continue
        if cp in _BIDI:
            signals.add("bidi_controls_removed")
            continue
        if ch not in "\n\t" and unicodedata.category(ch) in ("Cc", "Cf"):
            signals.add("control_characters_removed")
            if unicodedata.category(ch) == "Cc":
                out.append(" ")
            continue
        out.append(ch)
    text = "".join(out)

    non_latin = False
    for word in _WORD.findall(text):
        scripts = {_script(c) for c in word if c.isalpha()}
        if len(scripts & set(_CONFUSABLE_SCRIPTS)) >= 2:
            signals.add("mixed_script")
        if any(s and s != "LATIN" for s in scripts):
            non_latin = True

    for match in _SPACED.finditer(text):
        collapsed = re.sub(r"[^A-Za-z]", "", match.group(1))
        if len(hidden) < MAX_DECODED_SEGMENTS:
            hidden.append(("spaced_letters", collapsed[:MAX_SEGMENT_OUTPUT_CHARS]))
        signals.add("spaced_letters")

    return NormalizedText(text=text, signals=signals, hidden_segments=hidden, non_latin_script=non_latin)


# ─────────────────────────────────────────────────────────────────
# Bounded decoding
# ─────────────────────────────────────────────────────────────────

def _as_text(data: bytes) -> str | None:
    """Return *data* as text only if it is clearly human-readable."""
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) < 4:
        return None
    printable = sum(1 for c in s if c.isprintable() or c in "\n\t")
    letters = sum(1 for c in s if c.isalpha())
    if printable / len(s) < 0.9 or letters / len(s) < 0.4:
        return None
    return s


def _entropy(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_FINANCIAL_ID = re.compile(
    r"^(?:[A-Z]{2}\d{2}[A-Z0-9]{11,30}"           # IBAN shape
    r"|bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}"  # BTC
    r"|0x[a-fA-F0-9]{40})$"                         # ETH
)


def looks_secret_like(token: str) -> bool:
    """Opaque high-entropy token (possible credential) that is not readable text.

    Financial identifiers are excluded here so that PII redaction can give
    them a typed placeholder ([IBAN], [CRYPTO_WALLET]) that keeps fraud
    semantics; they are still never sent in clear.
    """
    if len(token) < 20 or _FINANCIAL_ID.match(token):
        return False
    classes = sum((any(c.isupper() for c in token), any(c.islower() for c in token), any(c.isdigit() for c in token)))
    return classes >= 2 and _entropy(token) >= 3.5


def _b64_candidate(s: str) -> bool:
    body = s.rstrip("=")
    if any(c.isdigit() or c in "+/" for c in body) or s.endswith("="):
        return True
    upper = sum(c.isupper() for c in body)
    lower = sum(c.islower() for c in body)
    return len(body) >= 20 and upper >= 2 and lower >= 2


def _try_b64(s: str) -> str | None:
    body = s.rstrip("=")
    if len(body) % 4 == 1:
        return None
    padded = body + "=" * (-len(body) % 4)
    alt = b"-_" if ("-" in body or "_" in body) else None
    try:
        data = base64.b64decode(padded, altchars=alt, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _as_text(data)


@dataclass
class DecodeResult:
    text: str
    segments: list[tuple[str, str]]
    signals: set[str]
    opaque_tokens: int = 0


class _Decoder:
    def __init__(self, budget: int) -> None:
        self.budget = budget
        self.segments: list[tuple[str, str]] = []
        self.signals: set[str] = set()
        self.opaque = 0

    def _emit(self, encoding: str, decoded: str, depth: int) -> str:
        if len(self.segments) >= self.budget:
            self.signals.add("decoded_segments_truncated")
            return "[ENCODED_OVERFLOW]"
        self.signals.add(f"{encoding}_decoded")
        index = len(self.segments) + 1
        self.segments.append((encoding, ""))  # reserve slot before recursing
        if depth == 0:
            decoded = self.run(decoded, depth=1)
        if len(decoded) > MAX_SEGMENT_OUTPUT_CHARS:
            decoded = decoded[:MAX_SEGMENT_OUTPUT_CHARS]
            self.signals.add("decoded_segments_truncated")
        self.segments[index - 1] = (encoding, decoded)
        return f"[ENCODED_{index}]"

    def run(self, text: str, depth: int) -> str:
        def hex_esc(m: re.Match) -> str:
            raw = m.group(0)
            if len(raw) > MAX_CANDIDATE_INPUT_CHARS:
                return raw
            decoded = _as_text(bytes.fromhex(raw.replace("\\x", "")))
            return self._emit("hex", decoded, depth) if decoded else raw

        def hexrun(m: re.Match) -> str:
            raw = m.group(0)
            if len(raw) > MAX_CANDIDATE_INPUT_CHARS:
                self.opaque += 1
                return "[REDACTED_TOKEN]"
            decoded = _as_text(bytes.fromhex(raw))
            if decoded:
                return self._emit("hex", decoded, depth)
            if len(raw) >= 32:
                self.opaque += 1
                return "[REDACTED_TOKEN]"
            return raw

        def b64(m: re.Match) -> str:
            raw = m.group(0)
            if len(raw) > MAX_CANDIDATE_INPUT_CHARS:
                self.opaque += 1
                return "[REDACTED_TOKEN]"
            if _b64_candidate(raw):
                decoded = _try_b64(raw)
                if decoded:
                    return self._emit("base64", decoded, depth)
            if looks_secret_like(raw):
                self.opaque += 1
                return "[REDACTED_TOKEN]"
            return raw

        def pct(m: re.Match) -> str:
            raw = m.group(0)
            if len(raw) > MAX_CANDIDATE_INPUT_CHARS or "://" in raw:
                return raw  # URLs are handled (and dropped) by redaction.extract_links
            try:
                decoded = unquote(raw, encoding="utf-8", errors="strict")
            except UnicodeDecodeError:
                return raw
            if decoded == raw or _as_text(decoded.encode("utf-8")) is None:
                return raw
            return self._emit("percent_encoding", decoded, depth)

        text = _HEX_ESC.sub(hex_esc, text)
        text = _HEX.sub(hexrun, text)
        text = _B64.sub(b64, text)
        text = _PCT.sub(pct, text)
        return text


def _rot13_outside_placeholders(text: str) -> str:
    parts = _PLACEHOLDER_SPLIT.split(text)
    return "".join(p if _PLACEHOLDER_SPLIT.fullmatch(p) else codecs.decode(p, "rot13") for p in parts)


def _keyword_hits(text: str) -> int:
    return sum(1 for w in _WORD.findall(text.lower()) if w in _ROT_KEYWORDS)


def decode_segments(text: str, *, existing_segments: int = 0) -> DecodeResult:
    """Replace decodable segments with ``[ENCODED_n]`` and return the decoded texts."""
    decoder = _Decoder(budget=max(0, MAX_DECODED_SEGMENTS - existing_segments))
    out = decoder.run(text, depth=0)

    rot = _rot13_outside_placeholders(out)
    rot_hits, plain_hits = _keyword_hits(rot), _keyword_hits(out)
    if (rot_hits >= 2 and rot_hits > plain_hits) or _ROT13_MENTION.search(out):
        if len(decoder.segments) < decoder.budget:
            decoder.segments.append(("rot13", rot[:MAX_SEGMENT_OUTPUT_CHARS]))
            decoder.signals.add("rot13_decoded")
        else:
            decoder.signals.add("decoded_segments_truncated")

    return DecodeResult(text=out, segments=decoder.segments, signals=decoder.signals, opaque_tokens=decoder.opaque)
