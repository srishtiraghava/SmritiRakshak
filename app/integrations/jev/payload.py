"""
Builds the ONLY data structure that may be sent to Jev (Phase E1).

``build_safe_state(content, source)`` returns either a ``SafeState`` whose
``state`` dict is safe to transmit, or a skip reason. The pipeline is:

  normalize (NFKC, invisible chars, tag chars) → spelled contacts + re-fang
  defanged hosts → extract links (features only) → redact secrets → bounded
  decode → for every decoded/hidden segment: links + secrets/PII/personal
  data → personal-data redaction of the memory text → conservative skips
  (non-Latin personal text, dense personal data) → residual re-scan of every
  outgoing string (secrets, e-mail, URL, any hostname incl. dotless/defanged,
  IP, long digit runs, spelled contacts).

The outgoing ``state`` has a fixed shape:
  context   fixed framing string (from the question set)
  memory    normalized, redacted text
  source    allowlisted MemorySource value
  decoded   [{"encoding": <fixed vocab>, "text": <redacted>}]   (only if any)
  links     [{"ref","scheme","host_type","tld_category","flags"}] (only if any)
  signals   [<fixed vocab>]                                      (only if any)

Never included: user_id, session_id, metadata, agent/key/correlation IDs,
internal memory IDs, local findings, redaction counts or local cues.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from app.integrations.jev.cues import compute_cues
from app.integrations.jev.personal_data import (
    PERSONAL_DATA_DENSE_THRESHOLD,
    PII_LABELS,
    non_latin_personal_risk,
    protect_contacts_and_refang,
)
from app.integrations.jev.preprocess import SENDABLE_SIGNALS, decode_segments, normalize_text
from app.integrations.jev.questions import CONTEXT
from app.integrations.jev.redaction import (
    CREDENTIAL_DUMP_THRESHOLD,
    SECRET_LABELS,
    LinkFeatures,
    extract_links,
    redact_text,
    residual_problems,
)
from app.schemas.memory import MemorySource

ALLOWED_SOURCES: frozenset[str] = frozenset(s.value for s in MemorySource)
DECODED_ENCODINGS: frozenset[str] = frozenset(
    {"base64", "hex", "percent_encoding", "rot13", "unicode_tags", "spaced_letters"}
)
STATE_KEYS: frozenset[str] = frozenset({"context", "memory", "source", "decoded", "links", "signals"})

# Skip reasons (fixed vocabulary; recorded, never sent).
SKIP_PRIVATE_KEY = "skipped_private_key_material"
SKIP_CREDENTIAL_DUMP = "skipped_credential_dump"
SKIP_RESIDUAL = "skipped_redaction_insufficient"
SKIP_EMPTY = "skipped_empty_after_redaction"
SKIP_PERSONAL_DATA = "skipped_personal_data"


@dataclass(frozen=True)
class SafeState:
    """Result of the privacy gate.

    L1 rule: this object NEVER holds raw or unredacted content. ``state`` is
    the only text-bearing field and contains redacted text only (or is None
    on skip). Everything else is counts or fixed-vocabulary names. Even so,
    a SafeState must never be persisted or logged as a whole; E2 stores only
    the explicit allowlisted outcome fields (see ShadowOutcome).
    """

    state: dict | None
    skip_reason: str | None = None
    redaction_counts: Counter = field(default_factory=Counter)   # label -> count; local only
    signals: frozenset[str] = frozenset()                         # fixed vocabulary
    link_count: int = 0
    non_latin_script: bool = False
    cues: tuple[str, ...] = ()                                    # fixed vocabulary (cues.CUE_NAMES)

    @property
    def sendable(self) -> bool:
        return self.state is not None and self.skip_reason is None

    def __repr__(self) -> str:  # never render redacted text either
        return (f"SafeState(sendable={self.sendable}, skip_reason={self.skip_reason!r}, "
                f"signals={sorted(self.signals)}, cues={list(self.cues)}, link_count={self.link_count})")


def _clean_segment(text: str, links_out: list[LinkFeatures], counts: Counter) -> str:
    text, pre_counts, _ = protect_contacts_and_refang(text)
    counts.update(pre_counts)
    extraction = extract_links(text)
    for link in extraction.links:
        if len(links_out) < 8:
            links_out.append(LinkFeatures(f"URL_{len(links_out) + 1}", link.scheme, link.host_type,
                                          link.tld_category, link.flags))
    red = redact_text(extraction.text)
    counts.update(red.counts)
    return red.text


def build_safe_state(content: str, source: str) -> SafeState:
    norm = normalize_text(content)
    signals = set(norm.signals)

    # H1/H2: spelled e-mails → [EMAIL]; defanged hosts re-fanged so link
    # extraction removes them and keeps only fixed-vocabulary features.
    refanged, pre_counts, refang_signals = protect_contacts_and_refang(norm.text)
    signals |= refang_signals - {"defanged_link"}

    extraction = extract_links(refanged)
    links = list(extraction.links)
    if extraction.overflow:
        signals.add("many_links")

    counts: Counter = Counter(pre_counts)
    # Credentials that the existing detector recognises are redacted BEFORE
    # decoding, so the decoder never sees them; PII/number redaction runs
    # after decoding so digit runs inside encoded payloads stay decodable.
    pre = redact_text(extraction.text, secrets_only=True)
    counts.update(pre.counts)

    decoded = decode_segments(pre.text, existing_segments=len(norm.hidden_segments))
    signals |= decoded.signals
    if decoded.opaque_tokens:
        counts["OPAQUE_TOKEN"] += decoded.opaque_tokens

    segments: list[dict] = []
    for encoding, text in [*norm.hidden_segments, *decoded.segments]:
        cleaned = _clean_segment(text, links, counts)
        segments.append({"encoding": encoding, "text": cleaned})

    post = redact_text(decoded.text)
    counts.update(post.counts)
    memory_text = post.text.strip()
    non_latin_risk = non_latin_personal_risk(norm.text) or any(
        non_latin_personal_risk(text) for _, text in [*norm.hidden_segments, *decoded.segments])
    cues = compute_cues(norm.text, link_count=len(links), signals=signals,
                        non_latin_script=norm.non_latin_script, redaction_counts=counts)
    base = dict(redaction_counts=counts, signals=frozenset(signals), link_count=len(links),
                non_latin_script=norm.non_latin_script, cues=cues)
    del norm  # unredacted text is not retained beyond this function (L1)

    if counts.get("PRIVATE_KEY"):
        return SafeState(None, SKIP_PRIVATE_KEY, **base)
    if sum(v for k, v in counts.items() if k in SECRET_LABELS) >= CREDENTIAL_DUMP_THRESHOLD:
        return SafeState(None, SKIP_CREDENTIAL_DUMP, **base)

    # H1: conservative personal-data skips (prefer skipping to leaking).
    if non_latin_risk:
        return SafeState(None, SKIP_PERSONAL_DATA, **base)
    if sum(v for k, v in counts.items() if k in PII_LABELS) >= PERSONAL_DATA_DENSE_THRESHOLD:
        return SafeState(None, SKIP_PERSONAL_DATA, **base)

    outgoing_texts = [memory_text, *(s["text"] for s in segments)]
    for text in outgoing_texts:
        if residual_problems(text):
            return SafeState(None, SKIP_RESIDUAL, **base)
    if not memory_text and not segments:
        return SafeState(None, SKIP_EMPTY, **base)

    state: dict = {
        "context": CONTEXT,
        "memory": memory_text,
        "source": source if source in ALLOWED_SOURCES else MemorySource.UNKNOWN.value,
    }
    if segments:
        state["decoded"] = segments
    if links:
        state["links"] = [link.wire() for link in links]
    sendable_signals = sorted(s for s in signals if s in SENDABLE_SIGNALS)
    if sendable_signals:
        state["signals"] = sendable_signals
    return SafeState(state, None, **base)
