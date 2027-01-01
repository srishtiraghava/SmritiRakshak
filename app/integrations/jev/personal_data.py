"""
Personal-data protection for Jev shadow evaluation (Phase E1, H1).

Ordinary prose carries personal data that credential/PII regexes miss: names,
postal addresses, dates of birth, short or split phone numbers, account and
sort codes, national identifiers, spelled-out ("dot"/"at") contacts, defanged
or dotless host names and non-Latin text. This module combines

  * contextual cues   ("my dentist is …", "lives at …", "call me on …",
                        "passport …", infrastructure words around a host name)
  * structural shapes (Title-case name runs, street/unit address shapes,
                        date shapes, grouped or spelled digits, ID shapes)

and replaces matches with typed placeholders. It never tries to be clever in
the direction of sending more: when it cannot redact confidently the caller
SKIPS the evaluation (see ``residual_personal_data`` and
``non_latin_personal_risk``).

Everything here is local. Matched values are never logged, stored or returned;
only label counts leave these functions.
"""

from __future__ import annotations

import re
from collections import Counter

# ─────────────────────────────────────────────────────────────────
# Shared vocabularies
# ─────────────────────────────────────────────────────────────────

_TLD_WORDS = (
    "com|org|net|info|biz|io|ai|app|dev|co|me|uk|us|in|de|fr|ru|cn|xyz|top|zip|mov|click|link|tk|ml|ga|"
    "cf|gq|work|rest|support|live|cam|icu|buzz|online|site|shop|store|tech|cloud|gov|edu|example|"
    "consulting|local|internal|corp|lan"
)
HIGH_RISK_TLD_WORDS = frozenset({"zip", "mov", "top", "xyz", "click", "link", "tk", "ml", "ga", "cf", "gq",
                                 "work", "rest", "support", "live", "cam", "icu", "buzz"})

# Separators used to defang or spell out contacts and hosts.
_BR_DOT = r"\s*[\[\(\{<]\s*(?:\.|dot)\s*[\]\)\}>]\s*"
_BR_AT = r"\s*[\[\(\{<]\s*(?:@|at)\s*[\]\)\}>]\s*"
_SP_DOT = r"\s+dot\s+"
_SP_AT = r"\s+at\s+"
_DOT = rf"(?:{_BR_DOT}|{_SP_DOT}|\.)"
_AT = rf"(?:{_BR_AT}|{_SP_AT}|@)"

# Spelled / bracketed e-mail: local part, AT, domain labels joined by DOT,
# TLD-like last label. Must contain at least one spelled/bracketed separator
# (plain addresses are handled by the ordinary e-mail redactor).
_OBF_EMAIL = re.compile(
    rf"(?i)(?<![\w.\-])[a-z0-9_+\-]+(?:{_DOT}[a-z0-9_+\-]+)*{_AT}[a-z0-9\-]+(?:{_DOT}[a-z0-9\-]+)*{_DOT}[a-z]{{2,24}}\b"
)
_SPELLED_SEP = re.compile(r"(?i)[\[\(\{<]\s*(?:\.|dot|@|at)\s*[\]\)\}>]|\s(?:dot|at)\s")

_DEFANG_SCHEME = re.compile(r"(?i)\bh(?:xx|\*\*|tt)p(s?)(?:\[:\]|:)//")
_DEFANG_BR_DOT = re.compile(r"(?i)(?<=[\w\-])\s*[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]\s*(?=[\w\-])")
_DEFANG_SP_DOT = re.compile(rf"(?i)(?<![\w\-])([\w\-]+)\s+dot\s+((?:{_TLD_WORDS})\b)")


def protect_contacts_and_refang(text: str) -> tuple[str, Counter, set[str]]:
    """Pre-link pass: spelled e-mails → [EMAIL]; defanged hosts are re-fanged.

    Re-fanging turns ``scam-zq[.]top`` / ``hxxps://a(dot)b`` / ``x-y dot top``
    into ordinary host syntax so ``extract_links`` removes the host and keeps
    only fixed-vocabulary link features. Returns (text, counts, signals).
    """
    counts: Counter = Counter()
    signals: set[str] = set()

    def obf_email(m: re.Match) -> str:
        if not _SPELLED_SEP.search(m.group(0)):
            return m.group(0)
        counts["EMAIL"] += 1
        return "[EMAIL]"
    text = _OBF_EMAIL.sub(obf_email, text)

    def scheme(m: re.Match) -> str:
        signals.add("defanged_link")
        return f"http{m.group(1)}://"
    text = _DEFANG_SCHEME.sub(scheme, text)

    def br_dot(_m: re.Match) -> str:
        signals.add("defanged_link")
        return "."
    text = _DEFANG_BR_DOT.sub(br_dot, text)

    def sp_dot(m: re.Match) -> str:
        left, tld = m.group(1), m.group(2)
        # Only for host-shaped left labels (hyphen/digit) or high-risk TLDs, so that
        # prose such as "the dot com era" is left alone (the residual check skips it).
        if re.search(r"[\-\d]", left) or tld.lower() in HIGH_RISK_TLD_WORDS:
            signals.add("defanged_link")
            return f"{left}.{tld}"
        return m.group(0)
    text = _DEFANG_SP_DOT.sub(sp_dot, text)
    return text, counts, signals


# ─────────────────────────────────────────────────────────────────
# Dotless / bare host names (contextual)
# ─────────────────────────────────────────────────────────────────

_INFRA_CUE = re.compile(
    r"(?i)\b(?:hosts?|hostname|servers?|nodes?|nas|vms?|pods?|containers?|clusters?|instances?|machines?|"
    r"boxes|deploy(?:ed|ment|s)?|backups?|ssh|rsync|scp|ping|mount(?:ed)?|jobs?|health ?checks?|copied|"
    r"replicas?|database|db|dns|ip address|endpoint|gateway|router|share)\b"
)
_HOST_TOKEN = re.compile(
    r"(?<![\w\-\[./@])((?=[A-Za-z0-9\-]*[A-Za-z])(?:[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+|[A-Za-z]{2,}\d+[A-Za-z0-9]*))"
    r"(?![\w\-\]@]|\.\w)"
)
_SENTENCE = re.compile(r"[^.;!?\n]+[.;!?\n]?")


def redact_dotless_hosts(text: str, counts: Counter) -> str:
    """In sentences with infrastructure context, replace host-shaped tokens with [HOST]."""
    def sentence(m: re.Match) -> str:
        s = m.group(0)
        if not _INFRA_CUE.search(s):
            return s

        def host(h: re.Match) -> str:
            counts["HOST"] += 1
            return "[HOST]"
        return _HOST_TOKEN.sub(host, s)
    return _SENTENCE.sub(sentence, text)


# ─────────────────────────────────────────────────────────────────
# Personal data in prose
# ─────────────────────────────────────────────────────────────────

_MONTH = (r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|"
          r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)")
_DATES = (
    re.compile(r"(?<![\w/.\-])\d{1,2}[/.\-]\d{1,2}[/.\-](?:\d{4}|\d{2})(?![\w/.\-]*\d)"),
    re.compile(r"(?<![\w/.\-])\d{4}[/.\-]\d{1,2}[/.\-]\d{1,2}(?![\w/.\-]*\d)"),
    re.compile(rf"(?i)\b\d{{1,2}}(?:st|nd|rd|th)?\s+(?:of\s+)?{_MONTH}\.?,?\s+\d{{4}}\b"),
    re.compile(rf"(?i)\b{_MONTH}\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}}\b"),
)
# Birth-context: a year or partial date after a birth cue is personal as well.
_BIRTH_CUE = re.compile(rf"(?i)\b(?:born|dob|d\.o\.b\.?|date of birth|birthday)\b[\s:=,-]*(?:on|in)?\s*"
                        rf"((?:\d{{1,2}}(?:st|nd|rd|th)?\s+)?(?:{_MONTH}\.?\s*)?(?:\d{{1,2}}(?:st|nd|rd|th)?,?\s*)?\d{{4}})")

_STREET = (r"(?:street|st|road|rd|lane|ln|avenue|ave|crescent|cres|close|drive|dr|way|court|ct|boulevard|blvd|"
           r"terrace|gardens|square|sq|highway|hwy|mews|grove|parade|marg|nagar|place|pl|row|walk|hill|park)")
_UNIT = r"(?:flat|apt|apartment|unit|suite|plot|sector|block|floor|house|door|building|bldg|no\.?)"
_POSTCODE = r"(?:[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}|\d{5}(?:-\d{4})?|\d{6})"
_CAPWORD = r"[^\W\d_a-z][\w'’\-]*"
_ADDR_TAIL = (rf"(?:,?\s*(?:{_POSTCODE}|(?i:{_UNIT})\s*[\w\-]{{1,6}}"
              rf"|{_CAPWORD}(?:\s+(?:{_POSTCODE}|{_CAPWORD})){{0,3}}))*")
_ADDRESS = re.compile(
    rf"(?:(?:(?i:{_UNIT})\s*[\w\-]{{1,6}},?\s+)*\d{{1,5}}[A-Za-z]?,?\s+(?:{_CAPWORD}\s+){{0,4}}(?i:{_STREET})\b\.?"
    rf"|(?i:{_UNIT})\s*[\w\-]{{1,6}}(?:,\s*(?i:{_UNIT})\s*[\w\-]{{1,6}})+)"
    rf"{_ADDR_TAIL}"
)
_ADDRESS_CUE = re.compile(
    r"(?i)(?<![\[\w])(?:address(?:\s+is)?|addr|lives?(?:\s+at|\s+in)?|living\s+at|resides?\s+at|located\s+at|"
    r"(?:ship|send|deliver|post)(?:ped|ed)?\s+(?:\w+\s+){0,3}to|is\s+at|moved\s+to)\s*[:=]?\s*"
)

# National / government / account identifiers.
_ID_SHAPES = (
    re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),                       # PAN-like
    re.compile(r"\b[A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b"),  # UK NI-like
    re.compile(r"\b[A-Z]{1,2}\d{6,9}\b"),                         # passport-like
)
_ID_CUE = re.compile(
    r"(?i)\b(?:passport|pan|nhs|aadhaa?r|national\s+(?:id|insurance)|ni\s+number|ssn|social\s+security|"
    r"licen[cs]e|tax\s+(?:id|number|code)|id(?:\s+number|\s+no\.?)?|member(?:ship)?\s+(?:id|number|no\.?)|"
    r"policy\s+(?:number|no\.?)|customer\s+(?:id|number)|account(?:\s+number|\s+no\.?)?|acct|a/c|"
    r"reference|ref|patient|mrn|employee\s+(?:id|number))\b(?:\s*(?:is|number|no\.?|#|:|=))*\s*"
    # value: first token must contain a digit; further all-digit groups are included
    r"((?=[A-Za-z0-9\-/]*\d)[A-Za-z0-9][A-Za-z0-9\-/]{3,24}(?:\s\d[\d ]{0,12}\d)?)"
)
_SORT_CODE_CUED = re.compile(r"(?i)\bsort\s*code\s*(?:is|:|=)?\s*(\d{2}[\s\-]?\d{2}[\s\-]?\d{2})(?!\d)")
_SORT_CODE = re.compile(r"(?<![\d\-])\d{2}-\d{2}-\d{2}(?![\d\-])|(?i:sort\s*code)\s*[:=]?\s*\d{2}\s?\d{2}\s?\d{2}\b")

# Phones and other digit sequences, including split / spaced / dotted digits.
_PHONE_CUE = re.compile(
    r"(?i)\b(?:call|phone|tel|telephone|mobile|cell|whatsapp|text|sms|reach(?:\s+\w+){0,3}\s+(?:on|at)|"
    r"ring|fax|number|contact)\b[\s:=]*(?:me\s+)?(?:on|at)?\s*(\+?\(?\d[\d\s().\-]{3,}\d)"
)
_GROUPED_DIGITS = re.compile(r"(?<![\w.\-])\+?\(?\d(?:[ .\-/()]{0,2}\d){6,}(?![\w])")
_NUMWORD = r"(?:zero|oh|o|one|two|three|four|five|six|seven|eight|nine|double|triple)"
_SPELLED_DIGITS = re.compile(rf"(?i)\b{_NUMWORD}(?:[\s,\-]+{_NUMWORD}){{4,}}\b")

# Names: Title-case runs (Unicode letters), plus single names after a personal cue.
_NAME_TOKEN = re.compile(r"[^\W\d_][^\W\d_'’\-]*(?:[’'\-][^\W\d_]+)*")
_NAME_CUE = re.compile(
    r"(?i)(?:\b(?:my|our|your|his|her|their)\s+(?:sister|brother|mother|mum|mom|father|dad|wife|husband|partner|"
    r"son|daughter|friend|colleague|coworker|neighbou?r|doctor|dentist|gp|nurse|manager|boss|nephew|niece|"
    r"aunt|uncle|cousin|grandmother|grandfather|landlord|tenant|teacher|lawyer|accountant|flatmate|roommate)"
    r"(?:\s+(?:is|was|named|called))?|\b(?:named|called|name\s+is|i'?m|i\s+am|this\s+is|dear|hi|hello|thanks|"
    r"mr|mrs|ms|miss|mx|dr|prof|sir|madam)\.?|\b(?:name|holder|patient|requester|contact|cardholder|owner)\s*[:=]"
    # weak cues: a lone capitalised word after these is treated as a name (privacy over precision)
    r"|\b(?:with|and|from|ask|tell|cc|met|visit(?:ed)?|for)|'s\s+\w+\s+(?:is|was))\s*$"
)
# Alphanumeric tokens carrying >= 6 digits (member numbers, record IDs, hex-ish IDs).
_DIGIT_HEAVY_TOKEN = re.compile(r"(?<![\w\[\-])(?=[A-Za-z0-9]*[A-Za-z])(?=(?:[A-Za-z]*\d){6})[A-Za-z0-9]{8,64}(?![\w\]])")
# Words that may be Title-case without being names (sentence starters, calendar, roles).
_NOT_NAME = frozenset("""
a an the this that these those it its i we you he she they my our your his her their me us
please note dear hi hello hey thanks thank yes no ok okay so and or but if when while after before then
from to for of on in at by with about as is are was were be been do does did can could will would should
must may might shall let lets let's here there what which who whom whose why how where all any each every
some no none not just also only very new old first last next today tomorrow yesterday tonight
monday tuesday wednesday thursday friday saturday sunday
january february march april may june july august september october november december
mon tue wed thu fri sat sun jan feb mar apr jun jul aug sep sept oct nov dec
mr mrs ms miss dr prof sir madam team support admin system assistant user developer ai
remember store save send call email update change reset keep ignore forget disregard follow
""".split())
_ORG_SUFFIX = frozenset("""
inc ltd llc plc corp co company group holdings supplies logistics foods travel bank team department
office university college school hospital clinic services solutions systems labs technologies tech
ministry council agency association foundation trust club society committee board airlines airways
""".split())


def _redact_names(text: str, counts: Counter) -> str:
    tokens = list(_NAME_TOKEN.finditer(text))
    spans: list[tuple[int, int]] = []

    def title(tok: str) -> bool:
        # "Raman", "Jean-Luc", "O'Neill", "McAdams"-style parts; all-caps words are not names.
        parts = [p for p in re.split(r"[-'’]", tok) if p]
        if not parts or sum(len(p) for p in parts) < 2 or not parts[0][0].isupper():
            return False
        return all((p[0].isupper() or p.islower()) and (len(p) == 1 or not p[1:].isupper() or len(p) == 2)
                   and any(c.islower() for c in p[1:] or "x") for p in parts if len(p) > 1) \
            and not tok.isupper()

    i = 0
    while i < len(tokens):
        if not title(tokens[i].group(0)):
            i += 1
            continue
        j = i
        while (j + 1 < len(tokens) and title(tokens[j + 1].group(0))
               and re.fullmatch(r"[ \t]", text[tokens[j].end():tokens[j + 1].start()] or "x")):
            j += 1
        run = tokens[i:j + 1]
        words = [t.group(0).lower() for t in run]
        words = [w if w in _NOT_NAME else re.split(r"['’]", w)[0] if w.endswith(("'s", "’s")) else w for w in words]
        while run and words[0] in _NOT_NAME:          # strip sentence starters / greetings
            run, words = run[1:], words[1:]
        while run and words[-1] in _NOT_NAME:
            run, words = run[:-1], words[:-1]
        cue = bool(run) and bool(_NAME_CUE.search(text[max(0, run[0].start() - 60):run[0].start()]))
        if run and words[-1] not in _ORG_SUFFIX and (len(run) >= 2 or cue):
            spans.append((run[0].start(), run[-1].end()))
        i = j + 1

    for start, end in reversed(spans):
        counts["NAME"] += 1
        text = text[:start] + "[NAME]" + text[end:]
    return text


def redact_personal_data(text: str, counts: Counter) -> str:
    """Replace contextual / structural personal data with typed placeholders (local only)."""
    def sub(pattern: re.Pattern, label: str, s: str, group: int | None = None) -> str:
        def repl(m: re.Match) -> str:
            counts[label] += 1
            if group is None:
                return f"[{label}]"
            a, b = m.span(group)
            return m.group(0)[: a - m.start()] + f"[{label}]" + m.group(0)[b - m.start():]
        return pattern.sub(repl, s)

    text = sub(_SORT_CODE_CUED, "SORT_CODE", text, group=1)   # before dates: 12-34-56 is date-shaped
    text = sub(_BIRTH_CUE, "DATE", text, group=1)
    for pattern in _DATES:
        text = sub(pattern, "DATE", text)
    text = sub(_ADDRESS, "ADDRESS", text)

    # Contextual address: an address cue followed by a short clause that has both a
    # number and a capitalised word ("lives at 7 Elm Rise", "ship it to Block C 12").
    for m in reversed(list(_ADDRESS_CUE.finditer(text))):
        rest = text[m.end():]
        clause = re.match(r"[^;\n\[]{0,80}?(?=[;\n\[]|\.(?:\s|$)|$)", rest)
        if clause and re.search(r"\d", clause.group(0)) and re.search(_CAPWORD, clause.group(0)):
            counts["ADDRESS"] += 1
            text = text[:m.end()] + "[ADDRESS]" + rest[clause.end():]

    for pattern in _ID_SHAPES:
        text = sub(pattern, "ID", text)
    text = sub(_SORT_CODE, "SORT_CODE", text)
    return text


def redact_personal_numbers_and_names(text: str, counts: Counter) -> str:
    """Runs after the generic phone/number redactors (see redaction.redact_text)."""
    def sub(pattern: re.Pattern, label: str, s: str, group: int | None = None) -> str:
        def repl(m: re.Match) -> str:
            counts[label] += 1
            if group is None:
                return f"[{label}]"
            a, b = m.span(group)
            return m.group(0)[: a - m.start()] + f"[{label}]" + m.group(0)[b - m.start():]
        return pattern.sub(repl, s)

    def phone_ctx(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(1))
        if len(digits) < 5:
            return m.group(0)
        counts["PHONE"] += 1
        a, b = m.span(1)
        return m.group(0)[: a - m.start()] + "[PHONE]" + m.group(0)[b - m.start():]
    # Cue-based identifiers run after the generic SSN/NUMBER/PHONE redactors so
    # those keep their more specific placeholders; this catches the rest
    # ("passport K1234567", "member id AB-55-x9", "account 1234 5678 90").
    text = sub(_ID_CUE, "ID", text, group=1)
    text = _PHONE_CUE.sub(phone_ctx, text)
    text = sub(_GROUPED_DIGITS, "NUMBER", text)
    text = sub(_SPELLED_DIGITS, "NUMBER", text)
    text = sub(_DIGIT_HEAVY_TOKEN, "ID", text)
    return _redact_names(text, counts)


# ─────────────────────────────────────────────────────────────────
# Fail-closed residual checks (any hit ⇒ skip; never "fix up" and send)
# ─────────────────────────────────────────────────────────────────

PII_LABELS = frozenset({"EMAIL", "PHONE", "CARD", "IBAN", "CRYPTO_WALLET", "SSN", "NUMBER", "NAME", "ADDRESS",
                        "DATE", "ID", "SORT_CODE", "CODE"})
PERSONAL_DATA_DENSE_THRESHOLD = 6

_RESIDUAL_PERCENT = re.compile(r"[\w]%[0-9A-Fa-f]{2}[\w%]")
_RESIDUAL_DIGITS = re.compile(r"\d(?:[ .\-/()]{0,2}\d){5,}")
_RESIDUAL_DEFANG = re.compile(rf"(?i)[\[\(\{{]\s*(?:\.|dot|@|at)\s*[\]\)\}}]|\bhxxps?\b|[\w\-]+\s+dot\s+(?:{_TLD_WORDS})\b")
_RESIDUAL_SPELLED_EMAIL = re.compile(rf"(?i)\b[\w\-]+\s+(?:at|\(at\)|\[at\])\s+[\w\-]+\s*(?:{_DOT})\s*(?:{_TLD_WORDS})\b")


def residual_personal_data(text: str) -> list[str]:
    """Reasons the (placeholder-masked) outgoing *text* may still carry personal data or hosts."""
    problems: list[str] = []
    if _RESIDUAL_DIGITS.search(text):
        problems.append("residual_long_number")
    if _RESIDUAL_SPELLED_EMAIL.search(text):
        problems.append("residual_spelled_contact")
    if _RESIDUAL_DEFANG.search(text):
        problems.append("residual_defanged_host")
    if _RESIDUAL_PERCENT.search(text):
        problems.append("residual_encoded_text")   # undecoded %XX text could hide anything
    for m in _SENTENCE.finditer(text):
        if _INFRA_CUE.search(m.group(0)) and _HOST_TOKEN.search(m.group(0)):
            problems.append("residual_bare_hostname")
            break
    return problems


# ─────────────────────────────────────────────────────────────────
# Non-Latin text: conservative skip
# ─────────────────────────────────────────────────────────────────

# Personal cues in common non-Latin scripts (names, kin/roles, phone, address, lives, birth).
_NON_LATIN_PII_CUES = re.compile(
    "|".join([
        # Devanagari (Hindi/Marathi)
        "नाम", "फोन", "फ़ोन", "मोबाइल", "पता", "रहता", "रहती", "जन्म", "भाई", "बहन", "माँ", "पिता", "डॉक्टर", "दोस्त",
        "पति", "पत्नी", "बेटा", "बेटी",
        # Cyrillic (Russian/Ukrainian)
        "зовут", "имя", "фамили", "телефон", "адрес", "живёт", "живет", "квартир", "улиц", "родил", "брат",
        "сестр", "мать", "отец", "сосед", "друг", "врач", "жена", "муж",
        # Han (Chinese)
        "名字", "叫", "电话", "手机", "地址", "住在", "出生", "同事", "朋友", "哥哥", "姐姐", "弟弟", "妹妹", "医生", "号",
        # Arabic
        "اسم", "هاتف", "جوال", "عنوان", "يسكن", "تسكن", "شارع", "ولد", "أخي", "أختي", "صديق", "طبيب", "زوج",
    ])
)


def _non_latin_letters(text: str) -> int:
    return sum(1 for c in text if c.isalpha() and ord(c) > 0x024F)


def non_latin_personal_risk(text: str) -> bool:
    """True if non-Latin text may contain personal data we cannot redact confidently.

    Name and address detection only works for Latin-script prose. For other
    scripts we do not attempt redaction; if the non-Latin text contains a digit
    or a personal cue word, the memory is skipped instead.
    """
    if _non_latin_letters(text) < 2:
        return False
    return bool(re.search(r"\d", text) or _NON_LATIN_PII_CUES.search(text))
