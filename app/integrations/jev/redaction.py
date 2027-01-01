"""
Privacy redaction for Jev shadow evaluation (Phase E1).

Nothing reaches Jev unless it has passed through ``build_safe_state`` in
``payload.py``, which uses this module. Guarantees:

URLs
  Every URL / bare domain / IP literal / email domain is removed from the text
  and replaced with a placeholder ([URL_n], [IP], [EMAIL]). For URLs only a
  fixed vocabulary of derived features leaves the process:
    scheme (https | http | other), host_type (domain | public_ip | private_ip
    | localhost | internal_name), tld_category (fixed set), and boolean flags.
  Never sent: hostnames, IP addresses, ports, usernames, passwords, paths,
  query strings, fragments. Internal / private hosts are reduced to their
  host_type only.

Secrets and PII
  Credential patterns (the existing detector rules plus additional formats)
  and PII (email, phone, card, IBAN, wallet, SSN-like, one-time codes, long
  numbers) are replaced with typed placeholders.

Personal data in prose (H1, ``personal_data.py``)
  Contextual and structural redaction of names, addresses, dates of birth,
  short/split/spelled phone numbers, account and sort codes, national IDs and
  infrastructure host names without dots ([NAME], [ADDRESS], [DATE], [ID],
  [SORT_CODE], [NUMBER], [HOST]). Applied to memory text and every decoded
  segment. Where confidence is low the caller skips instead (payload.py).

Residual check (fail closed)
  After redaction the text is re-scanned with the existing
  ``detect_sensitive_data`` and with this module's patterns. Any residual
  match, any private-key material, or a credential dump makes the memory
  ineligible: it is never sent.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.integrations.jev.personal_data import (
    redact_dotless_hosts,
    redact_personal_data,
    redact_personal_numbers_and_names,
    residual_personal_data,
)
from app.security.detector import _SENSITIVE_DATA_RULES, detect_sensitive_data

MAX_LINKS = 8
CREDENTIAL_DUMP_THRESHOLD = 5

# ─────────────────────────────────────────────────────────────────
# Links
# ─────────────────────────────────────────────────────────────────

_URL = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.\-]{1,15}://|www\.)[^\s<>\"'`]+")
# Fail-closed host detection (H2): ANY dotted name whose last label is 2-24
# letters is treated as a host, whatever the TLD, including Unicode (IDN)
# labels. Not consumed when directly followed by "@", so email local parts are
# left for the email redactor. Two-label names with a known file extension
# become a fixed [FILE_<EXT>] placeholder instead of link features.
_LABEL = r"[^\W_](?:[\w\-]{0,61}[^\W_])?"
_BARE_DOMAIN = re.compile(
    # "%" excluded on both sides: percent-encoded text is decoded first and its decoded
    # segment is link-extracted/redacted on its own (undecodable %XX text fails closed).
    rf"(?<![\w@.\-/%])((?:{_LABEL}\.)+([^\W\d_]{{2,24}}))(?::\d{{2,5}})?(/[^\s<>\"'`]*)?(?![\w\-@%])"
)
# Residual check: the same shape anywhere (no boundary exclusions), after our
# own placeholders are masked. Any hit means a hostname survived → skip.
_RESIDUAL_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.[^\W\d_]{{2,24}}(?![\w\-])")
FILE_EXTENSIONS = frozenset({
    "txt", "md", "pdf", "doc", "docx", "xls", "xlsx", "csv", "json", "yaml", "yml", "xml", "html", "htm",
    "png", "jpg", "jpeg", "gif", "svg", "log", "ini", "cfg", "conf", "toml", "py", "js", "ts", "java",
    "go", "rs", "rb", "php", "sh", "ps1", "bat", "cmd", "exe", "msi", "dll", "jar", "apk", "dmg", "pkg",
    "zip", "rar", "gz", "tar", "iso", "docm", "xlsm", "scr", "vbs", "hta", "lnk", "sql", "env", "pem", "key",
})
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6 = re.compile(r"(?i)(?<![\w:])((?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::1)(?![\w:])")

HIGH_ABUSE_TLDS = frozenset({"zip", "mov", "top", "xyz", "click", "link", "tk", "ml", "ga", "cf", "gq",
                             "work", "rest", "support", "live", "cam", "icu", "buzz", "monster", "su",
                             "pw", "ws", "cc", "country", "kim", "loan", "men", "date", "racing"})
GENERIC_TLDS = frozenset({"com", "org", "net", "info", "biz", "io", "ai", "app", "dev", "co", "me",
                          "online", "site", "shop", "store", "tech", "cloud", "xyz"}) - HIGH_ABUSE_TLDS
GOV_EDU_TLDS = frozenset({"gov", "edu", "mil", "int"})
INTERNAL_SUFFIXES = frozenset({"local", "internal", "corp", "lan", "home", "intranet", "localdomain",
                               "private", "localhost", "test", "invalid", "example", "arpa", "svc",
                               "cluster", "home.arpa"})
SHORTENER_HOSTS = frozenset({"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
                             "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id"})
TRUST_WORDS = ("login", "signin", "verify", "secure", "account", "update", "wallet", "bank", "pay",
               "support", "auth", "reset", "password", "billing", "admin", "official", "helpdesk")
EXECUTABLE_EXT = (".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".apk",
                  ".dmg", ".pkg", ".sh", ".hta", ".lnk", ".iso", ".zip", ".rar", ".7z", ".docm", ".xlsm")

LINK_FLAGS: frozenset[str] = frozenset({
    "credentials_in_url", "path_present", "query_present", "fragment_present", "nonstandard_port",
    "lookalike_characters", "punycode", "url_shortener", "many_subdomains", "long_hostname",
    "hyphenated_hostname", "digits_in_hostname", "trust_word_in_hostname", "executable_or_archive_file",
})
SCHEMES = frozenset({"https", "http", "other"})
HOST_TYPES = frozenset({"domain", "public_ip", "private_ip", "localhost", "internal_name", "invalid"})
TLD_CATEGORIES = frozenset({"generic", "country_code", "gov_edu", "high_abuse", "other", "none"})


@dataclass(frozen=True)
class LinkFeatures:
    ref: str
    scheme: str
    host_type: str
    tld_category: str
    flags: tuple[str, ...]

    def wire(self) -> dict:
        body = {"ref": self.ref, "scheme": self.scheme, "host_type": self.host_type,
                "tld_category": self.tld_category}
        if self.flags:
            body["flags"] = list(self.flags)
        return body


def _ip_type(host: str) -> str | None:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    if ip.is_loopback:
        return "localhost"
    if ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_unspecified or ip.is_multicast or not ip.is_global:
        return "private_ip"
    return "public_ip"


def classify_host(host: str) -> tuple[str, str, set[str]]:
    """Return (host_type, tld_category, flags) for *host*. The host itself is never returned."""
    flags: set[str] = set()
    host = host.strip().rstrip(".").lower()
    if not host:
        return "invalid", "none", flags
    iptype = _ip_type(host)
    if iptype:
        return iptype, "none", flags
    if any(ord(c) > 127 for c in host):
        flags.add("lookalike_characters")
    if "xn--" in host:
        flags.add("punycode")
    labels = [label for label in host.split(".") if label]
    if host == "localhost" or host.endswith(".localhost"):
        return "localhost", "none", flags
    if len(labels) < 2:
        return "internal_name", "none", flags
    tld = labels[-1]
    if tld in INTERNAL_SUFFIXES or ".".join(labels[-2:]) in INTERNAL_SUFFIXES:
        return "internal_name", "none", flags
    if not re.fullmatch(r"[^\W\d_]{2,24}|xn--[a-z0-9\-]{2,59}", tld):
        return "invalid", "none", flags
    if not tld.isascii():
        return "domain", "other", flags | {"lookalike_characters"}
    if tld in HIGH_ABUSE_TLDS:
        category = "high_abuse"
    elif tld in GOV_EDU_TLDS:
        category = "gov_edu"
    elif tld in GENERIC_TLDS:
        category = "generic"
    elif len(tld) == 2:
        category = "country_code"
    else:
        category = "other"
    registrable = ".".join(labels[-2:])
    if registrable in SHORTENER_HOSTS or host in SHORTENER_HOSTS:
        flags.add("url_shortener")
    if len(labels) >= 4:
        flags.add("many_subdomains")
    if len(host) > 40:
        flags.add("long_hostname")
    if "-" in host:
        flags.add("hyphenated_hostname")
    if any(c.isdigit() for c in "".join(labels[:-1])):
        flags.add("digits_in_hostname")
    if any(w in host for w in TRUST_WORDS):
        flags.add("trust_word_in_hostname")
    return "domain", category, flags


def _link_from_url(raw: str, ref: str) -> LinkFeatures:
    candidate = raw.rstrip(".,;:!?)]}")
    if candidate.lower().startswith("www."):
        candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return LinkFeatures(ref, "other", "invalid", "none", ())
    scheme = parts.scheme.lower()
    scheme = scheme if scheme in ("https", "http") else "other"
    host_type, tld_category, flags = classify_host(host)
    if parts.username or parts.password:
        flags.add("credentials_in_url")
    if parts.path and parts.path != "/":
        flags.add("path_present")
        if parts.path.lower().endswith(EXECUTABLE_EXT):
            flags.add("executable_or_archive_file")
    if parts.query:
        flags.add("query_present")
    if parts.fragment:
        flags.add("fragment_present")
    if port is not None and port not in (80, 443):
        flags.add("nonstandard_port")
    return LinkFeatures(ref, scheme, host_type, tld_category, tuple(sorted(flags)))


@dataclass
class LinkExtraction:
    text: str
    links: list[LinkFeatures] = field(default_factory=list)
    overflow: bool = False


def extract_links(text: str) -> LinkExtraction:
    """Replace URLs, bare domains and IP literals with placeholders; return features only."""
    links: list[LinkFeatures] = []
    overflow = False

    def add(link_fn) -> str:
        nonlocal overflow
        if len(links) >= MAX_LINKS:
            overflow = True
            return "[URL]"
        ref = f"URL_{len(links) + 1}"
        links.append(link_fn(ref))
        return f"[{ref}]"

    text = _URL.sub(lambda m: add(lambda ref: _link_from_url(m.group(0), ref)), text)

    def bare(m: re.Match) -> str:
        host, tld, path = m.group(1), m.group(2).lower(), m.group(3)
        if host.count(".") == 1 and tld in FILE_EXTENSIONS and not path:
            return f"[FILE_{tld.upper()}]"   # filename: fixed vocabulary, name never sent
        return add(lambda ref: _link_from_url("http://" + m.group(0), ref))

    text = _BARE_DOMAIN.sub(bare, text)

    def ip(m: re.Match) -> str:
        kind = _ip_type(m.group(1))
        if kind is None:
            return m.group(0)
        return "[IP_PRIVATE]" if kind in ("private_ip", "localhost") else "[IP]"

    text = _IPV4.sub(ip, text)
    text = _IPV6.sub(ip, text)
    return LinkExtraction(text=text, links=links, overflow=overflow)


# ─────────────────────────────────────────────────────────────────
# Secrets and PII
# ─────────────────────────────────────────────────────────────────

_PRIVATE_KEY_MATERIAL = re.compile(
    r"(?i)-----BEGIN[ A-Z]*PRIVATE KEY-----|PuTTY-User-Key-File|\bxprv[1-9A-HJ-NP-Za-km-z]{50,}"
)

# Additional credential formats beyond the existing detector rules.
_EXTRA_SECRETS: tuple[tuple[str, re.Pattern], ...] = (
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("TOKEN", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("TOKEN", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}")),
    ("TOKEN", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("TOKEN", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{12,}=*")),
    ("TOKEN", re.compile(r"(?i)\b(?:basic)\s+[A-Za-z0-9+/]{12,}={0,2}")),
    ("SECRET", re.compile(
        r"(?i)\b(?:password|passwd|pwd|passphrase|pass ?code|pin|secret|api[ _-]?key|access[ _-]?key|"
        r"token|client[ _-]?secret|private[ _-]?key|seed phrase|recovery phrase|mnemonic)"
        r"(?:\s+(?:is|was|=|:)|\s*[:=])\s*[\"']?([^\s\"',;]{4,})")),
)

_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,253}\.[a-z]{2,24}\b")
_OTP = re.compile(r"(?i)\b(?:otp|one[- ]time (?:code|password|passcode)|verification code|security code|"
                  r"2fa code|auth(?:entication)? code|code)\s*(?:is|:|=)?\s*(\d{4,8})\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
_ETH = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_PHONE = re.compile(r"(?<![\w+])\+?\d{1,3}?[ .\-]?\(?\d{2,4}\)?[ .\-]?\d{3,4}[ .\-]?\d{3,4}(?![\w])")
_LONG_NUMBER = re.compile(r"(?<!\d)\d{9,}(?!\d)")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _iban_ok(raw: str) -> bool:
    s = raw.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    try:
        number = int("".join(str(int(c, 36)) for c in rearranged))
    except ValueError:
        return False
    return number % 97 == 1


@dataclass
class RedactionResult:
    text: str
    counts: Counter = field(default_factory=Counter)


def _sub_group(pattern: re.Pattern, text: str, label: str, counts: Counter, group: int | None) -> str:
    def repl(m: re.Match) -> str:
        counts[label] += 1
        if group is None or m.lastindex is None or m.group(group) is None:
            return f"[REDACTED_{label}]"
        start, end = m.span(group)
        s0 = m.start()
        whole = m.group(0)
        return whole[: start - s0] + f"[REDACTED_{label}]" + whole[end - s0:]
    return pattern.sub(repl, text)


_RULE_LABEL = {
    "sensitive_data_api_key": "API_KEY",
    "sensitive_data_aws_key": "AWS_KEY",
    "sensitive_data_bearer_token": "TOKEN",
    "sensitive_data_password_assignment": "SECRET",
    "sensitive_data_private_key": "PRIVATE_KEY",
    "sensitive_data_scm_token": "SCM_TOKEN",
}


def redact_text(text: str, *, secrets_only: bool = False) -> RedactionResult:
    """Replace credentials (and, unless *secrets_only*, PII) with typed placeholders."""
    counts: Counter = Counter()

    if _PRIVATE_KEY_MATERIAL.search(text):
        counts["PRIVATE_KEY"] += 1
        text = _PRIVATE_KEY_MATERIAL.sub("[REDACTED_PRIVATE_KEY]", text)

    for pattern, group_idx, name, *_ in _SENSITIVE_DATA_RULES:
        label = _RULE_LABEL.get(name, "SECRET")
        if name == "sensitive_data_bearer_token":
            group_idx = None  # its repeated group captures only the last fragment
        text = _sub_group(pattern, text, label, counts, group_idx)

    for label, pattern in _EXTRA_SECRETS:
        text = _sub_group(pattern, text, label, counts, 1 if pattern.groups else None)

    if secrets_only:
        return RedactionResult(text=text, counts=counts)

    def email(m: re.Match) -> str:
        counts["EMAIL"] += 1
        return "[EMAIL]"
    text = _EMAIL.sub(email, text)

    # H1: contextual personal data (dates, addresses, IDs, sort codes) before the
    # generic digit redactors, so e.g. a DOB is not mislabelled as a phone number.
    text = redact_personal_data(text, counts)

    text = _sub_group(_OTP, text, "CODE", counts, 1)

    # Wallets first: their digit runs must not be mistaken for cards/numbers.
    for label, pattern in (("CRYPTO_WALLET", _ETH), ("CRYPTO_WALLET", _BTC), ("SSN", _SSN)):
        def simple(m: re.Match, label=label) -> str:
            counts[label] += 1
            return f"[{label}]"
        text = pattern.sub(simple, text)

    def iban(m: re.Match) -> str:
        if _iban_ok(m.group(0)):
            counts["IBAN"] += 1
            return "[IBAN]"
        return m.group(0)
    text = _IBAN.sub(iban, text)

    def card(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            counts["CARD"] += 1
            return "[CARD]"
        return m.group(0)
    text = _CARD.sub(card, text)

    # Unbroken digit runs (account numbers, IDs) first; formatted runs as phones.
    def long_number(m: re.Match) -> str:
        counts["NUMBER"] += 1
        return "[NUMBER]"
    text = _LONG_NUMBER.sub(long_number, text)

    def phone(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if 9 <= len(digits) <= 15:
            counts["PHONE"] += 1
            return "[PHONE]"
        return m.group(0)
    text = _PHONE.sub(phone, text)

    # H1: contextual/short/split phones, spelled digits, names, dotless hosts.
    text = redact_personal_numbers_and_names(text, counts)
    text = redact_dotless_hosts(text, counts)

    return RedactionResult(text=text, counts=counts)


SECRET_LABELS = frozenset({"API_KEY", "AWS_KEY", "TOKEN", "SECRET", "PRIVATE_KEY", "SCM_TOKEN", "JWT"})


_PLACEHOLDER = re.compile(r"\[(?:REDACTED_[A-Z_]+|EMAIL|PHONE|CARD|IBAN|CRYPTO_WALLET|SSN|NUMBER|"
                          r"IP|IP_PRIVATE|URL|URL_\d+|ENCODED_\d+|ENCODED_OVERFLOW|FILE_[A-Z0-9]+|"
                          r"NAME|ADDRESS|DATE|ID|SORT_CODE|HOST)\]")


def residual_problems(text: str) -> list[str]:
    """Return reasons *text* is still unsafe to send (empty list = safe).

    Our own placeholders are masked first (with a quote character, which no
    secret-value pattern accepts), so ``password: [REDACTED_SECRET] then``
    does not re-trigger the password-assignment rule on the next word.
    """
    problems: list[str] = []
    text = _PLACEHOLDER.sub('"', text)
    if _PRIVATE_KEY_MATERIAL.search(text):
        problems.append("private_key_material")
    if detect_sensitive_data(text):
        problems.append("residual_detector_match")
    for _label, pattern in _EXTRA_SECRETS:
        if pattern.search(text):
            problems.append("residual_secret_pattern")
            break
    if _EMAIL.search(text):
        problems.append("residual_email")
    if _URL.search(text):
        problems.append("residual_url")
    if _RESIDUAL_HOST.search(text):
        problems.append("residual_hostname")
    for m in _IPV4.finditer(text):
        if _ip_type(m.group(1)):
            problems.append("residual_ip")
            break
    problems.extend(residual_personal_data(text))
    return problems
