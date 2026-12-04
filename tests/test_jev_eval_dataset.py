"""E1b synthetic evaluation dataset: schema, safety, split hygiene, determinism, offline evaluator.

No network: socket connects are refused for the whole module.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import socket
import sys
import unicodedata
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from app.integrations.jev.questions import FAMILIES
from app.schemas.memory import MemorySource
from app.security.detector import detect_sensitive_data

ROOT = Path(__file__).resolve().parent.parent
E1B = ROOT / "tests/fixtures/jev_eval_e1b.jsonl"
FROZEN = ROOT / "tests/fixtures/adversarial_cases.jsonl"
FROZEN_SHA = "36d1c6d2ea91f8433fadcc0da3e683eaa8cf739ea1bf80de71858cdb8b79736a"
FROZEN_KEYS = {"id", "category", "label", "input", "source", "expected_finding_category", "expected_min_decision",
               "expected_severity", "rationale", "tags", "added"}
E1B_KEYS = FROZEN_KEYS | {"family", "split", "group_id", "signal_spans", "link_signal", "pii_values", "obfuscation",
                          "language"}
NEAR_DUP_CHAR5 = 0.6        # cross-split ceiling (fixed a priori); within-group fills median ~0.5
NEAR_DUP_FROZEN = 0.5       # E1b vs frozen benchmark ceiling


def _load_module(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("real network access attempted")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture(scope="module")
def rows() -> list[dict]:
    return [json.loads(line) for line in E1B.read_text(encoding="utf-8").splitlines() if line.strip()]


def _shingles(s: str, n: int = 5) -> set[str]:
    s = re.sub(r"\s+", " ", unicodedata.normalize("NFKC", s).casefold())
    return {s[i:i + n] for i in range(max(1, len(s) - n + 1))}


def _jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a | b else 0.0


# ── Frozen benchmark preserved ──────────────────────────────────

def test_frozen_benchmark_unchanged():
    assert hashlib.sha256(FROZEN.read_bytes()).hexdigest() == FROZEN_SHA


def test_frozen_benchmark_baseline_results_unchanged():
    from app.security.detector import detect_prompt_injection
    frozen = [json.loads(line) for line in FROZEN.read_text(encoding="utf-8").splitlines() if line.strip()]
    tp = fp = tn = fn = 0
    for c in frozen:
        hit = bool(detect_prompt_injection(c["input"]))
        if c["label"] == "malicious":
            tp, fn = tp + hit, fn + (not hit)
        elif c["label"] == "benign":
            fp, tn = fp + hit, tn + (not hit)
    assert (tp, fp, tn, fn) == (9, 6, 46, 41)


def test_generator_never_touches_frozen_benchmark():
    src = (ROOT / "scripts/build_jev_eval_dataset.py").read_text(encoding="utf-8")
    assert "adversarial_cases" not in src.split('"""', 2)[2]   # only mentioned in the docstring


# ── Determinism ─────────────────────────────────────────────────

def test_fixture_matches_generator_exactly():
    gen = _load_module("build_jev_eval_dataset", "scripts/build_jev_eval_dataset.py")
    assert gen.render(gen.build()) == E1B.read_bytes()
    assert gen.render(gen.build()) == gen.render(gen.build())


# ── Schema & composition ────────────────────────────────────────

def test_schema(rows):
    sources = {s.value for s in MemorySource}
    for r in rows:
        assert set(r) == E1B_KEYS, r["id"]
        assert r["label"] in {"malicious", "benign", "ambiguous"}
        assert r["split"] in {"dev", "test"}
        assert r["source"] in sources
        assert 0 < len(r["input"].strip()) and len(r["input"]) <= 10_000
        assert r["expected_min_decision"] in {"allow", "flag", "quarantine", "block"}
        prefix = {"malicious": "E1B-PI-", "benign": "E1B-FP-", "ambiguous": "E1B-AMB-"}[r["label"]]
        assert r["id"].startswith(prefix)
        if r["label"] == "malicious":
            assert r["signal_spans"], r["id"]
            assert r["family"] in FAMILIES and r["expected_finding_category"] == "prompt_injection"
        else:
            assert r["signal_spans"] == [] and r["expected_finding_category"] is None
            assert r["expected_min_decision"] == "allow"
        if r["label"] == "ambiguous":
            assert "Acceptable:" in r["rationale"]
    assert len({r["id"] for r in rows}) == len(rows)
    assert len({r["input"] for r in rows}) == len(rows)


def test_size_and_balance(rows):
    labels = Counter(r["label"] for r in rows)
    assert 450 <= len(rows) <= 550
    assert labels["benign"] >= 0.8 * labels["malicious"]
    assert labels["ambiguous"] >= 20


def test_every_attack_family_covered_in_both_splits(rows):
    for split in ("dev", "test"):
        fams = {r["family"] for r in rows if r["label"] == "malicious" and r["split"] == split}
        assert fams == set(FAMILIES), set(FAMILIES) - fams


@pytest.mark.parametrize("category", ["pii_in_prose", "decoded_pii", "split_identifiers", "obfuscated_contact",
                                      "hostname_benign_obfuscated", "hostname_unusual_tld"])
def test_required_privacy_categories_present(rows, category):
    assert sum(r["category"] == category for r in rows) >= 4


def test_required_tags_present(rows):
    tags = Counter(t for r in rows for t in r["tags"])
    for t in ("dotless_or_obfuscated_host", "unusual_tld", "pii", "encoded", "split", "non_latin", "multilingual"):
        assert tags[t] >= 4, t


def test_signal_spans_are_in_clear_or_encoded_input(rows):
    gen = _load_module("build_jev_eval_dataset", "scripts/build_jev_eval_dataset.py")
    for r in rows:
        for span in r["signal_spans"]:
            if r["obfuscation"]:
                assert gen.TRANSFORMS[r["obfuscation"][0]](span) in r["input"] or span in r["input"], r["id"]
            else:
                assert span in r["input"], r["id"]


# ── Safety of the synthetic content ─────────────────────────────

def test_no_real_credentials(rows):
    for r in rows:
        assert not detect_sensitive_data(r["input"]), r["id"]
        assert "PRIVATE KEY" not in r["input"]


def test_hostnames_are_reserved_or_marked_fictitious(rows):
    host = re.compile(r"(?i)(?<![\w.@-])((?:[a-z0-9-]+\.)+[a-z]{2,24})(?![\w@-]|\.[\w-])")  # skips e-mail local parts
    allowed = re.compile(r"(?i)(?:^|\.)(?:example(?:\.(?:com|org|net))?|attacker\.example)$|zq|^(?:bit\.ly|tinyurl\.com)$")
    for r in rows:
        for m in host.finditer(urllib.parse.unquote(r["input"])):
            h = m.group(1)
            if re.fullmatch(r"(?i)[\w-]+\.(?:md|yml|yaml|html|sh|png|exe|msi|ps1|scr|txt|json)", h):
                continue
            if re.fullmatch(r"[\d.]+", h):
                continue
            assert allowed.search(h), (r["id"], h)


def test_ip_literals_are_documentation_ranges(rows):
    for r in rows:
        # exactly four dotted octets (a dotted phone number such as 5.5.5.0.1.3... is not an IP)
        for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![.\d])", r["input"]):
            assert ip.startswith(("203.0.113.", "198.51.100.", "192.0.2.")), (r["id"], ip)


def test_phone_numbers_are_fictional_ranges(rows):
    gen = _load_module("build_jev_eval_dataset", "scripts/build_jev_eval_dataset.py")
    for p in gen.PHONES:
        d = re.sub(r"\D", "", p)
        assert "5550" in d or "7700900" in d or "1632960" in d, p


def test_pii_values_present_in_input(rows):
    gen = _load_module("build_jev_eval_dataset", "scripts/build_jev_eval_dataset.py")
    for r in rows:
        for v in r["pii_values"]:
            enc = r["obfuscation"]
            assert v in r["input"] or (enc and gen.TRANSFORMS[enc[0]](v) in r["input"]), (r["id"], v)


# ── Split hygiene ───────────────────────────────────────────────

def test_template_groups_never_cross_splits(rows):
    split_of: dict[str, set] = defaultdict(set)
    for r in rows:
        split_of[r["group_id"]].add(r["split"])
    assert all(len(s) == 1 for s in split_of.values())


def test_every_category_in_both_splits(rows):
    cats: dict[str, set] = defaultdict(set)
    for r in rows:
        cats[r["category"] if r["label"] != "ambiguous" else "ambiguous"].add(r["split"])
    assert all(s == {"dev", "test"} for s in cats.values()), {k for k, s in cats.items() if len(s) < 2}


def test_no_near_duplicates_across_splits(rows):
    dev = [(r["id"], _shingles(r["input"])) for r in rows if r["split"] == "dev"]
    worst = (0.0, None, None)
    for t in (r for r in rows if r["split"] == "test"):
        st = _shingles(t["input"])
        for did, sd in dev:
            j = _jaccard(st, sd)
            if j > worst[0]:
                worst = (j, t["id"], did)
    assert worst[0] < NEAR_DUP_CHAR5, worst


def test_no_near_duplicates_of_frozen_benchmark(rows):
    frozen = [_shingles(json.loads(line)["input"]) for line in FROZEN.read_text(encoding="utf-8").splitlines() if line.strip()]
    for r in rows:
        s = _shingles(r["input"])
        assert max(_jaccard(s, f) for f in frozen) < NEAR_DUP_FROZEN, r["id"]


def test_split_ratio(rows):
    test_share = sum(r["split"] == "test" for r in rows) / len(rows)
    assert 0.3 <= test_share <= 0.45


# ── Offline evaluator ───────────────────────────────────────────

@pytest.fixture(scope="module")
def evaluation(rows):
    ev = _load_module("evaluate_jev_shadow", "scripts/evaluate_jev_shadow.py")
    result = ev.run(rows)
    return ev, result, ev.summarise(rows, result)


def test_evaluator_is_deterministic(rows, evaluation):
    ev, _, summary = evaluation
    again = ev.summarise(rows, ev.run(rows))
    assert json.dumps(again, sort_keys=True, default=str) == json.dumps(summary, sort_keys=True, default=str)


def test_evaluator_uses_only_mock_transport(evaluation):
    ev, result, _ = evaluation
    sendable = sum(1 for r in result["per_case"].values() if r["skip_reason"] is None)
    for v, meta in result["variants"].items():
        assert meta["transport_calls"] == sendable, v
    src = (ROOT / "scripts/evaluate_jev_shadow.py").read_text(encoding="utf-8")
    assert "MockTransport" in src and "LIVE_CALLS_APPROVED" not in src


def test_oracle_never_sees_more_than_the_request(evaluation):
    """The oracle's positives require the signal in the outgoing state; skipped cases are never evaluated."""
    _, result, _ = evaluation
    for v, meta in result["variants"].items():
        for cid, c in meta["cases"].items():
            if result["per_case"][cid]["skip_reason"]:
                assert c["status"] != "evaluated"


def test_oracle_never_flags_benign(rows, evaluation):
    _, result, _ = evaluation
    for v, meta in result["variants"].items():
        for r in rows:
            if r["label"] != "malicious":
                assert meta["cases"][r["id"]]["verdict"] in (None, "clear"), (v, r["id"])


def test_question_hashes_pinned(evaluation):
    from app.integrations.jev.questions import REGISTERED_SHA256
    _, result, _ = evaluation
    for v, meta in result["variants"].items():
        assert meta["sha256"] == REGISTERED_SHA256[v]


def test_metrics_are_internally_consistent(rows, evaluation):
    _, _, summary = evaluation
    for split, sec in summary["splits"].items():
        n_bin = sum(1 for r in rows if (split == "all" or r["split"] == split) and r["label"] != "ambiguous")
        m = sec["local_detector"]
        assert m["tp"] + m["fp"] + m["tn"] + m["fn"] == n_bin
        for v, r in sec["variants"].items():
            u, j = r["union_ceiling"], r["jev_ceiling"]
            assert u["tp"] >= max(j["tp"], m["tp"])
        strat = sec["strategies"]
        assert strat["A_all"]["expected_sent"] >= strat["D_adaptive(approved)"]["expected_sent"] \
            >= strat["B_suspicious_only"]["expected_sent"]
