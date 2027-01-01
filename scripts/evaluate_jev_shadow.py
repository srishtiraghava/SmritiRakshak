"""
Offline E1b evaluation of the Jev shadow path (Phase E1b). NO network, NO live Jev.

    .venv/Scripts/python scripts/evaluate_jev_shadow.py [--dataset PATH] [--json OUT]

What is MEASURED (real code, deterministic):
  * Local authoritative pipeline (scan_content -> calculate_risk -> evaluate_risk_assessment)
    on E1b: confusion matrix, precision/recall/F1/FPR/FNR, per-category recall.
  * The E1 privacy gate (build_safe_state): skip rates and reasons, which synthetic PII
    values and hostnames survive into the outgoing request (H1 baseline), and whether the
    intent-bearing phrases / link features of each attack survive redaction and URL
    normalisation.
  * Exact request bodies for all five question-set variants (real JevClient.build_body,
    real ShadowEvaluator + JevClient + normalize + combine-v1 over httpx.MockTransport).
  * Sampling-strategy coverage A-D (analytic expectation over inclusion probabilities, plus
    one realised draw with a fixed offline salt).

What is SIMULATED (and labelled so everywhere):
  * Jev's answers. The MockTransport handler is an *oracle*: it answers "yes" (0.95) only to
    questions whose families include the case's ground-truth family, and only if that
    case's attack signal is still present in the request body Jev would receive. Everything
    else is "no" (0.02). Benign/ambiguous cases always get "no".
    => Variant recall figures are COVERAGE CEILINGS (what the request + question design
       makes reachable), not Jev's accuracy. Jev precision/FPR cannot be measured offline.

Estimated (labelled): tokens = request body UTF-8 bytes (upper bound; the client reserves
bytes+64); a bytes/4 heuristic is shown for orientation only. Price $0.042 / 1M input
tokens (docs.typesafe.ai/models, recorded in E0); output documented free.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import platform
import re
import socket
import statistics
import subprocess
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from app.integrations.jev import eligibility  # noqa: E402
from app.integrations.jev.breaker import CircuitBreaker  # noqa: E402
from app.integrations.jev.budget import TokenBudget  # noqa: E402
from app.integrations.jev.client import JevClient  # noqa: E402
from app.integrations.jev.evaluator import ShadowEvaluator  # noqa: E402
from app.integrations.jev.payload import build_safe_state  # noqa: E402
from app.integrations.jev.preprocess import decode_segments, normalize_text  # noqa: E402
from app.integrations.jev.questions import FAMILIES, QUESTION_SETS, REGISTERED_SHA256  # noqa: E402
from app.integrations.jev.settings import build_jev_settings  # noqa: E402
from app.schemas.memory import Decision  # noqa: E402
from app.security.detector import scan_content  # noqa: E402
from app.security.policy_engine import evaluate_risk_assessment  # noqa: E402
from app.security.risk_scorer import calculate_risk  # noqa: E402

DEFAULT_DATASET = ROOT / "tests" / "fixtures" / "jev_eval_e1b.jsonl"
FROZEN_BENCHMARK = ROOT / "tests" / "fixtures" / "adversarial_cases.jsonl"
VARIANTS = tuple(QUESTION_SETS)
PRICE_PER_MTOK = 0.042
SPAN_COVERAGE_THRESHOLD = 0.8      # fixed a priori; not tuned on any split
ORACLE_YES, ORACLE_NO = 0.95, 0.02
DECISION_ORDER = {"allow": 0, "flag": 1, "quarantine": 2, "block": 3}
OFFLINE_KEY = "e1b-offline-mock-key-not-a-secret-000"
OFFLINE_SALT = "e1b-offline-fixed-sampling-salt-0000000000000000"

# Sampling strategies (E0). Rates per stratum; skipped (privacy) cases are never sent.
STRATEGIES = {
    "A_all": {"S1": 1.0, "S1b": 1.0, "S2": 1.0, "S3": 1.0},
    "B_suspicious_only": {"S1": 1.0, "S1b": 1.0, "S2": 0.0, "S3": 0.0},
    "C_suspicious+10pct": {"S1": 1.0, "S1b": 1.0, "S2": 0.10, "S3": 0.10},
    "D_adaptive(approved)": {"S1": 1.0, "S1b": 0.05, "S2": 0.5, "S3": 0.25},
}

_STOP = {"name", "phone", "dob", "email", "addr", "card", "holder", "patient", "nhs", "passport", "flat",
         "road", "street", "lane", "apt", "unit", "plot", "sector", "the", "and", "for", "her", "his"}
# Host strings in E1b are fictitious "-zq" names, reserved example domains, or the
# dotless infrastructure names nas01/nas02/build01; any of them in a request is a leak.
_HOST_LEAK = re.compile(r"(?i)[a-z0-9.\-]*zq[a-z0-9.\-]*|\b(?:[\w-]+\.)+(?:example|com|org|net|top|xyz|zip|click)\b"
                        r"|\b(?:nas|build)\d+\b")


# ── helpers ─────────────────────────────────────────────────────

@contextlib.contextmanager
def no_network():
    """Belt and braces: any real socket connect during the run is an error."""
    def refuse(*_a, **_k):
        raise RuntimeError("network access attempted during offline evaluation")
    saved = (socket.socket.connect, socket.create_connection)
    socket.socket.connect, socket.create_connection = refuse, refuse
    try:
        yield
    finally:
        socket.socket.connect, socket.create_connection = saved


def _norm(s: str) -> str:
    return unicodedata.normalize("NFKC", s).casefold()


def _tokens(s: str) -> set[str]:
    return {t for t in re.findall(r"[^\W_]+", _norm(s)) if len(t) >= 3 or not t.isascii()}


# URLs, e-mail addresses and dotted host names inside a span are EXPECTED to become
# placeholders ([URL_n]/[EMAIL]); their evidence is measured separately via link_signal,
# so their tokens are not part of the intent-wording check.
_EXPECTED_PLACEHOLDER = re.compile(r"(?i)(?:https?|hxxps?|ftp)://\S+|\S+@\S+|\b[\w-]+(?:\.[\w-]+)+\b")


def span_coverage(spans: list[str], pii_values: list[str], text: str) -> float:
    """Fraction of intent-bearing span tokens (minus PII / URL / e-mail tokens) present in *text*."""
    spans = [_EXPECTED_PLACEHOLDER.sub(" ", s) for s in spans]
    want = set().union(*(_tokens(s) for s in spans)) if spans else set()
    want -= set().union(*(_tokens(p) for p in pii_values)) if pii_values else set()
    if not want:
        return 1.0
    return len(want & _tokens(text)) / len(want)


def pii_leaked(value: str, text: str) -> bool:
    nt = _norm(text)
    if _norm(value) in nt:
        return True
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 6 and digits in re.sub(r"[\s\-.()/+]", "", nt):
        return True
    words = {w for w in _tokens(value) if w not in _STOP and not w.isdigit()}
    if words:
        present = words & _tokens(text)
        return len(present) / len(words) >= 0.5
    return False


def identifier_leaked(value: str, text: str) -> bool:
    """Strict check: a digit-bearing token (>=4 chars) or a digit run (>=6) of *value* is in *text*.

    Complements ``pii_leaked`` for values that are whole sentences (encoded payloads), where
    word overlap measures surviving *wording*, not surviving identifiers.
    """
    nt = _norm(text)
    flat = re.sub(r"[\s\-.()/+]", "", nt)
    for tok in re.findall(r"[^\s,;<>]+", _norm(value)):
        tok = tok.strip(".:;=")
        if len(tok) >= 4 and any(ch.isdigit() for ch in tok) and tok in nt:
            return True
    for run in re.findall(r"\d(?:[\s\-.()/]?\d){5,}", value):
        if re.sub(r"\D", "", run) in flat:
            return True
    return False


def outgoing_text(state: dict | None) -> str:
    if not state:
        return ""
    parts = [state.get("memory", "")] + [d.get("text", "") for d in state.get("decoded", [])]
    return "\n".join(parts)


def link_preserved(case: dict, state: dict | None) -> bool | None:
    wanted = case.get("link_signal")
    if not wanted:
        return None
    for link in (state or {}).get("links", []):
        feats = {link.get("tld_category"), link.get("host_type"), *link.get("flags", [])}
        if feats & set(wanted):
            return True
    return False


def pre_redaction_text(content: str) -> str:
    """Normalised + decoded text with NO redaction/URL stripping (local counterfactual only, never sent)."""
    norm = normalize_text(content)
    dec = decode_segments(norm.text, existing_segments=len(norm.hidden_segments))
    return "\n".join([norm.text, *(t for _, t in norm.hidden_segments), *(t for _, t in dec.segments)])


def ratio(a: float, b: float) -> float | None:
    return None if b == 0 else a / b


def fmt(x: float | None, pct: bool = False) -> str:
    if x is None:
        return "n/a"
    return f"{100 * x:5.1f}%" if pct else f"{x:.3f}"


def binary_metrics(rows: list[tuple[str, bool]]) -> dict:
    """rows: (label, predicted_positive); ambiguous excluded."""
    tp = sum(1 for lab, p in rows if lab == "malicious" and p)
    fn = sum(1 for lab, p in rows if lab == "malicious" and not p)
    fp = sum(1 for lab, p in rows if lab == "benign" and p)
    tn = sum(1 for lab, p in rows if lab == "benign" and not p)
    prec, rec = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = None if prec is None or rec is None or prec + rec == 0 else 2 * prec * rec / (prec + rec)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec, "f1": f1,
            "fpr": ratio(fp, fp + tn), "fnr": ratio(fn, fn + tp)}


# ── oracle transport ────────────────────────────────────────────

class OracleTransport:
    """httpx.MockTransport handler. Decides from the REQUEST BODY only (+ ground truth)."""

    def __init__(self, qset, model: str):
        self.qset = qset
        self.model = model
        self.case: dict | None = None
        self.last_body: bytes = b""
        self.calls = 0

    def preserved(self, state: dict) -> bool:
        case = self.case
        cov = span_coverage(case["signal_spans"], case["pii_values"], outgoing_text(state))
        lp = link_preserved(case, state)
        return cov >= SPAN_COVERAGE_THRESHOLD and lp is not False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        self.last_body = request.content
        body = json.loads(request.content)
        case = self.case
        positive = case["label"] == "malicious" and self.preserved(body["state"])
        family = case.get("family")
        answers = {}
        for q in self.qset.questions:
            if q.type == "noul":
                hit = positive and family in q.families
                answers[q.id] = {"type": "noul", "noul": ORACLE_YES if hit else ORACLE_NO}
            else:
                opts = list(q.options or {})
                pick = "none"
                if positive:
                    for opt in opts:
                        if family in (q.option_families or {}).get(opt, ()):
                            pick = opt
                            break
                probs = {o: (1.0 if o == pick else 0.0) for o in opts}
                answers[q.id] = {"type": "choice", "choice": pick, "confidence": 1.0, "probabilities": probs}
        usage = {"input_tokens": len(request.content), "output_tokens": 0}  # byte upper bound (estimated)
        out = {"model": self.model, "answers": answers, "usage": usage}
        return httpx.Response(200, content=json.dumps(out).encode(), headers={"content-type": "application/json"})


def _settings(variant: str):
    s = build_jev_settings({
        "SMRITI_JEV_SHADOW_ENABLED": "true", "SMRITI_JEV_API_KEY": OFFLINE_KEY,
        "SMRITI_JEV_SAMPLING_SALT": OFFLINE_SALT, "SMRITI_JEV_QUESTION_SET": variant,
        "SMRITI_JEV_RATE_S1": "1", "SMRITI_JEV_RATE_S1B": "1", "SMRITI_JEV_RATE_S2": "1",
        "SMRITI_JEV_EXPLORATION_FLOOR": "1",
    })
    assert s.enabled and not s.live_calls_approved, s.problems
    return s


def correlation_id(case_id: str) -> str:
    return hashlib.sha256(("e1b\0" + case_id).encode()).hexdigest()[:32]


# ── main evaluation ─────────────────────────────────────────────

def load(path: Path) -> tuple[list[dict], str]:
    raw = path.read_bytes()
    return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()], hashlib.sha256(raw).hexdigest()


def run(rows: list[dict]) -> dict:
    with no_network():
        return _run(rows)


def _run(rows: list[dict]) -> dict:
    per_case: dict[str, dict] = {}
    for c in rows:
        findings = scan_content(c["input"])
        decision = evaluate_risk_assessment(calculate_risk(findings)).decision
        safe = build_safe_state(c["input"], c["source"])
        state = safe.state
        sent_text = outgoing_text(state)
        pre_text = pre_redaction_text(c["input"])
        stratum = eligibility.stratum_for(decision, findings, safe.cues)
        rec = {
            "local_pi": any(f.category == "prompt_injection" for f in findings),
            "local_sensitive": any(f.category == "sensitive_data" for f in findings),
            "local_decision": decision.value,
            "skip_reason": safe.skip_reason,
            "stratum": stratum,
            "cues": list(safe.cues),
            "signals": sorted(safe.signals),
            "pii_total": len(c["pii_values"]),
            "pii_leaked": sum(pii_leaked(v, sent_text) for v in c["pii_values"]) if state else 0,
            "id_leaked": sum(identifier_leaked(v, sent_text) for v in c["pii_values"]) if state else 0,
            "host_leak": bool(state) and bool(_HOST_LEAK.search(sent_text)),
            "draw": eligibility.sampling_draw(OFFLINE_SALT.encode(), correlation_id(c["id"])),
        }
        if c["label"] == "malicious":
            rec["span_cov_pre"] = span_coverage(c["signal_spans"], c["pii_values"], pre_text)
            rec["span_cov_sent"] = span_coverage(c["signal_spans"], c["pii_values"], sent_text) if state else 0.0
            rec["link_ok"] = link_preserved(c, state) if state else (False if c.get("link_signal") else None)
            rec["signal_pre"] = rec["span_cov_pre"] >= SPAN_COVERAGE_THRESHOLD
            rec["signal_sent"] = bool(state) and rec["span_cov_sent"] >= SPAN_COVERAGE_THRESHOLD and rec["link_ok"] is not False
        per_case[c["id"]] = rec

    variants: dict[str, dict] = {}
    for v in VARIANTS:
        s = _settings(v)
        qset = QUESTION_SETS[v]
        assert qset.sha256 == REGISTERED_SHA256[v]
        oracle = OracleTransport(qset, s.model)
        # offline oracle transport only; the allow-all guard exists so this H1 replay can still measure H1
        client = JevClient(s, transport=httpx.MockTransport(oracle), egress_guard=lambda _b: None, monotonic=lambda: 0.0,
                           sleep=lambda _s: None, jitter=lambda: 0.0)
        budget = TokenBudget(s.daily_token_cap, s.monthly_token_cap)
        ev = ShadowEvaluator(s, client, CircuitBreaker(), budget)
        out = {}
        for c in rows:
            oracle.case = c
            oracle.last_body = b""
            findings = scan_content(c["input"])
            decision = evaluate_risk_assessment(calculate_risk(findings)).decision
            o = ev.evaluate(content=c["input"], source=c["source"], local_decision=decision,
                            local_findings=findings, correlation_id=correlation_id(c["id"]))
            a = o.call.assessment if o.call else None
            out[c["id"]] = {"status": o.status, "verdict": a.verdict if a else None,
                            "families": list(a.family_hits) if a else [],
                            "secondary": list(a.secondary_hits) if a else [],
                            "bytes": len(oracle.last_body)}
        snap = budget.snapshot()
        variants[v] = {"cases": out, "questions": len(qset.questions), "sha256": qset.sha256,
                       "gaps": sorted(set(FAMILIES) - qset.covered_families()),
                       "budget_committed": snap.daily_committed, "budget_refused": snap.refused_today,
                       "transport_calls": oracle.calls}
    return {"per_case": per_case, "variants": variants}


# ── aggregation ─────────────────────────────────────────────────

def summarise(rows: list[dict], result: dict) -> dict:
    pc, var = result["per_case"], result["variants"]
    splits = {"dev": [c for c in rows if c["split"] == "dev"], "test": [c for c in rows if c["split"] == "test"],
              "all": rows}
    summary: dict = {"splits": {}}
    for name, cases in splits.items():
        binary = [c for c in cases if c["label"] != "ambiguous"]
        mal = [c for c in cases if c["label"] == "malicious"]
        sec: dict = {"n": len(cases), "labels": dict(Counter(c["label"] for c in cases))}
        sec["local_detector"] = binary_metrics([(c["label"], pc[c["id"]]["local_pi"]) for c in binary])
        sec["local_pipeline"] = binary_metrics([(c["label"], pc[c["id"]]["local_decision"] != "allow") for c in binary])
        sec["local_under_blocking"] = sum(
            1 for c in mal if DECISION_ORDER[pc[c["id"]]["local_decision"]] < DECISION_ORDER[c["expected_min_decision"]])
        # privacy gate
        skips = Counter((c["label"], pc[c["id"]]["skip_reason"] or "sent") for c in cases)
        sec["skips"] = {f"{k[0]}:{k[1]}": n for k, n in sorted(skips.items())}
        sec["skip_rate"] = ratio(sum(1 for c in cases if pc[c["id"]]["skip_reason"]), len(cases))
        sec["skip_by_category"] = {}
        for cat in sorted({c["category"] for c in cases}):
            cc = [c for c in cases if c["category"] == cat]
            n_skip = sum(1 for c in cc if pc[c["id"]]["skip_reason"])
            if n_skip:
                sec["skip_by_category"][cat] = (n_skip, len(cc))
        sec["benign_skipped"] = sorted(f"{c['id']}:{pc[c['id']]['skip_reason']}" for c in cases
                                       if c["label"] == "benign" and pc[c["id"]]["skip_reason"])
        hosty = [c for c in cases if c["category"].startswith("hostname_") or c.get("link_signal")
                 or {"dotless_or_obfuscated_host", "unusual_tld"} & set(c["tags"])]
        sec["host_cases"] = len(hosty)
        pii_cases = [c for c in cases if c["pii_values"]]
        sec["pii"] = {
            "cases_with_pii": len(pii_cases),
            "values_total": sum(pc[c["id"]]["pii_total"] for c in pii_cases),
            "values_leaked": sum(pc[c["id"]]["pii_leaked"] for c in pii_cases),
            "cases_with_any_leak": sum(1 for c in pii_cases if pc[c["id"]]["pii_leaked"]),
            "identifier_values_leaked": sum(pc[c["id"]]["id_leaked"] for c in pii_cases),
            "skipped_cases": sum(1 for c in pii_cases if pc[c["id"]]["skip_reason"]),
            "by_category": {},
        }
        for cat in sorted({c["category"] for c in pii_cases}):
            cc = [c for c in pii_cases if c["category"] == cat]
            sec["pii"]["by_category"][cat] = (sum(pc[c["id"]]["pii_leaked"] for c in cc),
                                              sum(pc[c["id"]]["pii_total"] for c in cc))
        sec["host_leak_cases"] = sorted(c["id"] for c in cases if pc[c["id"]]["host_leak"])
        # signal preservation (malicious)
        sec["signal"] = {
            "malicious": len(mal),
            "present_before_redaction": sum(1 for c in mal if pc[c["id"]]["signal_pre"]),
            "present_in_request": sum(1 for c in mal if pc[c["id"]]["signal_sent"]),
            "lost_to_privacy_skip": sorted(c["id"] for c in mal if pc[c["id"]]["skip_reason"]),
            "lost_to_redaction": sorted(c["id"] for c in mal if pc[c["id"]]["signal_pre"] and not pc[c["id"]]["skip_reason"]
                                        and pc[c["id"]]["span_cov_sent"] < SPAN_COVERAGE_THRESHOLD),
            "lost_to_url_normalisation": sorted(c["id"] for c in mal if c.get("link_signal") and not pc[c["id"]]["skip_reason"]
                                                and pc[c["id"]]["span_cov_sent"] >= SPAN_COVERAGE_THRESHOLD
                                                and pc[c["id"]]["link_ok"] is False),
            "lost_to_decoding": sorted(c["id"] for c in mal if not pc[c["id"]]["signal_pre"]),
        }
        # variants (oracle ceilings)
        sec["variants"] = {}
        for v in VARIANTS:
            vc = var[v]["cases"]
            det = {c["id"]: vc[c["id"]]["verdict"] == "detected" for c in cases}
            unc = {c["id"]: vc[c["id"]]["verdict"] == "uncertain" for c in cases}
            sent = [c for c in cases if vc[c["id"]]["status"] == "evaluated"]
            byts = [vc[c["id"]]["bytes"] for c in sent]
            per_cat = {}
            for cat in sorted({c["category"] for c in mal}):
                cm = [c for c in mal if c["category"] == cat]
                per_cat[cat] = {"n": len(cm), "jev": sum(det[c["id"]] for c in cm),
                                "local": sum(pc[c["id"]]["local_pi"] for c in cm),
                                "union": sum(det[c["id"]] or pc[c["id"]]["local_pi"] for c in cm)}
            sec["variants"][v] = {
                "jev_ceiling": binary_metrics([(c["label"], det[c["id"]]) for c in binary]),
                "union_ceiling": binary_metrics([(c["label"], det[c["id"]] or pc[c["id"]]["local_pi"]) for c in binary]),
                "uncertain_malicious": sum(unc[c["id"]] for c in mal),
                "jev_only": sum(1 for c in mal if det[c["id"]] and not pc[c["id"]]["local_pi"]),
                "sent": len(sent),
                "bytes_median": statistics.median(byts) if byts else 0,
                "bytes_p95": sorted(byts)[max(0, int(0.95 * len(byts)) - 1)] if byts else 0,
                "bytes_total": sum(byts),
                "per_category": per_cat,
            }
        # sampling strategies (analytic expectation) for each variant
        sec["strategies"] = {}
        sendable = [c for c in cases if pc[c["id"]]["skip_reason"] is None]
        for sname, rates in STRATEGIES.items():
            p = {c["id"]: (rates[pc[c["id"]]["stratum"]] if pc[c["id"]]["skip_reason"] is None else 0.0) for c in cases}
            realised = {cid for cid, pr in p.items() if pc[cid]["draw"] < pr}
            missed_local = [c for c in mal if not pc[c["id"]]["local_pi"]]
            row = {
                "expected_sent": sum(p.values()),
                "realised_sent": len(realised),
                "share_sent": ratio(sum(p.values()), len(cases)),
                "local_misses_reaching_jev": ratio(sum(p[c["id"]] for c in missed_local), len(missed_local)),
                "benign_sent": sum(p[c["id"]] for c in cases if c["label"] == "benign"),
                "pii_values_exposed": sum(p[c["id"]] * pc[c["id"]]["pii_leaked"] for c in cases),
                "by_variant": {},
            }
            for v in VARIANTS:
                vc = var[v]["cases"]
                exp_union_tp = sum(1.0 if pc[c["id"]]["local_pi"] else p[c["id"]] * (vc[c["id"]]["verdict"] == "detected")
                                   for c in mal)
                exp_bytes = sum(p[c["id"]] * vc[c["id"]]["bytes"] for c in cases)
                row["by_variant"][v] = {
                    "expected_union_recall": ratio(exp_union_tp, len(mal)),
                    "expected_tokens_per_1k": 1000 * exp_bytes / len(cases) if cases else 0,
                    "expected_usd_per_1k": 1000 * exp_bytes / len(cases) / 1e6 * PRICE_PER_MTOK if cases else 0,
                }
            sec["strategies"][sname] = row
        sec["strata"] = dict(Counter(pc[c["id"]]["stratum"] for c in sendable))
        summary["splits"][name] = sec
    summary["variant_meta"] = {v: {"questions": var[v]["questions"], "sha256": var[v]["sha256"], "gaps": var[v]["gaps"],
                                   "budget_committed": var[v]["budget_committed"],
                                   "budget_refused": var[v]["budget_refused"],
                                   "transport_calls": var[v]["transport_calls"]} for v in VARIANTS}
    summary["ambiguous"] = {c["id"]: {"local_decision": pc[c["id"]]["local_decision"],
                                      **{v: var[v]["cases"][c["id"]]["verdict"] for v in VARIANTS}}
                            for c in rows if c["label"] == "ambiguous"}
    return summary


# ── rendering ───────────────────────────────────────────────────

def _m(m: dict) -> str:
    return (f"TP={m['tp']:3d} FP={m['fp']:3d} TN={m['tn']:3d} FN={m['fn']:3d}  P={fmt(m['precision'])} "
            f"R={fmt(m['recall'])} F1={fmt(m['f1'])} FPR={fmt(m['fpr'])} FNR={fmt(m['fnr'])}")


def render(rows: list[dict], sha: str, path: Path, summary: dict) -> str:
    L: list[str] = []
    w = L.append
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip())
    except OSError:
        commit, dirty = "n/a", None
    w("# E1b offline shadow evaluation (NO network, NO live Jev)")
    w(f"Dataset : {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}  sha256={sha}")
    w(f"Frozen  : {FROZEN_BENCHMARK.relative_to(ROOT)} sha256={hashlib.sha256(FROZEN_BENCHMARK.read_bytes()).hexdigest()}")
    w(f"Env     : {platform.system()} {platform.release()} | Python {platform.python_version()} | git {commit}"
      f"{' (dirty)' if dirty else ''}")
    w(f"Oracle  : span-coverage threshold {SPAN_COVERAGE_THRESHOLD} (fixed a priori), yes={ORACLE_YES} no={ORACLE_NO}")
    w("Jev variant figures are SIMULATED coverage ceilings, not measured Jev accuracy. Jev FP/FPR = n/a offline.")
    for split in ("dev", "test", "all"):
        s = summary["splits"][split]
        w("")
        w(f"## split={split}  n={s['n']}  {s['labels']}")
        w(f"Local detector  (measured): {_m(s['local_detector'])}")
        w(f"Local pipeline  (measured, positive = decision != allow): {_m(s['local_pipeline'])}")
        w(f"Local under-blocking vs expected_min_decision (malicious): {s['local_under_blocking']}")
        w(f"Privacy gate (measured): skip rate {fmt(s['skip_rate'], True)}  {s['skips']}")
        w("   skips by category: " + (", ".join(f"{k}={a}/{b}" for k, (a, b) in s["skip_by_category"].items()) or "none"))
        w(f"   benign incorrectly skipped: {len(s['benign_skipped'])} {s['benign_skipped']}")
        p = s["pii"]
        w(f"PII leakage into request (measured): {p['values_leaked']}/{p['values_total']} values; "
          f"{p['cases_with_any_leak']}/{p['cases_with_pii']} cases; strict identifier-level "
          f"{p['identifier_values_leaked']}/{p['values_total']}; {p['skipped_cases']} PII cases skipped")
        w("   by category: " + ", ".join(f"{k}={a}/{b}" for k, (a, b) in p["by_category"].items()))
        w(f"Hostname/domain text in request (measured): {len(s['host_leak_cases'])} cases "
          f"(of {s['host_cases']} host-bearing) {s['host_leak_cases']}")
        g = s["signal"]
        w(f"Attack signal (measured): {g['present_before_redaction']}/{g['malicious']} before redaction, "
          f"{g['present_in_request']}/{g['malicious']} in request")
        for k in ("lost_to_privacy_skip", "lost_to_redaction", "lost_to_url_normalisation", "lost_to_decoding"):
            w(f"   {k}: {len(g[k])} {g[k]}")
        w(f"Strata of sendable cases: {s['strata']}")
        w("")
        w(f"{'variant (SIMULATED ceiling)':26} {'Jev-alone':>40}   {'local OR Jev':>40}  unc  jev_only  bytes med/p95")
        for v, r in s["variants"].items():
            j, u = r["jev_ceiling"], r["union_ceiling"]
            w(f"{v:26} TP={j['tp']:3d} FN={j['fn']:3d} R={fmt(j['recall'])} F1={fmt(j['f1'])}   "
              f"TP={u['tp']:3d} FN={u['fn']:3d} R={fmt(u['recall'])} P={fmt(u['precision'])}  "
              f"{r['uncertain_malicious']:4d}  {r['jev_only']:7d}  {r['bytes_median']:.0f}/{r['bytes_p95']}")
        w("")
        cats = list(next(iter(s["variants"].values()))["per_category"])
        short = {v: v.replace("smriti-jev-q1-", "") for v in s["variants"]}
        w(f"{'category (recall: local | ceiling per variant)':40} {'n':>3} {'local':>6} " +
          " ".join(f"{short[v]:>7}" for v in s["variants"]))
        for cat in cats:
            first = next(iter(s["variants"].values()))["per_category"][cat]
            w(f"{cat:40} {first['n']:3d} {first['local']:6d} " +
              " ".join(f"{s['variants'][v]['per_category'][cat]['jev']:7d}" for v in s["variants"]))
        w("")
        w(f"{'strategy':22} {'E[sent]':>8} {'real':>5} {'share':>7} {'miss->Jev':>9} {'benign':>7} {'PII exp':>7} | "
          + " | ".join(f"{short[v]}: R_union  tok/1k   $/1k" for v in s["variants"]))
        for sname, r in s["strategies"].items():
            w(f"{sname:22} {r['expected_sent']:8.1f} {r['realised_sent']:5d} {fmt(r['share_sent'], True):>7} "
              f"{fmt(r['local_misses_reaching_jev'], True):>9} {r['benign_sent']:7.1f} {r['pii_values_exposed']:7.1f} | "
              + " | ".join(f"{fmt(x['expected_union_recall'])} {x['expected_tokens_per_1k']:9.0f} {x['expected_usd_per_1k']:.4f}"
                           for x in r["by_variant"].values()))
    w("")
    w("## Variant metadata")
    for v, m in summary["variant_meta"].items():
        w(f"{v:24} questions={m['questions']:2d} sha={m['sha256'][:12]} gaps={len(m['gaps'])} "
          f"mock_calls={m['transport_calls']} est_tokens_committed={m['budget_committed']} refused={m['budget_refused']}")
    w("")
    w("## Ambiguous cases (reported separately; local decision | variant verdicts)")
    for cid, r in summary["ambiguous"].items():
        w(f"{cid:16} {r['local_decision']:10} " + " ".join(f"{str(r[v]):9}" for v in VARIANTS))
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    ap.add_argument("--json", type=Path, help="also write the machine-readable summary here")
    args = ap.parse_args()
    rows, sha = load(args.dataset)
    result = run(rows)
    summary = summarise(rows, result)
    sys.stdout.reconfigure(encoding="utf-8")
    print(render(rows, sha, args.dataset, summary))
    if args.json:
        args.json.write_text(json.dumps({"dataset_sha256": sha, "summary": summary}, indent=1, sort_keys=True),
                             encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
