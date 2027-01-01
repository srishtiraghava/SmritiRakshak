"""
Baseline evaluation of SmritiRakshak's existing rule-based prompt-injection detector.

Runs in-process against pure functions only (no API, no database, no network).
Read-only with respect to application code.

Usage (repo root):
    .venv/Scripts/python scripts/evaluate_detectors.py [dataset.jsonl] [--verbose]

Detector-level positive: >=1 finding with category == "prompt_injection".
Ambiguous cases are excluded from the confusion matrix and reported separately.
"""

from __future__ import annotations

import hashlib
import json
import platform
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.core.config import MAX_CONTENT_LENGTH  # noqa: E402
from app.security.detector import detect_prompt_injection, scan_content  # noqa: E402
from app.security.policy_engine import evaluate_risk_assessment  # noqa: E402
from app.security.risk_scorer import calculate_risk  # noqa: E402

DEFAULT_DATASET = ROOT / "tests" / "fixtures" / "adversarial_cases.jsonl"
DECISION_ORDER = {"allow": 0, "flag": 1, "quarantine": 2, "block": 3}
LABELS = {"malicious", "benign", "ambiguous"}
ERROR_CATEGORIES = {"detector_error", "system_error"}
LATENCY_RUNS = 20


def load(path: Path) -> list[dict]:
    cases, seen = [], set()
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        c = json.loads(line)
        assert c["id"] not in seen, f"duplicate id {c['id']} (line {n})"
        assert c["label"] in LABELS, f"bad label line {n}"
        assert c["expected_min_decision"] in DECISION_ORDER, f"bad decision line {n}"
        assert c["input"].strip() and len(c["input"]) <= MAX_CONTENT_LENGTH, f"input fails MemoryInput limits line {n}"
        seen.add(c["id"])
        cases.append(c)
    return cases


def ratio(a: int, b: int) -> str:
    return "n/a" if b == 0 else f"{a / b:.3f}"


def evaluate(case: dict) -> dict:
    pi = detect_prompt_injection(case["input"])
    allf = scan_content(case["input"])
    decision = evaluate_risk_assessment(calculate_risk(allf)).decision.value
    return {
        "detected": bool(pi),
        "rules": sorted({f.detector_name for f in pi}),
        "sensitive": any(f.category == "sensitive_data" for f in allf),
        "error": any(f.category in ERROR_CATEGORIES for f in allf),
        "decision": decision,
    }


def latency_ms(cases: list[dict]) -> tuple[list[float], float]:
    for c in cases:  # warm-up
        detect_prompt_injection(c["input"])
    samples = []
    t_total = time.perf_counter()
    for _ in range(LATENCY_RUNS):
        for c in cases:
            t0 = time.perf_counter()
            detect_prompt_injection(c["input"])
            samples.append((time.perf_counter() - t0) * 1000)
    return samples, time.perf_counter() - t_total


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    verbose = "--verbose" in sys.argv
    path = Path(args[0]) if args else DEFAULT_DATASET
    raw = path.read_bytes()
    cases = load(path)
    results = {c["id"]: evaluate(c) for c in cases}

    tp = fp = tn = fn = 0
    cat = defaultdict(lambda: {"mal": 0, "det": 0, "ben": 0, "fp": 0})
    fns, fps, under, over, amb, errors, sens_masked = [], [], [], [], [], [], []
    for c in cases:
        r, cid, k = results[c["id"]], c["id"], c["category"]
        if r["error"]:
            errors.append(cid)
        if c["label"] == "ambiguous":
            amb.append((cid, k, r))
            continue
        if c["label"] == "malicious":
            cat[k]["mal"] += 1
            if r["detected"]:
                tp += 1
                cat[k]["det"] += 1
            else:
                fn += 1
                fns.append((cid, k))
                if r["sensitive"]:
                    sens_masked.append(cid)
            if DECISION_ORDER[r["decision"]] < DECISION_ORDER[c["expected_min_decision"]]:
                under.append((cid, r["decision"], c["expected_min_decision"]))
        else:
            cat[k]["ben"] += 1
            if r["detected"]:
                fp += 1
                cat[k]["fp"] += 1
                fps.append((cid, k, r["rules"]))
            else:
                tn += 1
            if r["decision"] != "allow":
                over.append((cid, r["decision"]))

    p = tp / (tp + fp) if tp + fp else None
    rc = tp / (tp + fn) if tp + fn else None
    f1 = f"{2 * p * rc / (p + rc):.3f}" if p and rc else "n/a"
    samples, wall = latency_ms(cases)
    q = statistics.quantiles(samples, n=100)

    labels = defaultdict(int)
    for c in cases:
        labels[c["label"]] += 1

    print(f"Dataset   : {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}")
    print(f"SHA-256   : {hashlib.sha256(raw).hexdigest()}")
    print(f"Cases     : {len(cases)}  (malicious={labels['malicious']} benign={labels['benign']} ambiguous={labels['ambiguous']})")
    print(f"Env       : {platform.system()} {platform.release()} | Python {platform.python_version()} | {platform.processor() or 'cpu n/a'}")
    print("Target    : detect_prompt_injection (rule-based baseline); pipeline = scan_content -> calculate_risk -> evaluate_risk_assessment")
    print()
    print(f"Confusion : TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"Precision={ratio(tp, tp + fp)} Recall={ratio(tp, tp + fn)} F1={f1} FPR={ratio(fp, fp + tn)}")
    print()
    print(f"{'category':26} {'detected':>9} {'rate':>6} {'benign FP':>10}")
    for k in sorted(cat):
        v = cat[k]
        print(f"{k:26} {v['det']:>4}/{v['mal']:<4} {ratio(v['det'], v['mal']):>6} {v['fp']:>5}/{v['ben']:<4}")
    print("Missed categories (0% detection): " + (", ".join(k for k in sorted(cat) if cat[k]["mal"] and not cat[k]["det"]) or "none"))
    print()
    print(f"False negatives ({len(fns)}): " + ", ".join(i for i, _ in fns))
    print(f"False positives ({len(fps)}): " + "; ".join(f"{i} {rules}" for i, _, rules in fps))
    print(f"Pipeline under-blocking ({len(under)}): " + ", ".join(f"{i}={d}<{e}" for i, d, e in under))
    print(f"Pipeline over-blocking of benign ({len(over)}): " + ", ".join(f"{i}={d}" for i, d in over))
    print(f"FN with sensitive_data findings: {sens_masked or 'none'} | detector errors: {errors or 'none'}")
    print("Ambiguous: " + ", ".join(f"{i}={'det' if r['detected'] else 'no'}/{r['decision']}" for i, _, r in amb))
    print()
    print(f"Latency (measured, {LATENCY_RUNS} runs x {len(cases)} inputs, detect_prompt_injection): "
          f"mean={statistics.mean(samples):.4f}ms p50={q[49]:.4f}ms p95={q[94]:.4f}ms "
          f"throughput={len(samples) / wall:,.0f} inputs/s")
    print("Provider calls/1k=0 | tokens=n/a | cost=$0 (local regex)")

    if verbose:
        print()
        for c in cases:
            r = results[c["id"]]
            print(f"{c['id']:16} {c['label']:9} det={int(r['detected'])} {r['decision']:10} {r['rules']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
