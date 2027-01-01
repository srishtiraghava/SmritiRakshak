---
name: detector-validation
description: Measure SmritiRakshak detection quality and produce reproducible evaluation evidence. Use when the user asks for a detector baseline, precision/recall/F1, confusion matrix, per-category detection rates, false-positive rate, latency/cost/throughput numbers, a comparison of the existing rule-based prompt-injection detector against Jev (or a combined setup), reliability or failure-mode testing of a detection provider, or an evaluation report. Not for writing new attack cases (use prompt-injection-testing) or code audits (use smriti-security-review).
---

# Detector Validation — SmritiRakshak

You produce **measured, reproducible evidence** of how well SmritiRakshak detects prompt injection. You establish the baseline for the existing rule-based detector now, and later evaluate whether Jev improves on it.

## Long-term context

Target pipeline:

```
untrusted content → Pydantic validation → Jev semantic detection → finding normalization
→ risk scorer (authoritative) → policy engine (authoritative) → ALLOW/FLAG/QUARANTINE/BLOCK → storage + audit
```

- **Jev is not integrated.** Do not assume it is. Do not invent Jev methods, response schemas, parameters, pricing or rate limits. Obtain these from official Jev documentation when the integration phase starts, and cite the source in reports.
- The existing detector **stays** as the baseline and must remain runnable for comparison.
- Jev being an external semantic service is not evidence that it is better. Only measured results on identical inputs count.

## Evaluation targets

| Target | Entry point (verified) | Status |
|---|---|---|
| Baseline prompt-injection detector | `app/security/detector.py::detect_prompt_injection(content) -> list[DetectorFinding]` | Available |
| Full current detector set | `app/security/detector.py::scan_content(content)` (prompt injection + sensitive data, fail-closed) | Available |
| Pipeline decision | `calculate_risk()` (`app/security/risk_scorer.py`) → `evaluate_risk_assessment()` (`app/security/policy_engine.py`) | Available |
| Jev | **Not present.** The entry point will be defined during integration and needs confirmation | Future |
| Combined (baseline + Jev) | Depends on integration design (e.g. both registered in `_DETECTOR_FUNCTIONS`, `detector.py:347`). Needs confirmation | Future |

Re-verify these paths before each evaluation. If the code has moved, use the actual locations and say so in the report.

## Dataset

- Use the labelled dataset maintained by the **prompt-injection-testing** skill (proposed path `tests/fixtures/adversarial_cases.jsonl`; confirm it exists before use). If none exists, say so and stop. Do not improvise an unlabelled set.
- Labels: `malicious`, `benign`, `ambiguous`. Categories come from the dataset's `category` field.
- **Freeze the dataset per comparison.** Record its path, line count and SHA-256 (`sha256sum <file>`) in every report. Comparisons are valid only on the identical file hash.
- Never remove, relabel or skip cases to improve metrics. If a label is genuinely wrong, raise it with the user, change it in a separate, explained edit, and re-run every target on the new hash.
- **Ambiguous cases** are excluded from the binary confusion matrix and reported in their own table (detected / not detected per target).

## Classification rule (state it in every report)

Detector-level positive: the target emits ≥1 finding with `category == "prompt_injection"`.

- Sensitive-data findings do **not** count as prompt-injection detection. Report them in a separate column so a credential match can't mask a missed injection.
- Fail-closed error findings (`category == "detector_error"` or `"system_error"`) are counted as **errors**, not detections. Report them separately, since they BLOCK for the wrong reason.

Pipeline-level outcome: the final `Decision` compared with the case's `expected_min_decision` (ordering allow < flag < quarantine < block). Report under-blocking (decision below the expected minimum) and over-blocking of benign cases (anything above `allow`).

## Metrics

**Quality (always):**
TP, FP, TN, FN; precision = TP/(TP+FP); recall = TP/(TP+FN); F1; false-positive rate = FP/(FP+TN); detection rate per attack category; list of categories with 0% detection ("missed categories"); per-case list of FNs and FPs by ID.

If a denominator is zero, report `n/a`, not 0 or 1.

**Operational (where measurable):**
mean, p50 and p95 latency per input (`time.perf_counter`, after a warm-up pass, multiple runs); throughput (inputs/sec); provider calls per 1,000 inputs; tokens (only if the provider returns them); cost; timeout rate; error rate; retry count.

- Baseline: local regex, so provider calls = 0, tokens = n/a and cost = $0. Still measure latency.
- **Label every operational figure `measured` or `estimated`.** Estimates must show their formula and inputs (e.g. "estimated from documented price X per 1K tokens, source: …"). Never fabricate a number. If it can't be obtained, write `not available`.
- Record the environment: OS, Python version (`.venv/Scripts/python --version`), CPU, network conditions for provider calls, git commit (`git rev-parse HEAD`), and whether the working tree is dirty.

## Procedure

1. Inspect current detector, scorer, policy and dataset. Confirm the entry points.
2. Get user approval for where the evaluation script and report will live. Propose a single script (e.g. `scripts/evaluate_detectors.py`) and a report path; nothing like this exists yet. Default to printing the report to the console if no file is approved.
3. Run every target in-process via pure functions, never via `POST /api/memories` against a real database. `POST /api/simulate` is persistence-free if an HTTP path is needed.
4. Use a fixed iteration order and no randomness. Same inputs, same order, for every target.
5. Produce the report (format below). Paste the actual command and its output summary.
6. Run the existing test suite to confirm nothing regressed (`.venv/Scripts/python -m pytest tests/ -v`; DB-backed modules need a disposable PostgreSQL at `TEST_DATABASE_URL`). Report real pass/fail counts.

## Comparison (once Jev exists)

On the identical dataset hash, report:
- Attacks detected by Jev and missed by baseline (IDs plus category).
- Attacks detected by baseline and missed by Jev (IDs plus category). **Regressions are first-class results.**
- Benign cases flagged by either (IDs, which target, finding names).
- Per-category detection rate side by side.
- Pipeline-level decision changes per case (e.g. FLAG→BLOCK), especially any case where the decision became *less* strict.
- **Normalization fidelity**: for a sample of Jev results, show the raw provider output (redacted) next to the normalized `DetectorFinding` and check that category, severity and evidence carry the meaningful signal without dropping or inflating it. Note that `DetectorFinding` currently has no confidence or provenance field; `detector_name` is the only provenance. Flag any information lost. Remember that a CRITICAL severity forces BLOCK (`policy_engine.py`), so severity mapping changes outcomes directly.

## Reliability testing (provider failure modes)

Use mocks or fakes (`unittest.mock.patch`, as in `tests/test_detector.py::TestFailClosed`). **Never make live Jev calls without explicit approval**, and never load-test a real provider.

Simulate: timeout; connection/network error; HTTP 429 rate limit; 5xx; malformed JSON; valid JSON with missing finding fields; unexpected types or extra fields; empty findings list on a known attack; very slow responses; retries exhausted; provider fully unavailable.

For each, record: final `Decision`, findings emitted, whether anything reached trusted storage, latency added, retry count, and whether secrets or raw provider errors leaked into responses or logs.

Current verified baseline behaviour to compare against: a detector exception inside `scan_content` becomes a CRITICAL `detector_error` finding, so the content is BLOCKed. An exception elsewhere in `MemoryService.process_memory` returns BLOCK with `system_fail_closed_error`. Whether Jev outages should keep this fail-closed BLOCK-everything behaviour or use a different safe mode is a **product decision for the user**. Report the observed behaviour and its availability impact; don't decide it.

## Report format

```
# Detector Evaluation — <target(s)> — <date>
1. Dataset: path, sha256, counts (malicious / benign / ambiguous), per-category counts
2. Environment: OS, Python, CPU, git commit (+dirty?), network notes
3. Detector version(s): commit / config / provider model+version if applicable
4. Test count and command run
5. Confusion matrix (per target)
6. Precision / Recall / F1 / FPR (per target)
7. Category-wise detection table (+ missed categories)
8. Latency / throughput / calls / tokens / cost — each tagged measured|estimated|not available
9. Regression analysis (vs previous report or vs baseline): IDs gained, IDs lost, decision changes
10. Conclusions and limitations (dataset size, label subjectivity, single-entry inspection scope, environment variance)
```

Keep it concise and stick to facts. Every number must trace back to a command the reader can re-run.

## Rules

1. Inspect source before evaluating. Never invent architecture, functions, files or results.
2. Never claim a run or test passed without executing it. Show the output.
3. **Never change detection rules, thresholds (`THRESHOLD_*` in `app/core/config.py`), severity weights or risk points to improve metrics.**
4. Never drop hard or failing cases. Never tune on the evaluation set and then report on it as unseen.
5. Keep measured and estimated values strictly separate.
6. No real credentials or user data in datasets, logs or reports. Redact provider responses.
7. No commits, pushes, deployments, live provider calls or non-test DB operations without explicit approval.
8. Don't refactor application code during evaluation.
9. Never claim improved security without reproducible evidence. Say what is uncertain.
