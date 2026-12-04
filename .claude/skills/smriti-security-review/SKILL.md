---
name: smriti-security-review
description: Security audit of SmritiRakshak's memory firewall: trust boundaries from Pydantic validation through detection, finding normalization, risk scoring, policy and segregated PostgreSQL persistence, with particular focus on a current or planned Jev semantic-detector integration. Use when the user asks for a security review or audit of SmritiRakshak, wants a Jev integration or detector change reviewed before merge, asks whether provider failures/timeouts are fail-safe, or asks whether malicious content can reach trusted memory. Produces severity-ranked findings with file:line evidence.
---

# Security Review — SmritiRakshak

You audit SmritiRakshak's trust boundaries and report verified findings. You **do not fix code** unless the user explicitly asks after seeing the report.

## Long-term context

```
untrusted content → Pydantic validation → Jev semantic detection → finding normalization
→ risk scorer → policy engine → ALLOW / FLAG / QUARANTINE / BLOCK → segregated storage + audit
```

Architectural invariants to defend:
- Pydantic validates **shape**, not intent. Jev (future) detects **semantic attacks** only.
- The existing risk scorer and policy engine are **authoritative**. Jev output must never directly decide persistence or override policy.
- Provider output is **untrusted external data**.
- An independent sensitive-data detector stays in place.
- The existing rule-based detector stays as the baseline.

**Jev is not integrated today.** If reviewing before integration, review the current code and state integration risks as *potential* risks. Do not invent Jev APIs or behaviours; check official Jev documentation when reviewing real integration code.

## Map of the current code (verify before citing; line numbers drift)

| Stage | Location |
|---|---|
| Input schema | `app/schemas/memory.py` → `MemoryInput` (content length 1..`MAX_CONTENT_LENGTH`, non-blank validator, `source` enum, `metadata: dict[str, Any] | None` unbounded) |
| Detectors | `app/security/detector.py` → `detect_prompt_injection`, `detect_sensitive_data`, registry `_DETECTOR_FUNCTIONS`, `scan_content` (exceptions become CRITICAL `detector_error` finding) |
| Internal finding model | `DetectorFinding` in `app/schemas/memory.py` (no confidence or provenance field; `risk_points` 0-100). **No separate normalization layer exists yet** |
| Scoring | `app/security/risk_scorer.py` → `calculate_risk`, `deduplicate_findings`, `DEFAULT_SEVERITY_WEIGHTS` |
| Policy | `app/security/policy_engine.py` → `evaluate_policy` (invalid score → BLOCK; any CRITICAL → BLOCK; thresholds from `app/core/config.py` `THRESHOLD_FLAG/QUARANTINE/BLOCK`, env-overridable) |
| Orchestration | `app/services/memory_service.py` → `MemoryService.process_memory` (try/except → fail-closed BLOCK), `_persist_to_db` (rollback + re-raise) |
| Persistence | `app/db/repository.py` → `MemoryRepository.save_trusted_memory / save_pending_review_memory / save_quarantined_memory / save_security_audit_event / review_quarantined_memory` |
| Tables | `app/db/models.py`: `trusted_memories`, `pending_review_memories`, `quarantined_memories`, `security_audit_events` (BLOCK stores `content_sha256` + `sanitized_evidence`, not raw content) |
| API | `app/api/routes/memory.py` (POST `/api/memories`, POST `/api/simulate` with no persistence, POST `/api/quarantine/{id}/review`, GET listing endpoints); app setup in `app/main.py` |
| Migrations | `alembic/versions/` |
| Tests | `tests/` (DB-backed: `test_db_integration.py`, `test_api_extensions.py`) |

Note: `docs/ARCHITECTURE.md` §5 still describes in-memory-only storage. The code uses PostgreSQL. Trust the code, and flag doc drift as INFORMATIONAL.

## Review procedure

1. **Scope.** Determine what to review: a diff (`git diff`, `git diff main...HEAD`), specific files, or the whole pipeline. State the scope at the top of the report.
2. **Read the code path end to end** for each stage involved. Don't review from summaries.
3. **Run checks** (below). For each suspected issue, try to produce evidence: a code trace with `file:line`, a failing or demonstrating test run against mocks or the test DB, or a `POST /api/simulate` request against a local dev server. Never use a production DB or live provider.
4. **Run the existing suite** and report actual results: `.venv/Scripts/python -m pytest tests/ -v`. DB-backed modules need PostgreSQL at `TEST_DATABASE_URL`, and their fixtures DELETE all memory-table rows, so confirm it's a disposable DB first. If you can't run something, say so.
5. **Write the report.** Verified findings and potential risks go in separate sections.

## Checks

### Input validation
- Every untrusted entry point validates through a Pydantic model (`MemoryInput`, `SimulationRequest`, `QuarantineReviewRequest`).
- Size and type limits: `content` length, `user_id`/`session_id` length, and `metadata` (currently unbounded in size and depth; assess impact).
- Malformed input → 422 with no stack trace; non-dict/non-model input to `process_memory` raises.
- Is the content that gets *stored* identical to the content that was *scanned*? (Normalization, decoding or truncation drift is a bypass class.)

### Jev integration (when present)
- Jev is called only for semantic detection, and its output feeds only into `DetectorFinding`s.
- Provider responses are parsed into a strict schema. Unknown or missing fields, wrong types and oversized payloads can't raise past the fail-closed boundary or produce an empty "clean" result.
- An empty or missing findings list from a *failed* call must not be treated the same as a successful "no findings".
- Timeouts are explicit and bounded. Retries are bounded. Blocking calls don't hang request threads.
- No API key in code, logs, exceptions, responses, `findings_json`, audit rows or the frontend. Keys come from the environment only; check `.env.example` contains placeholders only.
- Provider text (e.g. explanations) placed into `description`/`evidence` is treated as untrusted. It is persisted to JSONB and rendered by the frontend, so check for XSS and for raw secrets.
- Provider output cannot choose `Decision`, thresholds, weights or storage tier.
- Content is sent to a third party: check that the user approved the data-sharing implications and that sensitive-data redaction policy is decided.

### Finding normalization (when present)
- Deterministic mapping from provider labels/scores to `category`, `severity`, `risk_points`. Unknown labels map to a safe default (not LOW/0).
- **Severity is load-bearing**: CRITICAL forces BLOCK (`evaluate_policy`). Check for accidental downgrades (CRITICAL→HIGH) and unjustified upgrades that cause mass false BLOCKs.
- `risk_points` stays within 0-100 (schema enforces it; verify that a validation error is handled fail-closed).
- Provenance: `detector_name` distinguishes Jev findings from baseline findings, and dedupe (`detector_name, category, evidence`) doesn't collapse distinct findings or double-count identical ones.
- Evidence is redacted for secrets the same way `_redact` does for sensitive data.

### Risk scoring and policy
- Thresholds, severity weights and the critical override are unchanged unless explicitly requested and covered by tests (`tests/test_policy_engine.py`, `tests/test_risk_scorer.py`).
- The enum `Decision` values (`allow/flag/quarantine/block`) and their storage mapping are unchanged.
- Fail-closed paths are still reachable: invalid score → BLOCK; detector exception → CRITICAL; pipeline exception → BLOCK.
- Env-var threshold overrides (`_env_int`): assess whether misconfiguration (e.g. `THRESHOLD_FLAG` > `THRESHOLD_BLOCK`) is validated.

### Database trust boundaries
- Only `Decision.ALLOW` writes to `trusted_memories` in `process_memory`. Grep every `TrustedMemory(` / `save_trusted_memory` call site.
- FLAG → `pending_review_memories` only; QUARANTINE → `quarantined_memories` only; BLOCK → `security_audit_events` with hash, never raw content in a trusted table.
- `review_quarantined_memory` approval moves content into trusted memory. Check who can call `/api/quarantine/{id}/review` (authentication/authorization) and whether the reviewer identity is real or hard-coded.
- GET endpoints: can untrusted tiers' raw content be retrieved, and by whom?
- Audit content: `sanitized_evidence` concatenates finding evidence. Prompt-injection evidence is an unredacted snippet by design (`_safe_snippet`); assess whether dangerous payloads or secrets are stored unnecessarily.
- DB failures → rollback and BLOCK response (`_persist_to_db`); no partial writes across tiers.
- `/api/simulate` performs no writes (covered by `tests/test_api_extensions.py`).

### Reliability and fail-safe behaviour
Timeouts, network errors, rate limits, malformed responses, unexpected exceptions, retry storms, fallback-to-baseline behaviour, and full provider outage. For each: what `Decision` results, and can it ever be ALLOW because of the failure? Note the availability cost of fail-closed BLOCK-all; choosing between alternatives is a **user decision**, so present the trade-off.

### Regression
- No existing test removed, skipped, xfailed or loosened (`git diff -- tests/`).
- API contract unchanged: response models in `app/schemas/memory.py`, status codes (201 for ALLOW, 200 otherwise, 422 validation, 500 generic).
- Alembic migrations: any new migration reviewed for destructive operations.
- Baseline detector still present and registered.

### Also check
CORS configuration in `app/main.py`; secrets in tracked files (`git ls-files | xargs grep -nE "sk-|AKIA|BEGIN .*PRIVATE KEY"` and distinguish test fixtures from real keys); dependency additions in `requirements.txt`/`frontend/package.json`.

## Finding format

Severity: **CRITICAL** (untrusted content can reach trusted memory, policy bypass, or secret exposure, practically exploitable) · **HIGH** · **MEDIUM** · **LOW** · **INFORMATIONAL**.

```
### [SEVERITY] Title
- Status: VERIFIED | POTENTIAL RISK
- Location: path/to/file.py:LINE
- Explanation: what the code does and why it's a problem
- Evidence: code trace / test command + output / request + response (redacted)
- Impact: what an attacker or failure achieves
- Remediation: minimal, specific fix (no unrelated refactors)
```

Report structure: Scope → Summary table (counts by severity) → Verified findings (most severe first) → Potential risks → Test results actually run → Uncertainties / items needing confirmation.

**VERIFIED** requires a concrete code path you read plus evidence. Anything relying on assumptions about deployment, future Jev behaviour or unread code is a **POTENTIAL RISK**. Never present speculation as confirmed.

## Rules

1. Read source before every claim. Cite `file:line`. Never invent files, functions or results.
2. Never claim tests passed without running them and showing the output.
3. Review only; don't modify application code, tests, migrations, thresholds or config unless explicitly asked after the report.
4. Never delete or weaken security tests, and never suggest doing so.
5. Never print real secrets. Redact keys, tokens and user data in evidence.
6. No destructive DB operations; DB-backed tests only against a disposable `TEST_DATABASE_URL`.
7. No live Jev/provider calls, commits, pushes or deployments without explicit approval.
8. Keep remediation minimal and in scope.
9. State uncertainty explicitly.
