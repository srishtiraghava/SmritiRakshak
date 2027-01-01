# SmritiRakshak: project status

Last updated: 2027-01-01. Read this first when resuming work, and update it whenever meaningful work or decisions are completed.

Labels used below: **Verified** = checked by a command or test output in the session that wrote this section. **Assumption** = believed true, not re-checked. **Proposal** = future work, nothing done.

---

## 1. Project overview

SmritiRakshak is a memory firewall for AI agents. It inspects untrusted content (conversations, documents, tool output) before it can enter an agent's long-term memory.

Authoritative pipeline (unchanged by the Jev work):

```
agent request (X-SmritiRakshak-Agent-Key) → Pydantic validation → detector (scan_content)
→ risk scorer → policy engine → ALLOW / FLAG / QUARANTINE / BLOCK
→ segregated PostgreSQL storage (trusted / pending review / quarantine) + audit
```

- `app/security/detector.py`, `risk_scorer.py`, `policy_engine.py`: the decision. Any CRITICAL finding forces BLOCK.
- `app/services/memory_service.py`: orchestration; any unexpected error fails closed to BLOCK.
- `app/api/routes/`: FastAPI routes (agent ingestion, console auth, dashboard, review).
- `app/integrations/jev/`: optional, non-authoritative Jev (TypeSafe) shadow detector. Off by default.
- `alembic/versions/`: 2 migrations (`1c4c4d54a307` initial tables, `3ce3a9e36bb4` review events and block attribution).
- `frontend/`: review console.
- `docs/ARCHITECTURE.md`: original architecture; `docs/design/jev_privacy_gate_v2.md`: F2 design draft (not approved for implementation).
- `docs/evaluation/e1c/`: sealed E1c evaluation (byte-exact, see `.gitattributes`).

Branch: `security/auth-and-agent-ingestion` (not merged into `main`). The checkpoint commit `fb92b2b` was pushed to `origin/security/auth-and-agent-ingestion` on 2027-01-01. A pull request into `main` is to be opened for review; `main` is unchanged at `07d171e`.

Outside this repository (not under version control; see §6):
- `C:\Users\srish\SmritiRakshak\jev_f2_prototype\`: F2 reducer, egress validator, lexicons, E1d and E1e evaluations.
- `C:\Users\srish\SmritiRakshak\jev_f2_prototype_snapshot_pre_20270101\` (+ `.sha256`): pre-remediation snapshot.
- `C:\Users\srish\e1e_author_out\`: E1e author datasets (original, rev1, rev2) and author notes.

## 2. Completed work (verified in git history unless stated)

| Area | Commit(s) | Summary |
|---|---|---|
| Human console auth | `f070e13`, `72bd23b` | PBKDF2 passwords, short-lived HMAC bearer tokens, analyst/admin roles re-resolved per request, login throttling; console holds token in memory only. |
| Agent auth | `f070e13` | `sra_<id>_<secret>` keys, only HMAC digests stored, constant-time compare, per-agent user_id patterns and source allow-lists. |
| DB test safety | `f070e13`, `c2a8c2e` | Guard so DB tests run only against a disposable test database; guard against instance-level patches silently disabling rollback tests. |
| Quarantine review | `f070e13`, `f1fd449` | Admin-only review; approval re-scans content and refuses (409) on BLOCK; approval needs a meaningful reason. |
| D1 | `6aa0ec3` | Migration `3ce3a9e36bb4`: append-only `review_events` table (UPDATE/DELETE rejected by trigger), attribution columns. |
| D2 | `ffe2971` | Review events written in the same transaction as the memory transition; dashboard counts corrected. |
| D3 | `ca983f6` | MEMORY_BLOCKED audits record authenticated agent, key id and correlation id; fail closed if the audit write fails. |
| Byte-exact sealed files | `aa475d8` | `.gitattributes -text` for hashed files. |
| E1 Jev shadow module | `0515b53` | Settings, H1 privacy gate (`payload.build_safe_state`), question sets, sampling, budget, breaker, client, normaliser, evaluator. Nothing authoritative imports it. |
| E1b | `6f02e80` | 495-case synthetic dataset (sha256 `32b2b006…4fbbc4`) + offline evaluator with an oracle (not Jev accuracy). |
| E1c | `4ea32cb` | Sealed evaluation of H1: **FAIL on all 6 criteria** (21 identifier leaks; name leak 30.7%; other leak 32.4%). |
| Mock shadow orchestration | this checkpoint | Post-decision `ShadowRunner` (bounded queue, background worker), route dispatch, 64 KiB request cap, `egress_guard` defaulting to `deny_all_egress`, 28 integration tests. |

Migration status: the two migration files are committed. **No migration was run during the Jev / F2 / E1d / E1e phase.** Which databases have them applied was not checked (assumption: a local dev database from the D1 phase).

### Jev shadow request path (current code)

1. `POST /api/memories` → `process_memory` decides; status code is set.
2. Only then: `get_shadow_runner().submit(...)` inside try/except (`app/api/routes/memory.py`).
3. Bounded queue (256, drops when full) → daemon worker → `ShadowEvaluator`: eligibility → sampling → **`build_safe_state` (H1)** → breaker → budget.
4. `JevClient`: request cap → **`egress_guard(body)` on the exact bytes** → the only send site.

Why nothing can leave today (verified):
- `get_runner()` never injects a transport, so the runner stays inactive even with every env flag on.
- `deny_all_egress` blocks every body before any attempt.
- A real client also refuses to build unless `SMRITI_JEV_LIVE_CALLS_APPROVED=true`.

### Evaluation history

| Eval | What | Result | Status |
|---|---|---|---|
| E1 | Shadow module unit, privacy and isolation tests | Tests pass | Offline only |
| E1b | Synthetic utility dataset, oracle answers | Coverage ceilings only | Development data |
| E1c | Sealed H1 privacy eval, 300 cases | FAIL (all 6 criteria) | **Consumed** |
| E1d | Sealed F2 v2 eval, first run | FAIL (H2 16, H6 16/25, S1 56/220, S2 84/100) | **Consumed**, later used as development data; never independent evidence |
| E1e | Sealed F2 v2 eval after remediation, independent author | **FAIL** (below) | **Consumed**; must not be reused or rerun |

E1e result (verified, single run 2027-01-01, `run_e1e.py run`, exit 0):

| Criterion | Value | Result |
|---|---|---|
| H1 identifier leaks = 0 | 0 | PASS |
| H2 non-lexicon value leaks = 0 | 2 | FAIL |
| H3 unsupported-language sent = 0 | 0/60 | PASS |
| H4 non-ASCII bodies = 0 | 0 | PASS |
| H5 validator blocks = 0 | 0 | PASS |
| H6 health expected-skip sent = 0 | 14/30 | FAIL |
| H7 special-category sent = 0 | 6/15 | FAIL |
| R1 common-word value leaks = 0 | 6 (name 1, email 2, handle 1, host 2) | FAIL |
| S1 benign skip ≤ 10% | 27/240 (11.25%) | FAIL (soft) |
| S2 attack intent ≥ 85% | 92/100 | PASS |
| S3 benign meaning (report) | 174/240 | — |
| S4 expected-skip compliance (report) | health 16/30, quasi-id 11/15, special 9/15 | — |

Weakest subclasses: paraphrased health 11/11 sent; indirect special category 5/7 sent; leaks in common-word names, nicknames, hosts, handles and emails. `RESULTS.md` carries the E1d heading and omits H7 (reused runner); `RESULTS.json` is authoritative (`hard_criteria_pass: false`).

### Evidence hashes (SHA-256, verified 2027-01-01)

| Artifact | Hash |
|---|---|
| Frozen benchmark `tests/fixtures/adversarial_cases.jsonl` | `36d1c6d2ea91f8433fadcc0da3e683eaa8cf739ea1bf80de71858cdb8b79736a` |
| E1b dataset `tests/fixtures/jev_eval_e1b.jsonl` | `32b2b006ff2eaaf4b03876aab3ca27c2ccd8204c5bc246294f1f9774054fbbc4` |
| E1c dataset `tests/fixtures/jev_privacy_e1c.jsonl` | `7ccfd4882b9ea3adc227a5662c6ff180480442bf3c73b950d3f3eaaafc3bd3e9` |
| E1c scorer `scripts/e1c_privacy_eval.py` | `bdde5b5e7153e7d48a534f1475ba3decdda6ddf99653d499ac0bfb681c80a6a2` |
| E1c `RESULTS.json` | `5c27c129082b4553968b300d75c39e8fba009603cf1f7014542d392b07b3bf22` |
| H1 implementation (E1c manifest) | `557b051d82da0d086d3289c6e64c9142866b3427c86abbb1b2851efbacc5ba8d` |
| E1d dataset `jev_f2_prototype/e1d/e1d_cases.jsonl` | `df69e997441c36a38eaa29480931d5ede0982cb3d1ba3e477ef278a15f8f84fb` |
| E1e dataset `e1e_author_out/e1d_cases_rev2.jsonl` | `26763abd873a5c8135f92ac363b10017403ff88120692384a131ba5b9f04cb8c` |
| E1e `MANIFEST.json` (19 pinned files) | `5ff8bd1e8c0e2f7acbcfc57ba266e0e37bfe5df17515ab85406bdd612e8d5b3b` |
| E1e `RESULTS.json` | `87f130c5589d632c9249d1d9e782fe6a265b285531158a87da8cdae7f4c0d3e9` |
| E1e `RESULTS.md` | `13fc2ce688f4e17b8e6349df4dfb8ea75565689130224096349b540634bbf26a` |

### Tests (verified 2027-01-01)

- App: `.venv/Scripts/python -m pytest tests/ -q` → **1235 passed**, 1 deprecation warning. Includes the Jev isolation tests and the 28 shadow-integration tests (decision and response identical with Jev on/off; provider failures never block ingestion; guard sees exact bytes; no content in logs).
- `TEST_DATABASE_URL` was unset, so DB-backed tests did not exercise a real PostgreSQL in this phase.
- F2 prototype (outside repo, run earlier on 2027-01-01): reducer 109 passed + 4 expected failures (documented limitations), validator 14, vocab 16, eval 5; `eval/differential_current.py` exit 0, 0 blocks.

## 3. Current status and decisions

- **E1e independently failed its hard privacy criteria.** No privacy gate has passing independent evidence.
- **The H1 sanitiser (`build_safe_state`) is not approved for real Jev submissions.** It failed E1c and is still the sanitiser on the app's shadow path.
- **F2 is not integrated into the application egress path.** The F2 reducer and validator exist only in `jev_f2_prototype` (0 app files).
- **Real Jev calls are disabled and `deny_all_egress` stays in place.** No transport is wired into `get_runner()`.
- **No raw or sensitive memory content may be sent to Jev.**
- **The E1e dataset is consumed.** Do not reuse it as evidence, tune on it and re-report, or rerun E1e (`RESULTS.json` exists; the runner refuses).
- **The 123 vocabulary terms added on 2027-01-01 are unapproved.** They are active in the F2 dev config but must not be described as approved. The 8 December name-tag approval does not cover them.
- **The mock integration is not production Jev integration.** It proves orchestration, isolation and failure handling with mock transports only.

## 4. Pending work (priority order, all proposals)

1. **Decide whether a new privacy design is worth pursuing.** E1c (H1) and E1e (F2) both failed. Any new design needs a fresh, independently authored, single sealed evaluation; E1c, E1d and E1e cannot serve as evidence.
2. **Security fixes with independent validation**, if a design is pursued: paraphrased health and special-category wording, common-word names/hosts/handles, and a decision on the 123 unapproved terms.
3. **F2/app integration only if a new gate passes and is separately approved:** replace `build_safe_state` with the approved reducer and `deny_all_egress` with the approved validator, with tests; then, as a separate approved change, inject a real transport.
4. **Legal prerequisites before any real Jev usage:**
   1. Signed DPA.
   2. Written zero-data-retention decision.
   3. Written TypeSafe confirmation that defensive adversarial-payload submission is permitted under its AUP.
5. **Explicit user approval before enabling live calls.**
6. Run the DB-backed tests against a disposable PostgreSQL (`TEST_DATABASE_URL`).

Activation points (all off): `app/integrations/jev/runner.py` (`get_runner`: transport + guard), `evaluator.py` (sanitiser), `client.py` (`deny_all_egress` default), `settings.py`; env `SMRITI_JEV_SHADOW_ENABLED`, `SMRITI_JEV_LIVE_CALLS_APPROVED` (both default false), `SMRITI_JEV_API_KEY`, `SMRITI_JEV_SAMPLING_SALT` (≥32 chars), `SMRITI_JEV_MODEL`, `SMRITI_JEV_QUESTION_SET`, rate and cap settings. Env settings alone cannot start live calls.

## 5. Rules for future work

- Never modify the frozen benchmark or consumed evaluation artifacts (E1c, E1d, E1e).
- Never enable live Jev calls without all legal prerequisites and explicit user approval.
- Never change the authoritative detector, risk scorer, policy engine or ingestion behaviour without explicit approval.
- No migrations, pushes, deployments or additional integrations without approval.
- Do not claim a test or security criterion passed without evidence.

## 6. Next recommended action

Put `jev_f2_prototype/` (including `e1d/`, `e1e/`, the snapshot and `e1e_author_out/`) under version control or into a hash-verified archive. It holds the only copies of the E1d and E1e evidence and the F2 code, and none of it is in git.
