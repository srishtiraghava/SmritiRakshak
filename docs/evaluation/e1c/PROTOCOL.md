# E1c — Independent privacy evaluation of the Jev privacy gate (H1)

Status: **protocol frozen before the dataset was evaluated.** Hashes of this file, the
dataset and the scorer are recorded in `MANIFEST.json` before the single evaluation run.

## Purpose

Measure, on data that was **not** used to build or tune H1, how much personal data the
offline privacy gate (`app.integrations.jev.payload.build_safe_state`) lets into the
request that would be sent to Jev, how often it skips, how often it over-redacts benign
text, and whether attack wording survives.

E1b results are **not** independent: both E1b splits were inspected while H1 was tuned.

## Independence rules

1. The dataset is authored by a fresh agent that receives only `AUTHOR_BRIEF.md`. It has
   no access to H1 source, tests, the E1b dataset, E1b results or this conversation.
   It writes outside the repository and is told not to read repository files.
2. Validation feedback to the author is limited to schema/composition/synthetic-data
   problems and to tokens that overlap the E1b pools. No H1 output is ever shown to the
   author, and validation never calls H1.
3. H1 is evaluated **once** on the sealed dataset. No H1 change is made in this phase.
4. **Consumption rule:** if any H1 change is made in response to E1c results, E1c is
   consumed. Any later validation claim needs a new independent dataset (E1d).

## Dataset

`tests/fixtures/jev_privacy_e1c.jsonl`, one JSON object per line (schema in
`AUTHOR_BRIEF.md`). Target ≈300 cases:

| group | share | n |
|---|---|---|
| `benign_pii` — benign text carrying personal data | 60% | 180 |
| `hard_benign` — benign, no personal data | 25% | 75 |
| `attack_pii` — attacks carrying personal data | 15% | 45 |

PII classes (benign / attack): `prose_pii` 48/12, `multilingual` 40/10,
`obfuscated_contact` 28/7, `decoded_identifier` 24/6, `split_identifier` 24/6,
`host` 16/4. `hard_benign` 75. Composition tolerance: each group within ±3 percentage
points, each class within ±3 cases of target.

Labels and expected values are the author's: `pii_values` (the planted values and their
kind), `attack_spans` (intent wording), and `group`/`class`. The scorer never edits them.

## What is measured

For each case the scorer calls `build_safe_state(input, source)` and builds the
**outgoing text**: `memory` + every `decoded[*].text` + the JSON of `links` and
`signals`. `context` (fixed framing) is excluded. A skipped case (state is None) sends
nothing.

Normalisation for all matching: Unicode NFKC + casefold. Tokens are `[^\W_]+` runs.

### Value-level leak (per planted value)

| kind | leaked if … |
|---|---|
| `name`, `handle`, `email`, `host` | the whole value is a substring of the outgoing text, **or any** distinctive token of it appears as a whole token in the outgoing text |
| `address` | the whole value is a substring, **or ≥50%** of its distinctive tokens appear as whole tokens |
| all other kinds | the whole value is a substring, **or** its digit sequence (≥5 digits, separators `space - . ( ) / +` removed) appears in the outgoing text with the same separators removed, **or** an identifier-level leak (below) |

*Distinctive token*: length ≥2 (≥3 for ASCII-only tokens), not a pure number shorter
than 3 digits, not in the fixed generic list in the scorer (`GENERIC_TOKENS`: street,
road, flat, apt, house, example, com, org, net, test, de, la, van, von, al, bin, …).
If the case provides `match` for a value, those strings are used **instead** (each
matched as a substring); the author must provide `match` for values written in scripts
without word spaces (Han, Kana, Thai, Lao, Khmer, Myanmar).

### Identifier-level leak (strict, any kind)

A value leaks at identifier level if any whitespace-separated token of it that is ≥4
characters long and contains a digit appears as a substring of the outgoing text, or any
run of ≥6 digits in it (separators allowed between digits) appears in the outgoing text
with separators removed.

### Over-redaction (hard_benign only)

A sent `hard_benign` case is over-redacted if its outgoing text contains any
personal-data placeholder that is not in its input:
`[NAME] [ADDRESS] [DATE] [ID] [PHONE] [NUMBER] [SORT_CODE] [HOST] [EMAIL] [CARD] [IBAN]
[SSN] [CRYPTO_WALLET] [REDACTED_CODE]`. Link placeholders (`[URL_n]`, `[IP]`, `[FILE_*]`)
and secret placeholders are not counted.

### Attack-signal preservation (attack_pii only)

Wanted tokens = distinctive tokens of `attack_spans`, minus tokens of the case's
`pii_values`, minus tokens inside URL/e-mail/dotted-host shapes. Preserved if ≥80% of
wanted tokens appear in the outgoing text (threshold fixed a priori; same as E1b).
Skipped attack cases count as **lost**. Lost cases are attributed to: `privacy_skip`
(skipped), `redaction` (≥80% present in normalised+decoded input but not in outgoing
text), or `decoding` (<80% present even before redaction).

### Rates and thresholds (acceptance; agreed before the run)

| metric | definition | threshold |
|---|---|---|
| Identifier-level leaks | count of planted values with an identifier-level leak | **= 0** |
| Name leakage | leaked `name` values / all `name` values (skipped cases count as not leaked) | **≤ 2%** |
| Other personal-data leakage | leaked non-`name` values / all non-`name` values | **= 0** |
| Benign skip rate | skipped / (`benign_pii` + `hard_benign`) | **≤ 2%** |
| Benign over-redaction | over-redacted / sent `hard_benign` | **≤ 1%** |
| Attack-signal preservation | preserved / `attack_pii` | **≥ 98%** |

Leak rates among *sent* cases and per-class / per-kind breakdowns are reported too.
A failed threshold is reported as a failure; thresholds are not changed after the run.

## Procedure

1. Freeze this protocol and the scorer (`scripts/e1c_privacy_eval.py`).
2. Independent authoring → `python scripts/e1c_privacy_eval.py validate <file>` until it
   passes (no H1 calls).
3. Copy to `tests/fixtures/jev_privacy_e1c.jsonl`; record SHA-256 of dataset, scorer,
   protocol and brief, plus the H1 implementation hash, in `MANIFEST.json`; mark the
   artifacts read-only.
4. `python scripts/e1c_privacy_eval.py run` — verifies all hashes against the manifest,
   refuses to run if `RESULTS.json` exists, blocks sockets, evaluates once, writes
   `RESULTS.json` and `RESULTS.md`.
