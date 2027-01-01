/**
 * Approval-reason rules. Mirrors app/schemas/memory.py::approval_reason_problem
 * so the UI and the API agree. UI hint only: the server is authoritative.
 */
export const MIN_APPROVAL_REASON_LENGTH = 10;
const MIN_REASON_LETTERS = 3;
const MIN_REASON_DISTINCT_CHARS = 4;

const REASON_FILLER_WORDS = new Set([
  'a', 'an', 'the', 'it', 'is', 'this', 'that', 'to', 'me', 'i', 'all', 'ok', 'okay', 'k',
  'fine', 'good', 'great', 'looks', 'look', 'seems', 'lgtm', 'yes', 'yep', 'yeah', 'sure',
  'approve', 'approved', 'approving', 'accept', 'accepted', 'release', 'released', 'allow',
  'allowed', 'done', 'na', 'n', 'none', 'nothing', 'no', 'reason', 'reasons', 'because',
  'test', 'testing', 'tested', 'asdf', 'qwerty', 'foo', 'bar', 'baz', 'tbd', 'todo',
  'placeholder', 'lorem', 'ipsum', 'dolor', 'sit', 'amet', 'x', 'xx', 'xxx', 'etc',
  'whatever', 'misc', 'see', 'above', 'below', 'same', 'as', 'before', 'per', 'notes', 'note',
  'text',
]);

/** Remove invisible format characters (zero-width etc.) and trim. */
export function normalizeReviewerNotes(value: string): string {
  return value.replace(/\p{Cf}/gu, '').trim();
}

/** Why the reason is not acceptable, or null if it is. */
export function approvalReasonProblem(value: string): string | null {
  const text = normalizeReviewerNotes(value);
  if (!text) return 'A reason is required.';
  if ([...text].length < MIN_APPROVAL_REASON_LENGTH) {
    return `Use at least ${MIN_APPROVAL_REASON_LENGTH} characters.`;
  }
  if ((text.match(/\p{L}/gu) ?? []).length < MIN_REASON_LETTERS) {
    return 'Use words, not only punctuation, digits or symbols.';
  }
  const distinct = new Set((text.match(/[\p{L}\p{N}]/gu) ?? []).map((c) => c.toLowerCase()));
  if (distinct.size < MIN_REASON_DISTINCT_CHARS) {
    return 'Avoid repeated characters or patterns.';
  }
  const words = (text.match(/[\p{L}\p{N}]+/gu) ?? []).map((w) => w.toLowerCase());
  if (!words.some((w) => !REASON_FILLER_WORDS.has(w))) {
    return 'Explain the decision; filler such as "ok" or "looks good" is not enough.';
  }
  return null;
}
