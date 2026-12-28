// Only these process exit codes cross the isolated reader boundary. Never relay
// exception properties, subprocess output, or anything derived from message data.
const readerFailures = new Map([
  [20, 'refresh-busy'],
  [21, 'credentials'],
  [22, 'provider'],
  [23, 'timeout'],
  [24, 'invalid-response'],
  [25, 'verdict-shape'],
  [26, 'verdict-value'],
  [27, 'verdict-conflict'],
  [28, 'verdict-duplicate'],
]);
const categories = new WeakMap();
// Only internal failures may contribute fixed, non-content attachment diagnostics.
const diagnostics = new WeakMap();
const codes = new Set([
  'review-format',
  'review-link-cue',
  'review-credential-or-payment',
  'review-instruction',
  'review-phishing',
  'review-unclear',
  'review-injection',
  'review-limit',
  'kind-item',
  'kind-reference',
  'kind-unavailable',
  'inline-missing',
  'inline-invalid',
  'size-missing',
  'size-invalid',
  'size-nonpositive',
  'name-missing',
  'name-invalid',
  'name-unsafe',
  'name-extension',
  'name-length',
  'mime-missing',
  'mime-malformed',
  'transfer-integrity',
  'mime-other',
  'mime-parameters',
  'pdf-linearization',
  'pdf-uri-action',
  'pdf-link-target',
  'pdf-link-authentication',
  'auth-alignment-evidence',
  'auth-alignment-mismatch',
  'auth-from-duplicate',
  'auth-from-mismatch',
  'auth-from-missing',
  'auth-hop-unverified',
  'auth-ingress-missing',
  'auth-provider-hold',
  'auth-reply-to',
  'auth-report-invalid',
  'auth-report-missing',
  'auth-report-policy',
  'auth-resent',
  'auth-result-duplicate',
  'auth-result-error',
  'auth-result-extra',
  'auth-result-fail',
  'auth-result-incomplete',
  'auth-result-malformed',
  'auth-result-missing',
  'auth-result-nonpass',
  'auth-result-untrusted',
  'position-adjacent',
  'position-same-hop',
  'position-prior-hop',
  'position-multiple-ingress',
  'auth-score-conflict',
  'auth-score-missing',
  'auth-score-policy',
  'auth-sender-format',
  'auth-sender-mismatch',
  'pdf-embedded-file',
  'pdf-form-fields',
  'pdf-revisions',
  'pdf-encrypted',
  'pdf-external-link',
  'pdf-action',
  'pdf-file-reference',
  'pdf-form',
  'form-dynamic',
  'form-structure',
  'form-settings',
  'form-appearance',
  'form-resources',
  'pdf-review-restriction',
  'pdf-restricted-object',
  'transfer-mime',
  'transfer-encoding',
  'pdf-header',
  'pdf-eof',
  'pdf-reader',
  'pdf-pages',
  'pdf-objects',
  'pdf-text',
  'pdf-output',
  'metadata-limit',
  'lookup-missing',
  'lookup-duplicate',
]);
export function attachmentDetails(error) {
  const details = diagnostics.get(error);
  return details ? { details } : {};
}
export function failure(category, details = []) {
  const error = new Error(category === 'credentials' ? 'Sign in failed' : category);
  categories.set(error, category);
  const safe = details.filter((code) => codes.has(code));
  if (safe.length) diagnostics.set(error, safe);
  return error;
}
export function exitCode(error) {
  for (const [code, category] of readerFailures)
    if (category === categories.get(error)) return code;
  return 1;
}
export function workerFailure(error) {
  return failure(
    error.killed && error.signal === 'SIGKILL'
      ? 'timeout'
      : (readerFailures.get(error.code) ?? 'worker')
  );
}

const defaults = new Map([
  ['preflight', 'upstream'],
  ['headers', 'invalid-input'],
  ['fetch', 'upstream'],
  ['fields', 'upstream'],
  ['input', 'invalid-input'],
  ['cache', 'cache-error'],
  ['reader', 'worker'],
  ['attachment-review', 'worker'],
  ['text', 'upstream'],
  ['revalidate', 'upstream'],
  ['attachment', 'withheld'],
]);
const fileCategories = new Set([
  'unsupported-file',
  'size-limit',
  'pdf-policy',
  'no-readable-text',
  'pdf-parse-failed',
  'parser-unavailable',
  'file-screening',
  'delivery-unavailable',
  'attachment-unavailable',
]);
export function attachmentReason(error, stage) {
  const category = categories.get(error);
  if (fileCategories.has(category)) return category;
  if (category === 'revision') return 'message-binding';
  if (category === 'excluded') return 'message-withheld';
  return stage === 'attachment' ? 'attachment-unavailable' : 'screening-unavailable';
}
const allowed = new Set([
  ...fileCategories,
  ...readerFailures.values(),
  'worker',
  'revision',
  'excluded',
  'too-large',
  'invalid-verdict',
]);
const outcomes = new Set(['unused', 'miss', 'memory', 'disk', 'shared', 'error']);

// The caller needs a bounded cause even when no stderr history is retained.
export function screeningDetails(stage, error) {
  const category = categories.get(error);
  const label = allowed.has(category) ? category : (defaults.get(stage) ?? 'unknown');
  return [defaults.has(stage) ? stage : 'unknown', label];
}

export function reportFailure(stage, error, start, cache) {
  try {
    const [phase, category] = screeningDetails(stage, error);
    console.error(
      JSON.stringify({
        stage: phase,
        category,
        elapsedMs: Math.round(performance.now() - start),
        cache: outcomes.has(cache) ? cache : 'unknown',
      })
    );
  } catch {
    // A broken diagnostic sink must not change the withholding decision.
  }
}
