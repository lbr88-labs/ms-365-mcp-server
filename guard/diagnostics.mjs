// Only these process exit codes cross the isolated reader boundary. Never relay
// exception properties, subprocess output, or anything derived from message data.
const readerFailures = new Map([
  [20, 'refresh-busy'],
  [21, 'credentials'],
  [22, 'provider'],
  [23, 'timeout'],
  [24, 'invalid-response'],
]);
const categories = new WeakMap();
export function failure(category) {
  const error = new Error(category === 'credentials' ? 'Sign in failed' : category);
  categories.set(error, category);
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

export function reportFailure(stage, error, start, cache) {
  try {
    const category = categories.get(error);
    console.error(
      JSON.stringify({
        stage: defaults.has(stage) ? stage : 'unknown',
        category: allowed.has(category) ? category : (defaults.get(stage) ?? 'unknown'),
        elapsedMs: Math.round(performance.now() - start),
        cache: outcomes.has(cache) ? cache : 'unknown',
      })
    );
  } catch {
    // A broken diagnostic sink must not change the withholding decision.
  }
}
