import { failure, workerFailure } from './diagnostics.mjs';
import { parseVerdict } from './verdict.mjs';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export function runReader(text, task = 'screen') {
  if (!['screen', 'attachment-risk'].includes(task)) return Promise.reject(Error());
  const env = {};
  for (const key of [
    'GUARD_AI_MODEL',
    'GUARD_AI_PROVIDER',
    'GUARD_AI_DIR',
    'GUARD_AI_AUTH',
    'GUARD_AI_KEY',
  ])
    if (process.env[key]) env[key] = process.env[key];
  return new Promise((resolve, reject) => {
    const child = execFile(
      process.execPath,
      [fileURLToPath(new URL('./reader/run.mjs', import.meta.url))],
      { env, cwd: '/', timeout: 30000, killSignal: 'SIGKILL', maxBuffer: 8192 },
      (err, out) => {
        if (err) return reject(workerFailure(err));
        try {
          resolve(parseVerdict(out));
        } catch {
          reject(failure('invalid-response'));
        }
      }
    );
    child.stdin.on('error', () => reject(Error()));
    child.stdin.end(JSON.stringify({ text, task }));
  });
}
