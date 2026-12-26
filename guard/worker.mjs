import { execFile } from 'node:child_process';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('./classifier.py', import.meta.url));
const labels = new Map([
  ['M', 'meeting'],
  ['I', 'invoice'],
  ['S', 'support'],
  ['O', 'other'],
]);

export function classify(text) {
  return new Promise((resolve, reject) => {
    const python = process.env.GUARD_CLASSIFIER_PYTHON;
    if (!isAbsolute(python) || !text || Buffer.byteLength(text) > 24000) return reject(Error());
    const child = execFile(
      python,
      ['-ISB', script],
      {
        env: {},
        cwd: '/',
        timeout: 3000,
        killSignal: 'SIGKILL',
        maxBuffer: 256,
        encoding: 'buffer',
      },
      (error, stdout, stderr) => {
        const category = labels.get(stdout.toString('utf8'));
        if (error || stderr.length || !category) return reject(Error());
        resolve({ category, needsReview: true });
      }
    );
    child.stdin.on('error', () => reject(Error()));
    child.stdin.end(text);
  });
}
