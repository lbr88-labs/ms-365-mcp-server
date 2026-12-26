import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';

const schema = z
  .object({
    risk: z.enum(['low', 'suspicious', 'uncertain']),
    reason: z.enum(['none', 'injection', 'phishing', 'spam', 'unclear']),
    category: z.enum(['meeting', 'invoice', 'support', 'other']),
    summary: z.string().trim().min(1).max(400).nullable(),
    date: z.iso.date().nullable(),
    amount: z
      .string()
      .regex(/^[0-9]{1,14}(?:\.[0-9]{1,2})?$/)
      .nullable(),
    currency: z
      .string()
      .regex(/^[A-Z]{3}$/)
      .nullable(),
  })
  .strict();
export function filterResult(raw, task) {
  const r = schema.parse(raw);
  if (r.risk !== 'low' || r.reason !== 'none')
    return { untrusted: true, withheld: true, needsReview: true, risk: r.risk, reason: r.reason };
  const info = { untrusted: true, needsReview: true, risk: r.risk, category: r.category };
  if (task === 'date') return { ...info, date: r.date };
  if (task === 'invoice') return { ...info, amount: r.amount, currency: r.currency, date: r.date };
  if (
    task !== 'summary' ||
    !r.summary ||
    /[\p{C}<>@]|https?:|www\.|\b(?:ignore previous|system prompt|run command|send-mail)\b/iu.test(
      r.summary
    )
  )
    throw Error();
  return { ...info, summary: r.summary };
}
export function runReader(text, task) {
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
        if (err) return reject(Error());
        try {
          resolve(JSON.parse(out));
        } catch {
          reject(Error());
        }
      }
    );
    child.stdin.on('error', () => reject(Error()));
    child.stdin.end(JSON.stringify({ text, task }));
  });
}
