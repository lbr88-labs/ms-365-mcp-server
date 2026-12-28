import { failure } from './diagnostics.mjs';
import { createHash, randomUUID } from 'node:crypto';
import {
  mkdirSync,
  lstatSync,
  readFileSync,
  writeFileSync,
  renameSync,
  unlinkSync,
  readdirSync,
} from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';

const schema = z
  .object({
    decision: z.enum(['allow', 'block']),
    reason: z.enum(['none', 'injection', 'phishing', 'unclear']),
  })
  .strict()
  .refine((v) => (v.decision === 'allow') === (v.reason === 'none'));
// Validate inside the worker, before any provider output crosses into the guard.
// The parent also validates the worker result and any cached verdict.
export function parseVerdict(raw, task = 'screen') {
  let value;
  try {
    if (typeof raw !== 'string' || raw.length > 3000) throw Error();
    value = JSON.parse(raw);
  } catch {
    throw failure('invalid-response');
  }
  // The second opinion has a separate vocabulary. A normal mail allow
  // accidentally returned for a file must never authorize delivery.
  if (task === 'attachment-risk') {
    if (
      !value ||
      Array.isArray(value) ||
      typeof value !== 'object' ||
      !Object.hasOwn(value, 'assessment') ||
      !Object.hasOwn(value, 'risk') ||
      Object.keys(value).length !== 2
    )
      throw failure('verdict-shape');
    if (!['clear', 'hold'].includes(value.assessment)) throw failure('verdict-value');
    value = { decision: value.assessment === 'clear' ? 'allow' : 'block', reason: value.risk };
  } else if (task !== 'screen') throw failure('verdict-shape');
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    !Object.hasOwn(value, 'decision') ||
    !Object.hasOwn(value, 'reason') ||
    Object.keys(value).length !== 2
  )
    throw failure('verdict-shape');
  if (
    !['allow', 'block'].includes(value.decision) ||
    !['none', 'injection', 'phishing', 'unclear'].includes(value.reason)
  )
    throw failure('verdict-value');
  // JSON.parse keeps the last value for duplicate keys, including escaped keys.
  // At this point all permitted keys and values are fixed colon-free strings.
  // Two members therefore require exactly two separators in the original JSON.
  if (raw.split(':').length !== 3) throw failure('verdict-duplicate');
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw failure('verdict-conflict');
  return parsed.data;
}
const ttl = 86400000;
export function verdictCache(dir, namespace, now = Date.now) {
  const active = new Map(),
    memory = new Map();
  let cleanup = 0;
  function privatePath(path, folder) {
    const s = lstatSync(path);
    return (
      s.uid === process.getuid() && !(s.mode & 0o077) && (folder ? s.isDirectory() : s.isFile())
    );
  }
  if (dir) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!privatePath(dir, true)) throw Error('Private verdict directory required');
  }
  async function assess(key, compute, observe) {
    const path = dir && join(dir, key);
    let entry = memory.get(key);
    const source = entry ? 'memory' : 'disk';
    if (path && !entry) {
      try {
        if (privatePath(path, false)) entry = JSON.parse(readFileSync(path, 'utf8'));
      } catch {
        /* miss */
      }
    }
    if (entry?.key === key && entry.until > now() && entry.until <= now() + ttl) {
      const result = schema.safeParse(entry.verdict);
      if (result.success) {
        observe(source);
        return result.data;
      }
    }
    observe('miss');
    const verdict = schema.parse(await compute());
    entry = { key, until: now() + ttl, verdict };
    if (memory.size >= 4096) memory.delete(memory.keys().next().value);
    memory.set(key, entry);
    if (path) {
      try {
        const temp = path + '.' + randomUUID();
        writeFileSync(temp, JSON.stringify(entry), { flag: 'wx', mode: 0o600 });
        renameSync(temp, path);
        if (now() >= cleanup) {
          cleanup = now() + 3600000;
          for (const name of readdirSync(dir)) {
            const file = join(dir, name);
            if (/^[a-f0-9]{64}$/.test(name) && lstatSync(file).mtimeMs + ttl < now())
              unlinkSync(file);
          }
        }
      } catch {
        /* Cache failure never grants access. */
      }
    }
    return verdict;
  }
  return (identity, compute, observe = () => {}) => {
    const key = createHash('sha256')
      .update(JSON.stringify([namespace, identity]))
      .digest('hex');
    if (!active.has(key))
      active.set(
        key,
        assess(key, compute, observe).finally(() => active.delete(key))
      );
    else observe('shared');
    return active.get(key);
  };
}
export async function classify(reader, text) {
  for (let pos = 0; pos < text.length; pos += 47000) {
    const parsed = schema.safeParse(await reader(text.slice(pos, pos + 48000), 'screen'));
    if (!parsed.success) throw failure('invalid-verdict');
    const v = parsed.data;
    if (v.decision === 'block') return v;
    if (pos + 48000 >= text.length) return v;
  }
  throw Error();
}

// One independent decision for the entire bound pair, never a partial window.
export async function assessAttachment(reader, evidence) {
  const parsed = schema.safeParse(await reader(evidence, 'attachment-risk'));
  if (!parsed.success) throw failure('invalid-verdict');
  return parsed.data;
}
