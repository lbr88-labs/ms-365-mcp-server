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
