import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { verdictCache } from './verdict.mjs';
test('private persistent verdicts contain no mail, expire and respect mailbox and policy', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'verdict-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let n = 0,
    now = Date.now();
  const ask = (namespace) =>
    verdictCache(
      dir,
      namespace,
      () => now
    )('private message content', () => {
      n++;
      return { decision: 'allow', reason: 'none' };
    });
  await ask('mailbox1-v1');
  await ask('mailbox1-v1');
  assert.equal(n, 1);
  const file = join(dir, readdirSync(dir)[0]);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.doesNotMatch(readFileSync(file, 'utf8'), /private|mailbox/);
  await ask('mailbox2-v1');
  await ask('mailbox1-v2');
  now += 86400001;
  await ask('mailbox1-v1');
  assert.equal(n, 4);
});
