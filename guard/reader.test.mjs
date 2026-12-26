import test from 'node:test';
import assert from 'node:assert/strict';
import { runReader } from './reader.mjs';

test('reader only accepts screening verdicts and never a summary task', async () => {
  await assert.rejects(runReader('Meeting on Friday', 'summary'));
  await assert.rejects(runReader('Meeting on Friday', 'invoice'));
  await assert.rejects(runReader('Meeting on Friday', 'date'));
});
