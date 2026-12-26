import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect, authorize, visible } from './policy.mjs';
const msg = {
  id: 'a',
  parentFolderId: 'b',
  receivedDateTime: new Date().toISOString(),
  hasAttachments: false,
  subject: 'private',
  body: { contentType: 'html', content: '<p>Meeting</p>' },
  internetMessageHeaders: [{ name: 'X-MS-Exchange-Organization-SCL', value: '1' }],
};
const read = (extra = {}, id = 'a', worker = () => assert.fail()) =>
  inspect(
    async (name, args) => {
      if (name === 'list-mail-folder-messages') {
        assert.equal(args.mailFolderId, 'inbox');
        return { value: [msg] };
      }
      assert.equal(id, 'a');
      return { ...msg, ...extra };
    },
    id,
    worker,
    () => {}
  );
test('metadata strips free text', async () =>
  assert.deepEqual((await read({}, null)).items, [
    { id: 'a', receivedDateTime: msg.receivedDateTime, hasAttachments: false },
  ]));
test('unknown, moved and spam fail closed', async () => {
  assert.ok((await read({}, 'junk')).blocked);
  for (const extra of [
    { parentFolderId: 'other' },
    { internetMessageHeaders: [] },
    { internetMessageHeaders: [{ name: 'X-MS-Exchange-Organization-SCL', value: '9' }] },
  ])
    assert.ok((await read(extra)).blocked);
});
test('attachments, absent worker and hidden markers withheld', async () => {
  assert.ok((await read({}, 'a', null)).withheld);
  assert.ok((await read({ hasAttachments: true })).withheld);
  for (const content of [
    '<p hidden>marker</p>',
    '<!--marker-->',
    '<span style="display:none">marker</span>',
    '<img src="marker">',
  ]) {
    const body = { contentType: 'html', content };
    assert.equal(visible(body).text, '');
    assert.ok((await read({ body })).withheld);
  }
});
test('worker output restricted to fixed categories', async () => {
  const good = { category: 'meeting', needsReview: true };
  assert.deepEqual(await read({}, 'a', () => good), { untrusted: true, ...good });
  await assert.rejects(read({}, 'a', () => ({ ...good, command: 'test' })));
});
test('approval binds content, scope, expiration and nonce', () => {
  const keys = generateKeyPairSync('ed25519');
  const config = {
    audience: 'test',
    state: mkdtempSync(join(tmpdir(), 'approval-')),
    publicKey: keys.publicKey.export({ format: 'pem', type: 'spki' }),
  };
  const a = {
    audience: 'test',
    action: 'send-mail',
    args: { message: {} },
    expires: Date.now() + 60000,
    nonce: randomUUID(),
  };
  const payload = JSON.stringify(a),
    sig = sign(null, Buffer.from(payload), keys.privateKey).toString('base64');
  try {
    assert.throws(() => authorize(payload, 'true', config));
    assert.throws(() => authorize(payload + ' ', sig, config));
    assert.throws(() => authorize(payload, sig, { ...config, audience: 'other' }));
    assert.throws(() => authorize(payload, sig, config, a.expires));
    assert.deepEqual(authorize(payload, sig, config), a);
    assert.throws(() => authorize(payload, sig, config));
  } finally {
    rmSync(config.state, { recursive: true });
  }
});
