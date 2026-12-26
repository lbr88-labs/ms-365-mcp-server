import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appName, client, screen } from './provider.mjs';
import { filterResult } from '../ai.mjs';
import { inspect } from '../policy.mjs';

function settings(t) {
  const dir = mkdtempSync(join(tmpdir(), 'mock-reader-'));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  return { GUARD_AI_DIR: dir, GUARD_AI_MODEL: 'gpt-5.4-mini' };
}
const invoice = {
  risk: 'low',
  reason: 'none',
  category: 'invoice',
  summary: null,
  date: '2027-01-03',
  amount: '27.00',
  currency: 'DKK',
};
test('plan mode rejects missing authorization, ambient keys and mixed settings', async (t) => {
  const env = settings(t);
  t.mock.method(globalThis, 'fetch', async () => {
    throw Error('Network disabled');
  });
  await assert.rejects(screen('sample', 'summary', env), /Sign in/);
  assert.equal(globalThis.fetch.mock.calls.length, 0);
  assert.throws(() => client({ ...env, GUARD_AI_KEY: 'fake' }));
  assert.throws(() => client({ ...env, GUARD_AI_PROVIDER: 'google' }));
  assert.throws(() => client({ ...env, GUARD_AI_AUTH: 'api_key' }));
  for (const provider of ['google', 'anthropic', 'openai']) {
    const { models } = client({
      GUARD_AI_AUTH: 'api_key',
      GUARD_AI_PROVIDER: provider,
      GUARD_AI_KEY: 'fake',
    });
    assert.ok(models.getModels(provider).length);
  }
});
test('Pi ChatGPT login with mocked exchange, refresh and Responses transport', async (t) => {
  const env = settings(t);
  const { models, credentials } = client(env);
  const host = credentials.getDeviceId();
  assert.equal(client(env).credentials.getDeviceId(), host);
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const req = new Request(url, init);
    requests.push(req.url);
    if (req.url === 'https://auth.openai.com/api/accounts/oauth/token') {
      return Response.json({
        id_token: 'synthetic',
        access_token: 'synthetic',
        refresh_token: 'synthetic',
        expires_in: requests.length === 1 ? 10 : 7200,
        scope: 'chatgpt.tokens.use.direct',
      });
    }
    assert.equal(req.url, 'https://api.openai.com/v1/responses');
    const body = await req.json();
    assert.equal(body.store, false);
    assert.ok(!body.tools?.length);
    assert.ok(!body.previous_response_id);
    assert.match(JSON.stringify(body.input), /Faktura/);
    const item = {
      type: 'message',
      id: 'msg_test',
      role: 'assistant',
      content: [{ type: 'output_text', text: JSON.stringify(invoice), annotations: [] }],
    };
    const events = [
      { type: 'response.created', response: { id: 'resp_test' } },
      { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
      {
        type: 'response.content_part.added',
        output_index: 0,
        content_index: 0,
        part: { type: 'output_text', text: '', annotations: [] },
      },
      {
        type: 'response.output_text.delta',
        output_index: 0,
        content_index: 0,
        delta: JSON.stringify(invoice),
      },
      { type: 'response.output_item.done', output_index: 0, item },
      {
        type: 'response.completed',
        response: {
          id: 'resp_test',
          status: 'completed',
          output: [item],
          usage: { input_tokens: 10, output_tokens: 10, total_tokens: 20 },
        },
      },
    ];
    return new Response(
      events.map((e) => 'event: ' + e.type + '\ndata: ' + JSON.stringify(e) + '\n\n').join(''),
      { headers: { 'Content-Type': 'text/event-stream' } }
    );
  });
  let redirect;
  await models.login(
    'openai',
    'oauth',
    {
      signal: AbortSignal.timeout(5000),
      notify(e) {
        if (e.type !== 'auth_url') return;
        const u = new URL(e.url);
        assert.equal(u.searchParams.get('agent_name_hint'), appName);
        redirect = new URL(u.searchParams.get('redirect_uri'));
        redirect.searchParams.set('state', u.searchParams.get('state'));
        redirect.searchParams.set('client_id', 'synthetic');
        redirect.searchParams.set('code', 'synthetic');
      },
      prompt: async () => redirect.href,
    },
    { agentName: appName, getDeviceId: credentials.getDeviceId }
  );
  assert.equal(statSync(join(env.GUARD_AI_DIR, 'chatgpt.json')).mode & 0o777, 0o600);
  const msg = {
    id: 'a',
    parentFolderId: 'b',
    hasAttachments: false,
    receivedDateTime: '2026-01-01T00:00:00Z',
    internetMessageHeaders: [{ name: 'X-MS-Exchange-Organization-SCL', value: '1' }],
    body: { contentType: 'html', content: '<p>Faktura 27.00 DKK 2027-01-03</p>' },
  };
  const data = await inspect(
    async (name) => (name === 'list-mail-folder-messages' ? { value: [msg] } : msg),
    'a',
    (text, task) => screen(text, task, env),
    () => {},
    'invoice'
  );
  assert.deepEqual(data, filterResult(invoice, 'invoice'));
  assert.equal(requests.length, 3);
});
