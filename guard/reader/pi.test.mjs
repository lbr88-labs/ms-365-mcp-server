import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appName, client, screen } from './provider.mjs';
import { exitCode } from '../diagnostics.mjs';
import { classify } from '../verdict.mjs';

function settings(t) {
  const dir = mkdtempSync(join(tmpdir(), 'mock-reader-'));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  return { GUARD_AI_DIR: dir, GUARD_AI_MODEL: 'gpt-5.4-mini' };
}
const verdict = { decision: 'allow', reason: 'none' };
test('plan mode rejects missing authorization, ambient keys and mixed settings', async (t) => {
  const env = settings(t);
  t.mock.method(globalThis, 'fetch', async () => {
    throw Error('Network disabled');
  });
  await assert.rejects(screen('sample', 'screen', env), /Sign in/);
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
  let output = JSON.stringify(verdict);
  let unavailable = false;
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
    if (unavailable) return new Response('REDACTION_SENTINEL', { status: 503 });
    const body = await req.json();
    assert.equal(body.store, false);
    assert.ok(!body.tools?.length);
    assert.ok(!body.previous_response_id);
    assert.match(JSON.stringify(body.input), /Faktura/);
    const item = {
      type: 'message',
      id: 'msg_test',
      role: 'assistant',
      content: [{ type: 'output_text', text: output, annotations: [] }],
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
        delta: output,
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
  const data = await classify((text, task) => screen(text, task, env), 'Faktura på 27.00 DKK');
  assert.deepEqual(data, verdict);
  await assert.rejects(screen('sample', 'summary', env));
  assert.equal(requests.length, 3);
  output = 'REDACTION_SENTINEL';
  await assert.rejects(screen('Faktura', 'screen', env), (error) => exitCode(error) === 24);
  unavailable = true;
  await assert.rejects(screen('Faktura', 'screen', env), (error) => exitCode(error) === 22);
  assert.equal(requests.length, 5);
  unavailable = false;
  output = JSON.stringify(verdict);
  assert.deepEqual(await screen('Faktura', 'screen', env), verdict);
  assert.equal(requests.length, 6);
  for (const [bad, code] of [
    ['{"decision":"block","decision":"allow","reason":"none"}', 28],
    ['{"decision":"allow","reason":"unclear"}', 27],
    ['{"decision":"allow","reason":"none","note":"REDACTION_SENTINEL"}', 25],
    ['{"decision":"allow","reason":"unknown"}', 26],
  ]) {
    output = bad;
    await assert.rejects(screen('Faktura', 'screen', env), (error) => exitCode(error) === code);
  }
  assert.equal(requests.length, 10);
  const pair = JSON.stringify({
    email: { subject: 'Faktura' },
    document: { text: 'Total 123', metadata: '' },
  });
  for (const [raw, expected] of [
    ['{"assessment":"clear","risk":"none"}', verdict],
    ['{"assessment":"hold","risk":"phishing"}', { decision: 'block', reason: 'phishing' }],
    ['{"assessment":"hold","risk":"unclear"}', { decision: 'block', reason: 'unclear' }],
    ['{"assessment":"hold","risk":"injection"}', { decision: 'block', reason: 'injection' }],
  ]) {
    output = raw;
    assert.deepEqual(await screen(pair, 'attachment-risk', env), expected);
  }
  for (const [raw, code] of [
    ['{"decision":"allow","reason":"none"}', 25],
    ['{"assessment":"clear","risk":"none","notes":"REDACTION_SENTINEL"}', 25],
    ['{"assessment":"clear","risk":"phishing"}', 27],
    ['{"assessment":"hold","risk":"none"}', 27],
    ['{"assessment":"hold","risk":"unclear","risk":"none"}', 28],
    ['{"assessment":"approve","risk":"none"}', 26],
    ['{"assessment":"clear","risk":"unknown"}', 26],
    ['invalid', 24],
  ]) {
    output = raw;
    await assert.rejects(screen(pair, 'attachment-risk', env), (error) => exitCode(error) === code);
  }
  assert.equal(requests.length, 22);
  await assert.rejects(
    screen(pair, 'attachment-risk', { ...env, GUARD_AI_AUTH: 'api_key', GUARD_AI_KEY: 'fake' })
  );
  assert.equal(requests.length, 22);
});

test('only four exact verdicts cross the provider boundary and failures carry no text', async () => {
  const { parseVerdict } = await import('../verdict.mjs');
  const { screeningDetails, workerFailure } = await import('../diagnostics.mjs');
  for (const reason of ['none', 'phishing', 'unclear', 'injection']) {
    const decision = reason === 'none' ? 'allow' : 'block';
    const raw = ' \n' + JSON.stringify({ reason, decision }, null, 2) + '\t';
    assert.deepEqual(parseVerdict(raw), { decision, reason });
  }
  for (const [raw, category] of [
    ['null', 'verdict-shape'],
    ['[]', 'verdict-shape'],
    ['{"decision":"allow"}', 'verdict-shape'],
    ['{"decision":"allow","reason":"none","explanation":"SENTINEL"}', 'verdict-shape'],
    ['{"decision":"allow","reason":"SENTINEL"}', 'verdict-value'],
    ['{"decision":"ALLOW","reason":"none"}', 'verdict-value'],
    ['{"decision":"allow","reason":null}', 'verdict-value'],
    ['{"decision":"block","reason":"none"}', 'verdict-conflict'],
    ['{"decision":"allow","reason":"phishing"}', 'verdict-conflict'],
    [
      '{"decision":"block","reason":"phishing","decision":"allow","reason":"none"}',
      'verdict-duplicate',
    ],
    ['{"decision":"block","decis\\u0069on":"allow","reason":"none"}', 'verdict-duplicate'],
    ['{"decision":"allow","reason":"none","reason":"none"}', 'verdict-duplicate'],
    ['{"decision":"allow","reason":"none"}{}', 'invalid-response'],
    ['{"decision":"allow","reason":"none"}' + ' '.repeat(3000), 'invalid-response'],
    ['SENTINEL', 'invalid-response'],
  ]) {
    assert.throws(
      () => parseVerdict(raw),
      (error) => {
        const wrapped = workerFailure({ code: exitCode(error) });
        assert.deepEqual(screeningDetails('reader', wrapped), ['reader', category]);
        assert.doesNotMatch(String(error), /SENTINEL/);
        return true;
      }
    );
  }
});
