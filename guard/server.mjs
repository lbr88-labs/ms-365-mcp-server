import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { z } from 'zod';
import { inspect, authorize, actions } from './policy.mjs';

const env = process.env;
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const writes = Boolean(env.GUARD_PUBLIC_KEY && env.GUARD_STATE && env.GUARD_AUDIENCE);
const config = writes
  ? {
      publicKey: readFileSync(env.GUARD_PUBLIC_KEY),
      state: env.GUARD_STATE,
      audience: env.GUARD_AUDIENCE,
    }
  : null;
const audit = (event) => console.error(JSON.stringify({ time: new Date().toISOString(), event }));
const upstream = new Client({ name: 'guard-client', version });
const allowed = ['list-mail-folder-messages', 'get-mail-message', ...(writes ? actions : [])];
await upstream.connect(
  new StdioClientTransport({
    command: process.execPath,
    args: [
      fileURLToPath(new URL('../dist/index.js', import.meta.url)),
      '--org-mode',
      ...(env.GUARD_SCOPES ? ['--allowed-scopes', env.GUARD_SCOPES] : []),
      ...(env.GUARD_SCOPES
        ? ['--preset', 'outlook,onedrive']
        : ['--enabled-tools', '^(' + allowed.join('|') + ')$', ...(writes ? [] : ['--read-only'])]),
    ],
    env: { ...env, MS365_MCP_BODY_FORMAT: 'html', MS365_MCP_REQUIRE_CONFIRM: 'true' },
    stderr: 'ignore',
  })
);
async function call(name, args) {
  const r = await upstream.callTool({ name, arguments: args });
  if (r.isError) throw Error();
  if (actions.includes(name)) return { submitted: true };
  return JSON.parse(r.content[0].text);
}
function worker(text) {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ path: env.GUARD_SOCKET });
    let data = '';
    const fail = () => {
      socket.destroy();
      reject(Error());
    };
    const timer = setTimeout(fail, 15000);
    socket.once('close', () => clearTimeout(timer));
    socket
      .on('error', fail)
      .on('connect', () => socket.write(JSON.stringify({ text }) + '\n'))
      .on('data', (chunk) => {
        data += chunk;
        if (data.length > 256) return fail();
        if (data.includes('\n')) {
          try {
            resolve(JSON.parse(data));
            socket.destroy();
          } catch {
            fail();
          }
        }
      })
      .on('end', fail);
  });
}
const wrap = (fn) => async (input) => {
  try {
    return { content: [{ type: 'text', text: JSON.stringify(await fn(input)) }] };
  } catch {
    audit('request-blocked-or-failed');
    return { isError: true, content: [{ type: 'text', text: 'Withheld. Review in Outlook.' }] };
  }
};
serveStdio(() => {
  const server = new McpServer({ name: 'guarded-mail', version });
  server.registerTool(
    'inbox-triage',
    {
      description:
        'Recent Inbox metadata only. Supply a listed ID for untrusted classification. Junk and unknown messages are withheld.',
      inputSchema: z.object({ messageId: z.string().max(512).optional() }).strict(),
    },
    wrap(({ messageId }) => inspect(call, messageId, env.GUARD_SOCKET ? worker : null, audit))
  );
  if (writes)
    server.registerTool(
      'execute-approved',
      {
        description: 'Submit an exact owner-signed action once.',
        inputSchema: z
          .object({ payload: z.string().max(65536), signature: z.string().max(128) })
          .strict(),
      },
      wrap(async ({ payload, signature }) => {
        const a = authorize(payload, signature, config);
        audit('signed-action-consumed');
        return call(a.action, { ...a.args, confirm: true });
      })
    );
  return server;
});
process.stdin.once('end', () => void upstream.close());
