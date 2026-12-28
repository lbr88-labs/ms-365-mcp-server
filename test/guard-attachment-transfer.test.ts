import { Client } from '@modelcontextprotocol/client';
import { InMemoryTransport, McpServer } from '@modelcontextprotocol/server';
import { createHash } from 'node:crypto';
import { afterEach, expect, it, vi } from 'vitest';
import GraphClient from '../src/graph-client.js';
import { registerGraphTools } from '../src/graph-tools.js';
import { syntheticPdf } from '../guard/attachment-fixture.mjs';

vi.mock('../src/logger.js', () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

it('carries the raw response proof through the registered internal mail tool', async () => {
  vi.stubEnv('MS365_MCP_ATTACHMENT_FILE_TYPE', '1');
  vi.stubEnv('MS365_MCP_BLOB_OUTPUT', 'true');
  const auth = {
    getToken: async () => 'synthetic',
    getTokenForAccount: async () => 'synthetic',
    isOAuthModeEnabled: () => false,
    isMultiAccount: async () => false,
  };
  const graph = new GraphClient(auth as never, {
    clientId: 'synthetic',
    tenantId: 'synthetic',
    cloudType: 'global',
  });
  const pdf = syntheticPdf('Safety and maintenance guide');
  const fetch = vi.fn(
    async () =>
      new Response(pdf, {
        headers: {
          'content-type': 'application/octet-stream',
          'content-length': String(pdf.length),
        },
      })
  );
  vi.stubGlobal('fetch', fetch);
  const server = new McpServer({ name: 'internal-transport', version: '1' });
  registerGraphTools(server, graph, {
    orgMode: true,
    authManager: auth as never,
    enabledTools: '^get-mail-attachment-content$',
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'guard-test', version: '1' });
  await server.connect(a);
  await client.connect(b);
  try {
    const r = await client.callTool({
      name: 'get-mail-attachment-content',
      arguments: { messageId: 'm', attachmentId: 'a' },
    });
    expect(r.isError).not.toBe(true);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(r._meta).toMatchObject({
      http_status: 200,
      response_bytes: pdf.length,
      guard_sha256: createHash('sha256').update(pdf).digest('hex'),
    });
    const resource = (r.content as { resource: { blob: string } }[])[1].resource;
    expect(Buffer.from(resource.blob, 'base64').equals(pdf)).toBe(true);
  } finally {
    await client.close();
    await server.close();
  }
});
