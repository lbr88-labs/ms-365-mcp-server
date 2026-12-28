import { it, expect, vi } from 'vitest';
import GraphClient from '../src/graph-client.js';
import type { AuthManager } from '../src/auth.js';
import type { AppSecrets } from '../src/secrets.js';

it('keeps only the positive file discriminator under the opt-in guard', () => {
  const client = new GraphClient({} as AuthManager, { cloudType: 'global' } as AppSecrets);
  const file = { '@odata.type': '#microsoft.graph.fileAttachment' };
  const read = () =>
    JSON.parse(
      client.formatJsonResponse({
        value: [{ ...file }, { '@odata.type': '#microsoft.graph.itemAttachment' }],
      }).content[0].text
    );
  try {
    vi.stubEnv('MS365_MCP_ATTACHMENT_FILE_TYPE', '0');
    expect(read()).toEqual({ value: [{}, {}] });
    vi.stubEnv('MS365_MCP_ATTACHMENT_FILE_TYPE', '1');
    expect(read()).toEqual({ value: [file, {}] });
  } finally {
    vi.unstubAllEnvs();
  }
});

it('retains only known rejection kinds on the guarded personal attachment list', async () => {
  const client = new GraphClient({} as AuthManager, { cloudType: 'global' } as AppSecrets);
  const item = { '@odata.type': '#microsoft.graph.itemAttachment' };
  const ref = { '@odata.type': '#microsoft.graph.referenceAttachment' };
  const file = { '@odata.type': '#microsoft.graph.fileAttachment' };
  const list =
    '/me/messages/m/attachments?$select=id,name,isInline,contentType,size,lastModifiedDateTime&$top=100';
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json({ value: [file, item, ref, { '@odata.type': 'unknown' }] }))
  );
  const read = async (path: string) =>
    JSON.parse((await client.graphRequest(path, { accessToken: 'synthetic' })).content[0].text);
  try {
    vi.stubEnv('MS365_MCP_ATTACHMENT_FILE_TYPE', '0');
    expect(await read(list)).toEqual({ value: [{}, {}, {}, {}] });
    vi.stubEnv('MS365_MCP_ATTACHMENT_FILE_TYPE', '1');
    expect(await read(list)).toEqual({ value: [file, item, ref, {}] });
    expect(await read('/me/messages/m')).toEqual({ value: [file, {}, {}, {}] });
    expect(await read('/users/u/messages/m/attachments')).toEqual({ value: [file, {}, {}, {}] });
  } finally {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  }
});
