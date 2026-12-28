import { it, expect, vi } from 'vitest';
import GraphClient from '../src/graph-client.js';
import type { AuthManager } from '../src/auth.js';
import type { AppSecrets } from '../src/secrets.js';

it('keeps only the positive file discriminator under the opt-in guard', () => {
  const client = new GraphClient({} as AuthManager, { cloudType: 'public' } as AppSecrets);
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
