import { readFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
const client = new Client({ name: 'guard-smoke', version: '1.0.0' });
try {
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [fileURLToPath(new URL('./server.mjs', import.meta.url))],
      env: { ...process.env },
      stderr: 'inherit',
    })
  );
  const expected = JSON.parse(
    readFileSync(new URL('../package.json', import.meta.url), 'utf8')
  ).version;
  assert.equal(client.getServerVersion()?.version, expected);
  console.log('Verified version', expected);
  assert.deepEqual(
    (await client.listTools()).tools.map((t) => t.name),
    ['inbox-triage']
  );
  console.log('Only inbox-triage advertised');
  if (process.argv.includes('--live')) {
    const r = await client.callTool({ name: 'inbox-triage', arguments: {} });
    if (r.isError) throw Error('Inbox unavailable');
    const data = JSON.parse(r.content[0].text);
    assert.ok(
      data.items.every(
        (item) => Object.keys(item).sort().join(',') === 'hasAttachments,id,receivedDateTime'
      )
    );
    console.log('Metadata rows:', data.items.length);
  }
} finally {
  await client.close();
}
