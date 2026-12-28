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
      stderr: 'ignore',
    })
  );
  const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).version;
  assert.equal(client.getServerVersion()?.version, version);
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name);
  assert.ok(!names.includes('stage-purchase-receipt'));
  if (process.argv.includes('--pdfs')) {
    const pdf = tools.find((t) => t.name === 'get-attachment');
    assert.ok(pdf?.annotations?.readOnlyHint);
    assert.deepEqual(pdf.inputSchema.required, ['messageId', 'attachmentId']);
    const bad = await client.callTool({
      name: pdf.name,
      arguments: { messageId: '', attachmentId: '' },
    });
    assert.ok(bad.isError);
    assert.deepEqual(JSON.parse(bad.content[0].text), {
      withheld: true,
      reason: 'unavailable-or-unsupported',
      guardVersion: version,
    });
  }
  for (const name of [
    'list-mail-folders',
    'list-mail-child-folders',
    'list-mail-messages',
    'list-mail-folder-messages',
    'list-mail-folder-messages-delta',
    'get-mail-message',
    'read-mail-text',
    'list-calendars',
    'list-outlook-contacts',
    'list-drives',
  ])
    assert.ok(names.includes(name), name);
  const attachments = tools.find((t) => t.name === 'list-mail-attachments');
  assert.match(attachments.description, /metadata only/);
  assert.doesNotMatch(attachments.description, /download|converter/i);
  assert.match(attachments.inputSchema.properties.select.description, /Ignored/);
  assert.ok(tools.every((t) => t.annotations?.readOnlyHint));
  for (const name of [
    'send-mail',
    'stage-purchase-receipt',
    'get-mail-message-mime',
    'get-mail-attachment-content',
    'download-bytes',
    'download-bytes-to-file',
    'get-download-url',
  ]) {
    const r = await client.callTool({ name, arguments: {} });
    assert.ok(r.isError);
  }
  console.log('Verified', version, names.length, 'guarded operations and blocked raw paths');
  if (process.argv.includes('--live')) {
    const call = async (name, args) => {
      const r = await client.callTool({ name, arguments: args });
      if (r.isError) throw Error('Live metadata unavailable: ' + name);
      return JSON.parse(r.content[0].text);
    };
    const folders = await call('list-mail-folders', { top: 100 });
    assert.ok(folders.value.length);
    const target = process.env.GUARD_SMOKE_FOLDER;
    const custom = folders.value.find((f) =>
      target ? f.displayName?.toLowerCase() === target.toLowerCase() : f.totalItemCount > 0
    );
    assert.ok(custom);
    for (const mailFolderId of ['inbox', 'junkemail', custom.id]) {
      const rows = await call('list-mail-folder-messages', {
        select: 'id,parentFolderId,receivedDateTime',
        mailFolderId,
        top: 2,
        orderby: 'receivedDateTime desc',
      });
      assert.ok(
        Array.isArray(rows.value) &&
          rows.value.every((m) => m.id && !m.body && !m.subject && !m.bodyPreview)
      );
      if (mailFolderId === 'junkemail' && rows.value.length) {
        assert.ok(rows.value[0].warning);
        const one = await call('get-mail-message', { messageId: rows.value[0].id });
        assert.ok(one.warning && one.withheld && !one.summary);
      }
    }
    console.log('Verified live folder, Inbox, Junk and custom metadata');
  }
} finally {
  await client.close();
}
