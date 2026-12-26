import { filterResult } from './ai.mjs';
import { parse } from 'parse5';
import { verify, createPublicKey } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';

export const actions = [
  'send-mail',
  'forward-mail-message',
  'delete-mail-message',
  'update-mail-message',
  'create-mail-rule',
  'update-mail-rule',
  'delete-mail-rule',
  'create-calendar-event',
  'update-calendar-event',
  'delete-calendar-event',
];
const id = z.string().regex(/^[A-Za-z0-9_+=-]{1,512}$/);
const metadata = z.object({
  id,
  parentFolderId: id,
  receivedDateTime: z.string().datetime(),
  hasAttachments: z.boolean(),
});
const fields = 'id,parentFolderId,receivedDateTime,hasAttachments';
export const classification = z
  .object({
    category: z.enum(['meeting', 'invoice', 'support', 'other']),
    needsReview: z.literal(true),
  })
  .strict();
const warning = {
  withheld: true,
  needsReview: true,
  blocked: true,
  warning:
    'Warning: possible Junk, spam, phishing, moved or unverified mail. Content withheld. Review in Outlook.',
};

export function visible(body) {
  if (
    body?.contentType?.toLowerCase() !== 'html' ||
    typeof body.content !== 'string' ||
    body.content.length > 131072
  )
    throw Error();
  const stack = [parse(body.content)],
    text = [];
  let suspicious = false;
  while (stack.length) {
    const node = stack.pop();
    if (node.nodeName === '#text') {
      text.push(node.value);
      continue;
    }
    if (
      ![
        '#document',
        'html',
        'head',
        'body',
        'p',
        'div',
        'span',
        'br',
        'b',
        'i',
        'strong',
        'em',
        'ul',
        'ol',
        'li',
        'blockquote',
        'pre',
      ].includes(node.nodeName) ||
      node.attrs?.length ||
      (node.nodeName === 'head' && node.childNodes.length)
    ) {
      suspicious = true;
      continue;
    }
    if (node.childNodes) stack.push(...node.childNodes.slice().reverse());
  }
  const clean = text
    .join(' ')
    .replace(/[\p{Cf}\p{Cc}]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return {
    suspicious:
      suspicious ||
      clean.length > 6000 ||
      /[\p{Default_Ignorable_Code_Point}]/u.test(text.join('')),
    text: clean.slice(0, 6000),
  };
}

function eligible(msg, item) {
  if (
    msg.hasAttachments !== false ||
    msg.id !== item.id ||
    msg.parentFolderId !== item.parentFolderId ||
    !Array.isArray(msg.internetMessageHeaders)
  )
    return false;
  const scores = msg.internetMessageHeaders.filter(
    (h) => h.name.toLowerCase() === 'x-ms-exchange-organization-scl'
  );
  if (
    scores.length !== 1 ||
    !/^([0-4])$/.test(scores[0].value.trim()) ||
    msg.internetMessageHeaders.some(
      (h) =>
        /^(x-forefront-antispam-report|x-microsoft-antispam-mailbox-delivery)$/i.test(h.name) &&
        /\b(SFV:(SPM|SKS|SKB|BLK)|DEST:J|SCL:[5-9]|CAT:(SPM|PHSH|HPHSH|MALW|HSPM|SPOOF|DIMP|UIMP|GIMP|BULK))\b/i.test(
          h.value
        )
    )
  )
    return false;
  return true;
}

export async function inspect(call, messageId, worker, audit, task) {
  const list = await call('list-mail-folder-messages', {
    mailFolderId: 'inbox',
    select: fields,
    top: 20,
    orderby: 'receivedDateTime desc',
  });
  const rows = z.array(metadata).max(20).parse(list.value);
  if (!messageId)
    return {
      untrusted: true,
      items: rows.map(({ id, receivedDateTime, hasAttachments }) => ({
        id,
        receivedDateTime,
        hasAttachments,
      })),
    };
  const item = rows.find((x) => x.id === messageId);
  const deny = () => {
    audit('mail-withheld');
    return warning;
  };
  if (!item) return deny();
  if (item.hasAttachments || !worker) return { untrusted: true, withheld: true, needsReview: true };
  const preflight = await call('get-mail-message', {
    messageId,
    select: fields + ',internetMessageHeaders',
  });
  if (!eligible(preflight, item)) return deny();
  const msg = await call('get-mail-message', {
    messageId,
    select: fields + ',internetMessageHeaders,body',
  });
  if (!eligible(msg, item)) return deny();
  const result = visible(msg.body);
  if (result.suspicious) audit('possible-hidden-content');
  if (msg.hasAttachments !== false || result.suspicious || !result.text)
    return { untrusted: true, withheld: true, needsReview: true };
  if (task) return filterResult(await worker(result.text, task), task);
  return { untrusted: true, ...classification.parse(await worker(result.text)) };
}

export function authorize(payload, signature, config, now = Date.now()) {
  const key = createPublicKey(config.publicKey);
  if (
    key.asymmetricKeyType !== 'ed25519' ||
    !verify(null, Buffer.from(payload), key, Buffer.from(signature, 'base64'))
  )
    throw Error();
  const a = z
    .object({
      audience: z.literal(config.audience),
      nonce: z.string().uuid(),
      expires: z.number().int(),
      action: z.enum(actions),
      args: z.record(z.string(), z.unknown()),
    })
    .strict()
    .parse(JSON.parse(payload));
  if (
    !config.audience ||
    a.expires <= now ||
    a.expires > now + 120000 ||
    ['account', 'confirm'].some((k) => k in a.args)
  )
    throw Error();
  writeFileSync(join(config.state, a.nonce), 'used', { flag: 'wx', mode: 0o600 });
  return a;
}
