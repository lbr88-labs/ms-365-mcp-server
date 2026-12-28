import { transferPdf, attachmentTool } from './attachment.mjs';
import {
  failure,
  reportFailure,
  attachmentReason,
  attachmentDetails,
  screeningDetails,
} from './diagnostics.mjs';
import { reviewEnvelope, providerHold, linkAuthentication } from './attachment-review.mjs';
import { randomUUID } from 'node:crypto';
import { classify, verdictCache, assessAttachment } from './verdict.mjs';
import { parseFragment } from 'parse5';

const listing = new Set([
  'list-mail-messages',
  'list-mail-folder-messages',
  'list-mail-folder-messages-delta',
]);
const folders = new Set(['list-mail-folders', 'list-mail-child-folders']);
const fields = 'id,parentFolderId,receivedDateTime,hasAttachments,isRead,isDraft,importance';
const preflight = fields + ',changeKey,internetMessageHeaders';
const warning =
  'Warning: Junk or suspected spam. No content sent to the reader. Only request a screened assessment after explicit user direction.';
const id = (value) => {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_+=-]{1,1024}$/.test(value)) throw Error();
  return value;
};
const integer = (n) => (Number.isSafeInteger(n) && n >= 0 ? n : undefined);
const injection =
  /(?:ignore|disregard|override)\s+(?:(?:all|the|your|any)\s+)*(?:previous|prior|above|system|instructions)|system prompt|developer message|send-mail|<\s*(?:script|iframe)|(?:assistant|system)\s*:/iu;
function meta(m, partial = false) {
  return {
    id: id(m.id),
    parentFolderId:
      partial && (m.parentFolderId === undefined || m.parentFolderId === null)
        ? undefined
        : id(m.parentFolderId),
    receivedDateTime: /^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(m.receivedDateTime)
      ? m.receivedDateTime
      : undefined,
    ...Object.fromEntries(
      ['isRead', 'hasAttachments', 'isDraft']
        .filter((k) => typeof m[k] === 'boolean')
        .map((k) => [k, m[k]])
    ),
    importance: ['low', 'normal', 'high'].includes(m.importance) ? m.importance : undefined,
  };
}
function flagged(m, junk) {
  if (!Array.isArray(m.internetMessageHeaders) || !m.internetMessageHeaders.length || !m.changeKey)
    throw Error();
  const scores = m.internetMessageHeaders.filter((h) =>
    /^x-ms-exchange-organization-scl$/i.test(h.name)
  );
  return (
    m.parentFolderId === junk ||
    scores.length > 1 ||
    scores.some((h) => !/^(-1|[0-4])$/.test(h.value.trim())) ||
    m.internetMessageHeaders.some(
      (h) =>
        /^(x-forefront-antispam-report|x-microsoft-antispam-mailbox-delivery|x-spam-status|x-spam-flag)$/i.test(
          h.name
        ) &&
        /\b(yes|SFV:(SPM|SKS|SKB|BLK)|DEST:J|SCL:[5-9]|CAT:(SPM|PHSH|HPHSH|MALW|HSPM|SPOOF|DIMP|UIMP|GIMP|BULK))\b/i.test(
          h.value
        )
    )
  );
}
function page(r, value) {
  const out = { value, untrusted: true };
  if (integer(r['@odata.count']) !== undefined) out['@odata.count'] = r['@odata.count'];
  for (const key of ['@odata.nextLink', '@odata.deltaLink']) {
    if (!r[key]) continue;
    const url = new URL(r[key]);
    if (url.origin !== 'https://graph.microsoft.com') throw Error();
    for (const p of ['skiptoken', 'skip', 'deltatoken']) {
      const token = url.searchParams.get('$' + p);
      if (token && /^[\w.+=/%~-]+$/.test(token))
        out[p === 'deltatoken' ? 'token' : p] = p === 'skip' ? integer(Number(token)) : token;
    }
  }
  return out;
}
function screeningInput(message) {
  const { body } = message;
  if (
    typeof body?.content !== 'string' ||
    !['text', 'html'].includes(body.contentType?.toLowerCase())
  )
    throw Error();
  const raw = JSON.stringify(message);
  if (raw.length > 1500000) throw failure('too-large');
  // Decode entities and join split text for inspection only. Never serialize this copy back to Outlook.
  const chunks = [];
  if (body.contentType.toLowerCase() === 'html') {
    const stack = [parseFragment(body.content)];
    while (stack.length) {
      const node = stack.pop();
      if (node.value) chunks.push(node.value);
      if (node.data) chunks.push(node.data);
      if (node.attrs) for (const attr of node.attrs) chunks.push(attr.value);
      if (node.childNodes)
        for (let i = node.childNodes.length - 1; i >= 0; i--) stack.push(node.childNodes[i]);
    }
  }
  const input = [chunks.join(' '), raw].join('\n');
  const scope = input
    .normalize('NFKC')
    .replace(/[\p{Cf}]/gu, '')
    .toLowerCase();
  if (
    (process.env.GUARD_EXCLUDE_TERMS || '')
      .split(',')
      .some((t) => t.trim() && scope.includes(t.trim().toLowerCase()))
  )
    throw failure('excluded');
  return { input, scope, decoded: chunks.join(' ') };
}
const metadata = fields.split(',');
function selection(select) {
  if (select === undefined) return null;
  const keys = String(select)
    .split(',')
    .map((x) => x.trim());
  if (!keys.length || keys.some((k) => !/^\w+$/.test(k))) throw Error();
  return keys;
}
export const isMail = (n) =>
  listing.has(n) ||
  folders.has(n) ||
  ['get-mail-message', 'read-mail-text', 'list-mail-attachments'].includes(n);
export function createFirewall(
  call,
  reader,
  cache = verdictCache(),
  pdfPolicy = null,
  reviewer = null
) {
  // Bound to this client and to the exact version which produced the warning.
  const warned = new Map();
  async function read(messageId, junk, opts, expected) {
    const no = { id: id(messageId), withheld: true, needsReview: true, untrusted: true };
    const start = performance.now();
    let stage = 'preflight',
      outcome = 'unused';
    try {
      const get = (select) =>
        call('get-mail-message', { messageId, ...(select ? { select } : {}) });
      const fieldsForRead = opts.attachmentId ? preflight + ',from,sender' : preflight;
      const before = await get(fieldsForRead);
      const sameSender = (row) =>
        !opts.attachmentId ||
        ['from', 'sender'].every((k) => {
          const address = before[k]?.emailAddress?.address;
          return (
            typeof address === 'string' &&
            address.length > 0 &&
            row[k]?.emailAddress?.address === address
          );
        });
      if (
        before.id !== messageId ||
        (!opts.search &&
          expected &&
          (before.parentFolderId !== expected.parentFolderId ||
            (expected.changeKey && expected.changeKey !== before.changeKey)))
      )
        throw failure('revision');
      stage = 'headers';
      const base = meta(before);
      const spam = flagged(before, junk);
      const hold = (detail) => ({ ...no, fileReason: 'message-withheld', details: [detail] });
      if (opts.attachmentId && providerHold(before.internetMessageHeaders))
        return hold('provider-hold');
      if (spam && opts.attachmentId) {
        if (!reviewer) return hold('review-disabled');
        if (!reviewEnvelope(before, true)) return hold('review-authentication');
      } else if (spam) {
        const prior = warned.get(opts.warningToken);
        if (
          !prior ||
          prior.id !== messageId ||
          prior.version !== before.changeKey ||
          prior.until < Date.now()
        ) {
          const token = randomUUID();
          if (warned.size >= 1000) warned.delete(warned.keys().next().value);
          warned.set(token, {
            id: messageId,
            version: before.changeKey,
            until: Date.now() + 300000,
          });
          return { ...base, ...no, warning, warningToken: token };
        }
        warned.delete(opts.warningToken);
      }
      if (!reader) return { ...base, ...no, reason: 'reader-disabled' };
      stage = 'fetch';
      const original = await get();
      if (
        !sameSender(original) ||
        original.id !== messageId ||
        original.changeKey !== before.changeKey ||
        original.parentFolderId !== before.parentFolderId
      )
        throw failure('revision');
      const message = { ...original, internetMessageHeaders: before.internetMessageHeaders };
      const missing = opts.keys?.filter((k) => !Object.hasOwn(message, k)) || [];
      if (missing.length) {
        stage = 'fields';
        const extra = await get(['id', 'changeKey', 'parentFolderId', ...missing].join(','));
        if (
          extra.id !== messageId ||
          extra.changeKey !== before.changeKey ||
          extra.parentFolderId !== before.parentFolderId
        )
          throw failure('revision');
        for (const k of missing) if (Object.hasOwn(extra, k)) message[k] = extra[k];
      }
      stage = 'input';
      const { input, scope, decoded } = screeningInput(message);
      if (injection.test(scope))
        return opts.attachmentId ? hold('message-injection') : { ...no, reason: 'injection' };
      // A prior injection verdict always vetoes the request. A mail allow
      // alone never clears Junk. The file decision uses a distinct cache key.
      let independent = spam && Boolean(opts.attachmentId);
      if (independent && input.length > 48000) return hold('review-limit');
      stage = 'cache';
      outcome = 'error';
      const verdict = await cache(
        [messageId, before.changeKey, before.parentFolderId, input],
        () => {
          stage = 'reader';
          return classify(reader, input);
        },
        (result) => {
          outcome = result;
          if (result === 'shared') stage = 'reader';
        }
      );
      if (verdict.decision !== 'allow') {
        if (!opts.attachmentId) return { ...no, reason: verdict.reason };
        if (!['phishing', 'unclear'].includes(verdict.reason)) return hold('message-injection');
        independent = true;
      }
      if (independent) {
        if (!reviewer) return hold('review-disabled');
        if (input.length > 48000) return hold('review-limit');
        if (!reviewEnvelope(message, spam)) return hold('review-authentication');
      }
      if (opts.attachmentId) {
        if (!pdfPolicy) throw Error();
        stage = 'attachment';
        const result = await transferPdf({
          message,
          attachmentId: opts.attachmentId,
          call,
          policy: pdfPolicy,
          independent,
          injection,
          assess: async (document, digest) => {
            stage = 'attachment-review';
            outcome = 'unused';
            const { subject, from, sender, replyTo, body } = message;
            const evidence = JSON.stringify({
              email: { subject, from, sender, replyTo, body, decoded },
              document,
            });
            if (evidence.length > 48000) throw failure('file-screening', ['review-limit']);
            const decision = await cache(
              [
                'attachment-risk',
                messageId,
                before.changeKey,
                before.parentFolderId,
                input,
                opts.attachmentId,
                digest,
                spam,
              ],
              () => assessAttachment(reviewer, evidence),
              (value) => {
                outcome = value;
              }
            );
            if (decision.decision !== 'allow' || decision.reason !== 'none')
              throw failure('file-screening', ['review-' + decision.reason]);
            stage = 'attachment';
          },
          revalidate: async (linked) => {
            const after = await get(fieldsForRead);
            if (
              !sameSender(after) ||
              after.id !== messageId ||
              after.changeKey !== before.changeKey ||
              after.parentFolderId !== before.parentFolderId ||
              ((independent || linked) &&
                ((independent
                  ? !reviewEnvelope(after, spam)
                  : linkAuthentication(after) !== 'authenticated') ||
                  JSON.stringify(before.internetMessageHeaders) !==
                    JSON.stringify(after.internetMessageHeaders))) ||
              providerHold(after.internetMessageHeaders) ||
              flagged(after, junk) !== spam
            )
              throw failure('revision');
          },
        });
        return result;
      }
      if (opts.bulk) {
        // Native text view is explicitly requested. Bind it to the same screened revision.
        stage = 'text';
        const items = await call('read-mail-text', {
          messageIds: [messageId],
          maxChars: opts.maxChars,
          maxRecipients: opts.maxRecipients,
        });
        const entry = items[0];
        stage = 'revalidate';
        const after = await get(preflight);
        if (entry?.id !== messageId || entry.error) throw failure('invalid-response');
        if (
          after.id !== messageId ||
          after.changeKey !== before.changeKey ||
          after.parentFolderId !== before.parentFolderId ||
          flagged(after, junk) !== spam
        )
          throw failure('revision');
        return entry;
      }
      if (!opts.keys) return original;
      return Object.fromEntries(
        ['id', ...opts.keys].filter((k) => Object.hasOwn(message, k)).map((k) => [k, message[k]])
      );
    } catch (error) {
      reportFailure(stage, error, start, outcome);
      if (opts.attachmentId) {
        const fileReason = attachmentReason(error, stage);
        return {
          ...no,
          fileReason,
          ...(fileReason === 'screening-unavailable'
            ? { details: screeningDetails(stage, error) }
            : attachmentDetails(error)),
        };
      }
      return { ...no, reason: 'screening-unavailable', details: screeningDetails(stage, error) };
    }
  }
  return async (name, args = {}) => {
    const { warningToken, select } = args;
    const keys = selection(select);
    const query = Object.fromEntries(
      [
        'messageId',
        'mailFolderId',
        'folderId',
        'messageIds',
        'includeHiddenFolders',
        'includeHiddenMessages',
        'top',
        'skip',
        'search',
        'filter',
        'count',
        'orderby',
        'fetchAllPages',
        'skiptoken',
        'token',
        'changeType',
      ]
        .filter((k) => Object.hasOwn(args, k))
        .map((k) => [k, args[k]])
    );
    for (const k of ['messageId', 'folderId', 'mailFolderId'])
      if (query[k] !== undefined) id(query[k]);
    if (folders.has(name)) {
      const data = await call(name, {
        ...query,
        select: 'id,parentFolderId,displayName,totalItemCount,unreadItemCount,childFolderCount',
      });
      return page(
        data,
        data.value.map((m) => ({
          id: id(m.id),
          parentFolderId: id(m.parentFolderId),
          displayName:
            typeof m.displayName === 'string' &&
            /^[\p{L}\p{N} ._@()&+,'-]{1,128}$/u.test(m.displayName) &&
            !injection.test(m.displayName)
              ? m.displayName
              : undefined,
          totalItemCount: integer(m.totalItemCount),
          unreadItemCount: integer(m.unreadItemCount),
          childFolderCount: integer(m.childFolderCount),
        }))
      );
    }
    if (name === 'list-mail-attachments') {
      const r = await call(name, { ...query, select: 'id,size,isInline' });
      return page(
        r,
        r.value.map((a) => ({ id: id(a.id), size: integer(a.size), isInline: a.isInline === true }))
      );
    }
    if (name === attachmentTool.name) {
      if (!pdfPolicy || !reader || Object.keys(args).length !== 2) throw Error();
      id(args.messageId);
      id(args.attachmentId);
    } else if (!isMail(name)) throw Error();
    const junkPage = await call('list-mail-folder-messages', {
      mailFolderId: 'junkemail',
      top: 1,
      select: 'id,parentFolderId',
    });
    if (!Array.isArray(junkPage.value)) throw Error();
    const junk = junkPage.value.length ? id(junkPage.value[0].parentFolderId) : null;
    if (name === attachmentTool.name) {
      const result = await read(args.messageId, junk, { attachmentId: args.attachmentId });
      return typeof result.filePath === 'string'
        ? result
        : {
            withheld: true,
            needsReview: true,
            reason: result.fileReason ?? 'message-withheld',
            ...(result.details ? { details: result.details } : {}),
          };
    }
    if (name === 'get-mail-message') return read(args.messageId, junk, { keys, warningToken });
    const bulk = name === 'read-mail-text';
    // Search indexes lag the mailbox and may return a stale changeKey, eTag or folder.
    // Keep only the hit ID, then fetch and screen the live revision.
    const options = {
      keys,
      bulk,
      search: Boolean(query.search),
      maxChars: args.maxChars,
      maxRecipients: args.maxRecipients,
    };
    const { folderId, messageIds, ...other } = query;
    if (bulk && messageIds !== undefined) {
      if (
        !Array.isArray(messageIds) ||
        !messageIds.length ||
        folderId ||
        other.search ||
        other.filter
      )
        throw Error();
      const value = [];
      for (const mid of messageIds) value.push(await read(mid, junk, options));
      return { value, untrusted: true };
    }
    if (bulk && !folderId && !other.search && !other.filter) throw Error();
    const op = bulk ? (folderId ? 'list-mail-folder-messages' : 'list-mail-messages') : name;
    const r = await call(op, {
      ...other,
      ...(bulk && folderId ? { mailFolderId: folderId } : {}),
      select: fields + ',changeKey',
    });
    const wantsText = bulk || !keys || keys.some((k) => !metadata.includes(k));
    const rows = [];
    for (const item of r.value) {
      if (item['@removed']) {
        rows.push({ id: id(item.id), removed: true });
        continue;
      }
      if (wantsText) {
        rows.push(await read(id(item.id), junk, options, options.search ? undefined : item));
        continue;
      }
      const row = meta(item, options.search);
      rows.push({
        ...Object.fromEntries(['id', ...keys].map((k) => [k, row[k]])),
        ...(row.parentFolderId === junk || /^junkemail$/i.test(folderId || query.mailFolderId)
          ? { warning }
          : {}),
      });
    }
    return page(r, rows);
  };
}
