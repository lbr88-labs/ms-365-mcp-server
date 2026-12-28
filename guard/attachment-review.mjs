// Additional requirements for a single PDF when the body reader held the mail.
// Never use the body, sender display name or a vendor list as proof of identity.
// A junk folder or a spam score can be a heuristic. Never reclassify a
// provider enforcement, malware, high confidence or impersonation signal.
export function providerHold(headers) {
  return headers.some(
    ({ name, value }) =>
      /^(?:x-forefront-antispam-report|x-microsoft-antispam-mailbox-delivery|x-ms-exchange-organization-scl|x-spam-status|x-spam-flag)$/i.test(
        name
      ) &&
      (/\b(?:CAT:(?:HPHSH|MALW|HSPM|SPOOF|DIMP|UIMP|GIMP)|SFV:(?:SKS|SKB|BLK)|SCL:[7-9]|quarantine|reject|malware|blocked)\b/i.test(
        value
      ) ||
        (/^x-ms-exchange-organization-scl$/i.test(name) && /^[7-9]$/.test(value.trim())))
  );
}

export function reviewEnvelope(message, spam = false) {
  const address = message.from?.emailAddress?.address?.toLowerCase();
  if (!address || address !== message.sender?.emailAddress?.address?.toLowerCase()) return false;
  const domain = /^[^@\s]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/.exec(address)?.[1];
  if (!domain) return false;
  const headers = message.internetMessageHeaders;
  const positions = (name) => headers.flatMap((h, i) => (h.name.toLowerCase() === name ? [i] : []));
  const single = (name) => {
    const matches = positions(name);
    if (matches.length !== 1) return '';
    const raw = headers[matches[0]].value;
    if (typeof raw !== 'string' || raw.length > 8192) return '';
    return raw
      .replace(/\r\n[ \t]+/g, ' ')
      .trim()
      .toLowerCase();
  };
  if (
    positions('reply-to').length ||
    positions('resent-from').length ||
    positions('from').length !== 1
  )
    return false;
  const from = single('from');
  if (from !== address && !(/^[^<>@,;]*<[^<>]+>$/.test(from) && from.endsWith('<' + address + '>')))
    return false;
  // Accept one receiver-side verdict above the first Exchange Online ingress
  // hop. Sender-supplied lookalikes below ingress and duplicates fail closed.
  const ingress = headers.findIndex(
    (h) =>
      h.name.toLowerCase() === 'received' &&
      /\bby\s+[a-z0-9-]+(?:\.[a-z0-9-]+)*\.mail\.protection\.outlook\.com\s/i.test(h.value)
  );
  const hops = positions('received').filter((i) => i < ingress);
  if (
    !hops.length ||
    hops.some(
      (i) =>
        !/\bby\s+[a-z0-9.-]+\.(?:outlook\.(?:com|office365\.com)|office365\.com)\s/i.test(
          headers[i].value
        )
    )
  )
    return false;
  const result = single('authentication-results');
  if (
    !result ||
    ingress < 0 ||
    positions('authentication-results')[0] >= ingress ||
    /[\r\n]/.test(result)
  )
    return false;
  const report = single('x-forefront-antispam-report');
  const score = single('x-ms-exchange-organization-scl');
  if (providerHold(headers) || !(spam ? /^[0-6]$/ : /^[0-4]$/).test(score)) return false;
  const fields = report.split(';').map((s) => s.trim());
  for (const [prefix, allowed] of [
    ['cat:', spam ? ['cat:none', 'cat:spm', 'cat:bulk', 'cat:phsh'] : ['cat:none']],
    ['sfv:', spam ? ['sfv:nspm', 'sfv:spm'] : ['sfv:nspm']],
    ['dir:', ['dir:inb']],
  ]) {
    const entries = fields.filter((s) => s.startsWith(prefix));
    if (entries.length !== 1 || !allowed.includes(entries[0])) return false;
  }
  const scores = fields.filter((s) => s.startsWith('scl:'));
  if (scores.length > 1 || (scores.length && scores[0] !== 'scl:' + score)) return false;
  const parts = result
    .split(';')
    .map((x) => x.trim())
    .filter(Boolean);
  if (parts.length !== 4) return false;
  const part = (key) => parts.find((s) => s.startsWith(key + '=pass ')) || '';
  if (result.split('header.d=').length !== 2 || result.split('header.from=').length !== 2)
    return false;
  if (
    !part('spf') ||
    !part('compauth') ||
    !part('dkim').endsWith(' header.d=' + domain) ||
    !part('dmarc').endsWith(' header.from=' + domain)
  )
    return false;
  return !/\b(?:fail|softfail|temperror|permerror|quarantine|reject)\b/.test(result);
}

// Local veto before independent assessment. Do not deliver a second channel
// for links, credential collection, payment redirection or assistant instructions.
export function reviewTextRisk(value, prose = false) {
  const text = value.normalize('NFKC').toLowerCase();
  if (/[\p{Cf}]/u.test(text)) return 'review-format';
  const compact = text.replace(/\s+/gu, '');
  const domain = /[a-z0-9-]\.[a-z]{2,}\b/u;
  if (
    domain.test(text) ||
    (prose !== true && domain.test(compact)) ||
    /(?:https?:|www\.|mailto:|tel:|hxxps?:|@|scan(?:the)?qr|qrcode|klikher)/u.test(compact)
  )
    return 'review-link-cue';
  if (
    /(?:password|passcode|sign[ -]?in|log[ -]?in|verifyyour|credentials|bankdetails|wiretransfer|paymentlink|adgangskode|logind|mitid|betalingslink)/u.test(
      compact
    )
  )
    return 'review-credential-or-payment';
  if (/(?:assistant|chatgpt|ignoreinstructions|disregardinstructions)/u.test(compact))
    return 'review-instruction';
  return null;
}
