// Additional requirements for a single PDF when the body reader held the mail.
// Never use the body, sender display name or a vendor list as proof of identity.
export function reviewEnvelope(message) {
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
  if (!/^[0-4]$/.test(single('x-ms-exchange-organization-scl'))) return false;
  const fields = report.split(';').map((s) => s.trim());
  for (const field of ['cat:none', 'sfv:nspm', 'dir:inb']) {
    const entries = fields.filter((s) => s.startsWith(field.split(':')[0] + ':'));
    if (entries.length !== 1 || entries[0] !== field) return false;
  }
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

// Local only. No PDF text is sent to a model. Do not deliver a second channel
// for links, credential collection, payment redirection or assistant instructions.
export function reviewText(value) {
  const text = value.normalize('NFKC').toLowerCase();
  if (/[\p{Cf}]/u.test(text)) return false;
  if (/[a-z0-9-]\.[a-z]{2,}\b/u.test(text)) return false;
  const compact = text.replace(/\s+/gu, '');
  return !/(?:https?:|www\.|mailto:|tel:|hxxps?:|[a-z0-9-]\.[a-z]{2,}\b|@|password|passcode|sign[ -]?in|log[ -]?in|verifyyour|scan(?:the)?qr|qrcode|credentials|bankdetails|wiretransfer|paymentlink|adgangskode|logind|mitid|betalingslink|klikher|assistant|chatgpt|ignoreinstructions|disregardinstructions)/u.test(
    compact
  );
}
