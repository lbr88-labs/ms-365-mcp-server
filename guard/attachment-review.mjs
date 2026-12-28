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
  return envelopeStatus(message, spam, false) === 'authenticated';
}

export function linkAuthentication(message) {
  return envelopeStatus(message, false, true);
}

const isIngress = (h) =>
  h.name.toLowerCase() === 'received' &&
  /\bby\s+[a-z0-9-]+(?:\.[a-z0-9-]+)*\.mail\.protection\.outlook\.com\s/i.test(h.value);

// Diagnostic only, after the position veto. Never read a result value or
// choose a different ingress to authorize an attachment.
export function untrustedPosition(headers) {
  const ingress = headers.findIndex(isIngress);
  const result = headers.findIndex((h) => h.name.toLowerCase() === 'authentication-results');
  let intervening = false;
  for (let i = ingress + 1; i < headers.length; i++) {
    const h = headers[i];
    if (h.name.toLowerCase() !== 'received') continue;
    if (typeof h.value === 'string' && isIngress(h)) return 'position-multiple-ingress';
    if (i < result) intervening = true;
  }
  if (intervening) return 'position-prior-hop';
  return result === ingress + 1 ? 'position-adjacent' : 'position-same-hop';
}

// Report the first unmet requirement. Only receiver-side, unambiguous method
// verdicts may be labelled failures. Never include a header value in a result.
function envelopeStatus(message, spam, linked) {
  const address = message.from?.emailAddress?.address?.toLowerCase();
  if (!address || address !== message.sender?.emailAddress?.address?.toLowerCase())
    return 'auth-sender-mismatch';
  const domain = /^[^@\s]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/.exec(address)?.[1];
  if (!domain) return 'auth-sender-format';
  const headers = message.internetMessageHeaders;
  const positions = (name) => headers.flatMap((h, i) => (h.name.toLowerCase() === name ? [i] : []));
  const single = (name) => {
    const matches = positions(name);
    if (matches.length !== 1) return '';
    const raw = headers[matches[0]].value;
    if (typeof raw !== 'string' || raw.length > 8192) return '';
    const unfolded = raw.replace(/\r\n[ \t]+/g, ' ');
    if (/[\r\n\0]/.test(unfolded)) return '';
    return unfolded.trim().toLowerCase();
  };
  if (positions('resent-from').length) return 'auth-resent';
  if (positions('reply-to').length) return 'auth-reply-to';
  const authors = positions('from');
  if (!authors.length) return 'auth-from-missing';
  if (authors.length !== 1) return 'auth-from-duplicate';
  const from = single('from');
  // A comma inside one plainly quoted display name is not a mailbox separator.
  // Never split a list, extract a second address or infer identity from the name.
  const quoted = linked && /^"[a-z0-9 .&'(),_-]{1,128}"[ \t]+<[^<>]+>$/.test(from);
  if (
    from !== address &&
    !((quoted || /^[^<>@,;]*<[^<>]+>$/.test(from)) && from.endsWith('<' + address + '>'))
  )
    return 'auth-from-mismatch';
  // Accept one receiver-side verdict above the first Exchange Online ingress
  // hop. Sender-supplied lookalikes below ingress and duplicates fail closed.
  const ingress = headers.findIndex(isIngress);
  if (ingress < 0) return 'auth-ingress-missing';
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
    return 'auth-hop-unverified';
  const results = positions('authentication-results');
  if (!results.length) return 'auth-result-missing';
  if (results.length !== 1) return 'auth-result-duplicate';
  if (results[0] >= ingress) return 'auth-result-untrusted';
  const raw = single('authentication-results');
  if (!raw) return 'auth-result-malformed';
  // Horizontal tabs can separate tokens. Reject residual line breaks above.
  const result = linked ? raw.replace(/\t/g, ' ') : raw;
  const parts = result
    .split(';')
    .map((x) => x.trim())
    .filter(Boolean);
  if (providerHold(headers)) return 'auth-provider-hold';
  if (parts.some((s) => /^(?:spf|dkim|dmarc|compauth)=(?:fail|softfail)(?:\s|$)/.test(s)))
    return 'auth-result-fail';
  if (parts.some((s) => /^(?:spf|dkim|dmarc|compauth)=(?:temperror|permerror)(?:\s|$)/.test(s)))
    return 'auth-result-error';
  const methods = ['spf', 'dkim', 'dmarc', 'compauth'];
  const present = methods.filter((key) => parts.some((s) => s.startsWith(key + '=')));
  if (present.length !== methods.length) return 'auth-result-incomplete';
  if (parts.length !== 4) return 'auth-result-extra';
  const part = (key) => parts.find((s) => s.startsWith(key + '=pass ')) || '';
  if (
    !methods.every(part) ||
    /\b(?:fail|softfail|temperror|permerror|quarantine|reject)\b/.test(result)
  )
    return 'auth-result-nonpass';
  if (result.split('header.d=').length !== 2 || result.split('header.from=').length !== 2)
    return 'auth-alignment-evidence';
  if (
    !part('dkim').endsWith(' header.d=' + domain) ||
    !part('dmarc').endsWith(' header.from=' + domain)
  )
    return 'auth-alignment-mismatch';
  const report = single('x-forefront-antispam-report');
  const score = single('x-ms-exchange-organization-scl');
  if (!positions('x-ms-exchange-organization-scl').length) return 'auth-score-missing';
  if (!(spam ? /^[0-6]$/ : /^[0-4]$/).test(score)) return 'auth-score-policy';
  if (!positions('x-forefront-antispam-report').length) return 'auth-report-missing';
  if (!report) return 'auth-report-invalid';
  const fields = report.split(';').map((s) => s.trim());
  for (const [prefix, allowed] of [
    ['cat:', spam ? ['cat:none', 'cat:spm', 'cat:bulk', 'cat:phsh'] : ['cat:none']],
    ['sfv:', spam ? ['sfv:nspm', 'sfv:spm'] : ['sfv:nspm']],
    ['dir:', ['dir:inb']],
  ]) {
    const entries = fields.filter((s) => s.startsWith(prefix));
    if (entries.length !== 1 || !allowed.includes(entries[0])) return 'auth-report-policy';
  }
  const scores = fields.filter((s) => s.startsWith('scl:'));
  if (scores.length > 1 || (scores.length && scores[0] !== 'scl:' + score))
    return 'auth-score-conflict';
  return 'authenticated';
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
