import { deflateSync } from 'node:zlib';
export function syntheticPdf(
  text = 'Invoice 123 Total DKK 123.00',
  extra = '',
  { cmap = false, inline = false, pageExtra = '', title = '', blank = false, objects = [] } = {}
) {
  let s = '%PDF-1.4\n';
  const offsets = [];
  const image = inline ? 'q BI /W 1 /H 1 /BPC 8 /CS /RGB /F /ASCIIHexDecode ID FF0000> EI Q\n' : '';
  const map =
    'begincmap\n1 begincodespacerange\n<00> <FF>\nendcodespacerange\n1 beginbfchar\n<41> <0041>\nendbfchar\nendcmap\n';
  const stream = deflateSync(
    Buffer.from(image + 'BT /F1 12 Tf 10 100 Td (' + text + ') Tj ET\n')
  ).toString('latin1');
  const next = cmap ? 7 : 6;
  const info = next + Number(blank);
  for (const obj of [
    '<< /Type /Catalog /Pages 2 0 R ' + extra + ' >>',
    '<< /Type /Pages /Kids [3 0 R' +
      (blank ? ' ' + next + ' 0 R' : '') +
      '] /Count ' +
      (blank ? 2 : 1) +
      ' >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R ' +
      pageExtra +
      ' >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica ' +
      (cmap ? '/ToUnicode 6 0 R ' : '') +
      '>>',
    '<< /Filter /FlateDecode /Length ' + stream.length + ' >>\nstream\n' + stream + '\nendstream',
    ...(cmap ? ['<< /Length ' + map.length + ' >>\nstream\n' + map + 'endstream'] : []),
    ...(blank ? ['<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Resources << >> >>'] : []),
    ...(title ? ['<< /Title (' + title + ') >>'] : []),
    ...objects,
  ]) {
    offsets.push(s.length);
    s += offsets.length + ' 0 obj\n' + obj + '\nendobj\n';
  }
  const pos = s.length;
  s += 'xref\n0 ' + (offsets.length + 1) + '\n0000000000 65535 f \n';
  for (const offset of offsets) s += String(offset).padStart(10, '0') + ' 00000 n \n';
  return Buffer.from(
    s +
      'trailer\n<< /Size ' +
      (offsets.length + 1) +
      ' /Root 1 0 R ' +
      (title ? '/Info ' + info + ' 0 R' : '') +
      ' >>\nstartxref\n' +
      pos +
      '\n%%EOF\n',
    'latin1'
  );
}

export function inbound() {
  const author = { emailAddress: { address: 'author@example.org' } };
  const internetMessageHeaders = [
    {
      name: 'Received',
      value:
        'from edge.mail.protection.outlook.com by host.outlook.office365.com with Microsoft SMTP Server',
    },
    {
      name: 'Authentication-Results',
      value:
        'spf=pass smtp.mailfrom=example.org; dkim=pass (signature was verified) header.d=example.org; dmarc=pass action=none header.from=example.org; compauth=pass reason=100',
    },
    {
      name: 'Received',
      value: 'from mx.example.org by edge.mail.protection.outlook.com with Microsoft SMTP Server',
    },
    { name: 'From', value: 'Example <author@example.org>' },
    { name: 'X-MS-Exchange-Organization-SCL', value: '1' },
    { name: 'X-Forefront-Antispam-Report', value: 'SFV:NSPM;CAT:NONE;DIR:INB;' },
  ];
  return { sender: author, from: author, internetMessageHeaders };
}

// Generated without visiting any URL. The indirect variant gives the action
// its own object so tests can also exercise secondary references to it.
export function linkedPdf(
  target = 'https://www.example.org/support/',
  {
    annotation = '',
    action = '',
    catalog = '',
    indirect = false,
    flags = '/F 4',
    rect = '10 10 100 30',
    text = 'Invoice 123',
  } = {}
) {
  const uri = '<< /Type /Action /S /URI /URI (' + target + ') ' + action + ' >>';
  const item =
    '<< /Type /Annot /Subtype /Link /Rect [' +
    rect +
    '] ' +
    flags +
    ' /Border [0 0 0] /A ' +
    (indirect ? '6 0 R' : uri) +
    ' ' +
    annotation +
    ' >>';
  return syntheticPdf(text, catalog, {
    pageExtra: '/Annots [' + (indirect ? '7 0 R' : item) + ']',
    objects: indirect ? [uri, item] : [],
  });
}

export function updatedPdf({
  base = syntheticPdf(),
  property = '/Title (Payment summary)',
  root = 1,
  oid = 6,
  extra = '',
  trailer = '',
} = {}) {
  const prev = Number(/startxref\n([0-9]+)/.exec(base.toString('latin1'))[1]);
  const obj = oid + ' 0 obj\n<< ' + property + ' >>\nendobj\n' + extra;
  const suffix =
    obj +
    'xref\n' +
    oid +
    ' 1\n' +
    String(base.length).padStart(10, '0') +
    ' 00000 n \ntrailer\n<< /Size ' +
    (oid + 1) +
    ' /Root ' +
    root +
    ' 0 R /Info ' +
    oid +
    ' 0 R /Prev ' +
    prev +
    ' ' +
    trailer +
    ' >>\nstartxref\n' +
    (base.length + obj.length) +
    '\n%%EOF\n';
  return Buffer.concat([base, Buffer.from(suffix, 'latin1')]);
}
