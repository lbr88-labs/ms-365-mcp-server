import { deflateSync } from 'node:zlib';
export function syntheticPdf(
  text = 'Invoice 123 Total DKK 123.00',
  extra = '',
  { cmap = false, inline = false, pageExtra = '', title = '', blank = false } = {}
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
