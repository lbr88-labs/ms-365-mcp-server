import { deflateSync } from 'node:zlib';
export function syntheticPdf(text = 'Invoice 123 Total DKK 123.00', extra = '') {
  let s = '%PDF-1.4\n';
  const offsets = [];
  const stream = deflateSync(Buffer.from('BT /F1 12 Tf 10 100 Td (' + text + ') Tj ET\n')).toString(
    'latin1'
  );
  for (const obj of [
    '<< /Type /Catalog /Pages 2 0 R ' + extra + ' >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    '<< /Filter /FlateDecode /Length ' + stream.length + ' >>\nstream\n' + stream + '\nendstream',
  ]) {
    offsets.push(s.length);
    s += offsets.length + ' 0 obj\n' + obj + '\nendobj\n';
  }
  const pos = s.length;
  s += 'xref\n0 6\n0000000000 65535 f \n';
  for (const offset of offsets) s += String(offset).padStart(10, '0') + ' 00000 n \n';
  return Buffer.from(
    s + 'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n' + pos + '\n%%EOF\n',
    'latin1'
  );
}
