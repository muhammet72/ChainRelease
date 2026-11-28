/**
 * Client-side release report exporters (.md, .json, and zero-dependency binary PDF 1.4).
 */

const TR_CHAR_MAP: Record<string, string> = {
  ç: 'c',
  Ç: 'C',
  ğ: 'g',
  Ğ: 'G',
  ı: 'i',
  İ: 'I',
  ö: 'o',
  Ö: 'O',
  ş: 's',
  Ş: 'S',
  ü: 'u',
  Ü: 'U',
  '→': '->',
  '—': '-',
  '–': '-',
  '·': '*',
  '•': '-',
};

function sanitizePdfText(input: string): string {
  let out = '';
  for (const ch of input) {
    const mapped = TR_CHAR_MAP[ch] ?? ch;
    const code = mapped.charCodeAt(0);
    if (code >= 32 && code <= 126) {
      out += mapped;
    } else if (code === 9) {
      out += '  ';
    } else {
      out += '?';
    }
  }
  return out.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function wrapLine(line: string, maxChars: number): string[] {
  if (line.length <= maxChars) return [line];
  const result: string[] = [];
  let remaining = line;
  while (remaining.length > maxChars) {
    let splitAt = remaining.lastIndexOf(' ', maxChars);
    if (splitAt <= 0) splitAt = maxChars;
    result.push(remaining.slice(0, splitAt));
    remaining = remaining.slice(splitAt).trimStart();
  }
  if (remaining.length > 0) result.push(remaining);
  return result;
}

/**
 * Generates a valid, multi-page PDF 1.4 document from plain/markdown text without external libraries.
 */
export function buildPdfFromText(title: string, bodyText: string): Uint8Array {
  const rawLines = [title, '='.repeat(Math.min(72, Math.max(24, title.length))), '', ...bodyText.split(/\r?\n/)];
  const wrappedLines: string[] = [];
  for (const line of rawLines) {
    wrappedLines.push(...wrapLine(line, 86));
  }

  const linesPerPage = 52;
  const pages: string[][] = [];
  for (let i = 0; i < wrappedLines.length; i += linesPerPage) {
    pages.push(wrappedLines.slice(i, i + linesPerPage));
  }
  if (pages.length === 0) pages.push([title]);

  // Object layout:
  // 1: Catalog, 2: Pages, 3: Font (Courier)
  // For each page idx p: contentObj = 4 + p*2, pageObj = 5 + p*2
  const objects: string[] = [];
  const pageObjNums: number[] = [];

  for (let p = 0; p < pages.length; p += 1) {
    const contentObjNum = 4 + p * 2;
    const pageObjNum = 5 + p * 2;
    pageObjNums.push(pageObjNum);

    const streamLines: string[] = ['BT', '/F1 9.5 Tf', '42 756 Td', '13.5 TL'];
    for (const line of pages[p]) {
      streamLines.push(`(${sanitizePdfText(line)}) Tj T*`);
    }
    streamLines.push('ET');
    const stream = streamLines.join('\n');
    const streamBytes = new TextEncoder().encode(stream).length;

    objects.push(
      `${contentObjNum} 0 obj\n<< /Length ${streamBytes} >>\nstream\n${stream}\nendstream\nendobj\n`,
    );
    objects.push(
      `${pageObjNum} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentObjNum} 0 R >>\nendobj\n`,
    );
  }

  const allObjects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    `2 0 obj\n<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(' ')}] /Count ${pageObjNums.length} >>\nendobj\n`,
    '3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n',
    ...objects,
  ];

  const encoder = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const header = encoder.encode('%PDF-1.4\n%\xFF\xFF\xFF\xFF\n');
  chunks.push(header);
  let offset = header.length;

  const offsets: number[] = [0];
  for (const objStr of allObjects) {
    offsets.push(offset);
    const bytes = encoder.encode(objStr);
    chunks.push(bytes);
    offset += bytes.length;
  }

  const xrefOffset = offset;
  const xrefLines = [`xref\n0 ${offsets.length}\n`, '0000000000 65535 f \n'];
  for (let i = 1; i < offsets.length; i += 1) {
    xrefLines.push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }
  const trailer =
    `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\n` +
    `startxref\n${xrefOffset}\n%%EOF\n`;
  chunks.push(encoder.encode(xrefLines.join('') + trailer));

  const totalLen = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(totalLen);
  let cursor = 0;
  for (const c of chunks) {
    out.set(c, cursor);
    cursor += c.length;
  }
  return out;
}

function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function safeFileTag(version: string): string {
  const clean = version.replace(/[^a-zA-Z0-9._-]/g, '_');
  return clean.startsWith('v') ? clean : `v${clean}`;
}

export function downloadReleaseMarkdown(version: string, markdown: string): void {
  const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
  triggerBrowserDownload(blob, `chainrelease-${safeFileTag(version)}-report.md`);
}

export function downloadReleaseJson(version: string, release: unknown): void {
  const blob = new Blob([JSON.stringify(release, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  triggerBrowserDownload(blob, `chainrelease-${safeFileTag(version)}-manifest.json`);
}

export function downloadReleasePdf(version: string, markdown: string): void {
  const pdfBytes = buildPdfFromText(`ChainRelease Verification Report (${safeFileTag(version)})`, markdown);
  const copy = new Uint8Array(pdfBytes.byteLength);
  copy.set(pdfBytes);
  const blob = new Blob([copy.buffer], { type: 'application/pdf' });
  triggerBrowserDownload(blob, `chainrelease-${safeFileTag(version)}-report.pdf`);
}
