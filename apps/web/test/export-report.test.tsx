import { describe, expect, it } from 'vitest';
import { buildPdfFromText } from '../src/lib/export-report';

describe('buildPdfFromText (PDF 1.4 Release Report Generator)', () => {
  it('generates a valid multi-page PDF 1.4 binary with xref, EOF, and Turkish character sanitization', () => {
    const body = Array.from({ length: 70 }, (_, idx) =>
      `Line ${idx + 1}: Sürüm doğrulama raporu — Türkçe karakterler (ğüşıöç ĞÜŞİÖÇ) ve manifest özeti`,
    ).join('\n');

    const bytes = buildPdfFromText('ChainRelease Verification Report (v1.0.0)', body);
    const decoded = new TextDecoder('latin1').decode(bytes);

    expect(bytes.byteLength).toBeGreaterThan(1000);
    expect(decoded.startsWith('%PDF-1.4\n')).toBe(true);
    expect(decoded.includes('/Type /Catalog')).toBe(true);
    expect(decoded.includes('/Type /Pages')).toBe(true);
    expect(decoded.includes('/Count 2')).toBe(true);
    expect(decoded.includes('xref\n')).toBe(true);
    expect(decoded.trimEnd().endsWith('%%EOF')).toBe(true);
    expect(decoded.includes('Surum dogrulama raporu')).toBe(true);
  });
});
