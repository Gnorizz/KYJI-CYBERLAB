import { describe, expect, it } from 'vitest';
import {
  analyzeEvidenceBuffer,
  computeEntropy,
  computeSha256,
  detectFileType,
} from '@electron/forensics/file-analyzer';
import { parsePcapBuffer } from '@electron/forensics/pcap-parser';
import { normalizeTimestamp } from '@electron/forensics/timeline-engine';
import { buildForensicPdf } from '@electron/forensics/report-generator';
import { FORENSIC_CASE_PACKS, getCasePack, listCasePacks } from '@electron/forensics/case-packs';

function buildMinimalZipWithEntry(entryName: string, content: Buffer): Buffer {
  const nameBuf = Buffer.from(entryName, 'utf8');
  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0, 6);
  localHeader.writeUInt16LE(0, 8); // store
  localHeader.writeUInt32LE(content.length, 18);
  localHeader.writeUInt32LE(content.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  nameBuf.copy(localHeader, 30);

  const cdOffset = localHeader.length + content.length;
  const cdHeader = Buffer.alloc(46 + nameBuf.length);
  cdHeader.writeUInt32LE(0x02014b50, 0);
  cdHeader.writeUInt16LE(20, 4);
  cdHeader.writeUInt16LE(20, 6);
  cdHeader.writeUInt16LE(0, 10);
  cdHeader.writeUInt32LE(content.length, 20);
  cdHeader.writeUInt32LE(content.length, 24);
  cdHeader.writeUInt16LE(nameBuf.length, 28);
  cdHeader.writeUInt32LE(0, 42);
  nameBuf.copy(cdHeader, 46);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(cdHeader.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);

  return Buffer.concat([localHeader, content, cdHeader, eocd]);
}

describe('Phase 8 forensic parsers, timestamps, PDF generator & case packs', () => {
  it('computes SHA-256 and Shannon entropy deterministically', () => {
    const zeros = Buffer.alloc(64, 0);
    expect(computeEntropy(zeros)).toBe(0);
    expect(computeSha256(zeros)).toMatch(/^[a-f0-9]{64}$/);
    const varied = Buffer.from('0123456789abcdef'.repeat(4), 'utf8');
    expect(computeEntropy(varied)).toBeCloseTo(4, 1);
  });

  it('detects magic bytes and inspects ZIP central directory without decompression', () => {
    const zip = buildMinimalZipWithEntry('../../etc/cron.d/backdoor', Buffer.from('test'));
    expect(detectFileType(zip, 'bundle.zip').format).toBe('zip-archive');

    const analysis = analyzeEvidenceBuffer({
      analysisId: 'fa-test-zip',
      caseId: 'case-1',
      evidenceId: 'ev-1',
      filename: 'bundle.zip',
      sourceIdentifier: 'test:bundle.zip',
      buffer: zip,
    });
    expect(analysis.archiveEntries).toHaveLength(1);
    expect(analysis.archiveEntries[0]?.path).toBe('../../etc/cron.d/backdoor');
    expect(analysis.archiveEntries[0]?.suspiciousPath).toBe(true);
    expect(analysis.suspiciousCharacteristics.join(' ').toLowerCase()).toContain('suspicious path');
  });

  it('inspects PDF dictionary tokens safely without executing active content', () => {
    const pdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Type /Catalog /OpenAction 2 0 R /JavaScript (app.alert(1)) >> endobj\n/Author (OpsExport)\n%%EOF',
      'utf8',
    );
    const analysis = analyzeEvidenceBuffer({
      analysisId: 'fa-test-pdf',
      caseId: 'case-1',
      evidenceId: 'ev-2',
      filename: 'invoice.pdf',
      sourceIdentifier: 'test:invoice.pdf',
      buffer: pdf,
    });
    expect(analysis.detectedFormat).toBe('pdf');
    expect(analysis.suspiciousCharacteristics.join(' ')).toContain('/JavaScript');
    expect(analysis.suspiciousCharacteristics.join(' ')).toContain('/OpenAction');
  });

  it('parses real binary PCAP captures from corporate case packs and handles malformed buffers safely', () => {
    expect(listCasePacks()).toHaveLength(4);
    const blackLedger = getCasePack('pack-black-ledger');
    expect(blackLedger).toBeDefined();
    const pcapArt = blackLedger!.artefacts.find((a) => a.filename.endsWith('.pcap'));
    expect(pcapArt).toBeDefined();

    const parsed = parsePcapBuffer({
      caseId: 'case-bl',
      evidenceId: 'ev-pcap',
      buffer: pcapArt!.content,
    });
    expect(parsed.capture.format).toBe('pcap');
    expect(parsed.capture.parsedPackets).toBeGreaterThan(0);
    expect(parsed.sessions.length).toBeGreaterThan(0);

    // Unsupported/garbage magic fails gracefully with honest status
    const bad = parsePcapBuffer({
      caseId: 'case-bl',
      evidenceId: 'ev-bad',
      buffer: Buffer.from('NOT_A_PCAP_FILE_DATA'),
    });
    expect(bad.capture.format).toBe('unsupported');
    expect(bad.capture.parsingStatus).toBe('malformed');
    expect(bad.sessions).toHaveLength(0);
  });

  it('normalizes timestamps honestly across UTC, offset, local-assumed, ambiguous, and missing values', () => {
    const utc = normalizeTimestamp('2026-11-04T02:11:04Z');
    expect(utc.confidence).toBe('exact-utc');
    expect(utc.normalized).toBe('2026-11-04T02:11:04.000Z');

    const offset = normalizeTimestamp('2026-11-05T14:30:00+02:00');
    expect(offset.confidence).toBe('converted-offset');
    expect(offset.normalized).toBe('2026-11-05T12:30:00.000Z');

    const missing = normalizeTimestamp(null);
    expect(missing.confidence).toBe('missing');
    expect(missing.normalized).toBeNull();

    const amb = normalizeTimestamp('Nov 06 03:02:44');
    expect(['ambiguous', 'local-assumed']).toContain(amb.confidence);
  });

  it('generates a standards-compliant PDF 1.4 buffer with xref and %%EOF', () => {
    const pdf = buildForensicPdf({
      caseNumber: 'CASE-2026-101',
      title: 'Executive Briefing',
      organisation: 'Meridian Financial Group',
      evidence: [],
      findings: [],
      iocs: [],
    });
    const text = pdf.toString('latin1');
    expect(text.startsWith('%PDF-1.4')).toBe(true);
    expect(text).toContain('xref');
    expect(text.trimEnd().endsWith('%%EOF')).toBe(true);
    expect(FORENSIC_CASE_PACKS.every((p) => p.artefacts.length > 0)).toBe(true);
  });
});
