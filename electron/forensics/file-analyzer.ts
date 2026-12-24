import { createHash } from 'node:crypto';
import {
  FORENSIC_LIMITS,
  type ArchiveEntryMeta,
  type FileAnalysisResult,
  type IocType,
  type ParsingStatus,
} from '@shared/contracts/forensics';
import { redactSecretsText } from '../security/redaction';

export interface DetectedFileType {
  readonly format: string;
  readonly mimeType: string;
  readonly magicHex: string;
  readonly isText: boolean;
  readonly isArchive: boolean;
  readonly isPcap: boolean;
  readonly isPdf: boolean;
}

const DOUBLE_EXTENSION_RE = /\.(pdf|docx?|xlsx?|pptx?|txt|csv|png|jpg|jpeg)\.(exe|dll|bat|cmd|ps1|vbs|js|sh|elf|scr)$/i;
const PATH_TRAVERSAL_RE = /(^|[/\\])\.\.([/\\]|$)/;
const STAGING_DIR_RE = /(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/|\\temp\\|\\appdata\\local\\temp\\)/i;

const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const SHA256_RE = /\b[a-fA-F0-9]{64}\b/g;
const SHA1_RE = /\b[a-fA-F0-9]{40}\b/g;
const MD5_RE = /\b[a-fA-F0-9]{32}\b/g;
const URL_RE = /\bhttps?:\/\/[a-zA-Z0-9.-]+(?::\d{1,5})?(?:\/[^\s"'<>)]{0,180})?/gi;
const EMAIL_RE = /\b[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,180}\.[a-zA-Z]{2,16}\b/g;
const DOMAIN_RE = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|co|local|internal|corp|lan|finance|energy|logistics|bio|gov|edu|info|biz|xyz|top)\b/gi;
const ISO_TS_RE = /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?\b/g;
const SYSLOG_TS_RE = /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b/g;
const CLF_TS_RE = /\[\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]/g;

export function computeSha256(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

export function computeEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  const sampleLen = Math.min(buf.length, 262_144);
  for (let i = 0; i < sampleLen; i++) {
    counts[buf[i]!] = (counts[buf[i]!] ?? 0) + 1;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (c === 0) continue;
    const p = c / sampleLen;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

function looksMostlyText(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8192);
  if (sampleLen === 0) return true;
  let printable = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = buf[i]!;
    if (b === 0) return false;
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126) || b >= 128) {
      printable++;
    }
  }
  return printable / sampleLen >= 0.9;
}

export function detectFileType(buf: Buffer, filename?: string | null): DetectedFileType {
  const magicHex = buf.subarray(0, 12).toString('hex');
  const lowerName = (filename ?? '').toLowerCase();

  if (buf.length >= 4) {
    const u32le = buf.readUInt32LE(0);
    if (u32le === 0xa1b2c3d4 || u32le === 0xd4c3b2a1 || u32le === 0xa1b23c4d || u32le === 0x4d3cb2a1) {
      return { format: 'pcap', mimeType: 'application/vnd.tcpdump.pcap', magicHex, isText: false, isArchive: false, isPcap: true, isPdf: false };
    }
    if (u32le === 0x0a0d0d0a) {
      return { format: 'pcapng', mimeType: 'application/x-pcapng', magicHex, isText: false, isArchive: false, isPcap: true, isPdf: false };
    }
    if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
      return { format: 'elf-binary', mimeType: 'application/x-elf', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: false };
    }
    if (buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) {
      return { format: 'pdf', mimeType: 'application/pdf', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: true };
    }
    if (buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05 || buf[2] === 0x07)) {
      const mimeType = lowerName.endsWith('.docx')
        ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        : lowerName.endsWith('.xlsx')
          ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
          : 'application/zip';
      return { format: lowerName.endsWith('.docx') ? 'docx-zip' : lowerName.endsWith('.xlsx') ? 'xlsx-zip' : 'zip-archive', mimeType, magicHex, isText: false, isArchive: true, isPcap: false, isPdf: false };
    }
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
      return { format: 'png', mimeType: 'image/png', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: false };
    }
  }
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return { format: 'pe-executable', mimeType: 'application/vnd.microsoft.portable-executable', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: false };
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return { format: 'gzip', mimeType: 'application/gzip', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: false };
  }
  if (buf.length >= 263 && buf.subarray(257, 262).toString('ascii') === 'ustar') {
    return { format: 'tar-archive', mimeType: 'application/x-tar', magicHex, isText: false, isArchive: true, isPcap: false, isPdf: false };
  }
  if (buf.length >= 16 && buf.subarray(0, 15).toString('ascii') === 'SQLite format 3') {
    return { format: 'sqlite-db', mimeType: 'application/x-sqlite3', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: false };
  }
  if (lowerName.endsWith('.pcap')) {
    return { format: 'pcap-extension-mismatch', mimeType: 'application/octet-stream', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: false };
  }

  if (looksMostlyText(buf)) {
    const head = buf.subarray(0, 4096).toString('utf8').trimStart();
    if (lowerName.endsWith('.json') || lowerName.endsWith('.jsonl') || head.startsWith('{') || head.startsWith('[')) {
      return { format: lowerName.endsWith('.jsonl') ? 'json-lines' : 'json', mimeType: 'application/json', magicHex, isText: true, isArchive: false, isPcap: false, isPdf: false };
    }
    if (lowerName.endsWith('.csv')) {
      return { format: 'csv', mimeType: 'text/csv', magicHex, isText: true, isArchive: false, isPcap: false, isPdf: false };
    }
    if (lowerName.endsWith('.log') || /(auth|syslog|access|audit)/i.test(lowerName)) {
      return { format: 'log-text', mimeType: 'text/plain', magicHex, isText: true, isArchive: false, isPcap: false, isPdf: false };
    }
    if (head.startsWith('#!') || /\.(sh|ps1|py|js)$/.test(lowerName)) {
      return { format: 'script-text', mimeType: 'text/plain', magicHex, isText: true, isArchive: false, isPcap: false, isPdf: false };
    }
    return { format: 'plain-text', mimeType: 'text/plain', magicHex, isText: true, isArchive: false, isPcap: false, isPdf: false };
  }

  return { format: 'unknown-binary', mimeType: 'application/octet-stream', magicHex, isText: false, isArchive: false, isPcap: false, isPdf: false };
}

/**
 * Safe ZIP central-directory inspector: reads member metadata only.
 * NEVER decompresses, extracts, or executes any member bytes.
 */
function inspectZipCentralDirectory(buf: Buffer): { entries: ArchiveEntryMeta[]; warnings: string[] } {
  const entries: ArchiveEntryMeta[] = [];
  const warnings: string[] = [];
  const minOffset = Math.max(0, buf.length - 65_557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    warnings.push('ZIP end-of-central-directory record not found; archive may be truncated or malformed.');
    return { entries, warnings };
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  let offset = cdOffset;
  let inspected = 0;

  while (offset + 46 <= buf.length && inspected < Math.min(totalEntries, FORENSIC_LIMITS.maxArchiveEntries)) {
    if (buf.readUInt32LE(offset) !== 0x02014b50) {
      warnings.push('Malformed central directory header encountered.');
      break;
    }
    const flags = buf.readUInt16LE(offset + 8);
    const methodNum = buf.readUInt16LE(offset + 10);
    const compressedBytes = buf.readUInt32LE(offset + 20);
    const uncompressedBytes = buf.readUInt32LE(offset + 24);
    const nameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    const nameStart = offset + 46;
    const nameEnd = nameStart + nameLen;
    if (nameEnd > buf.length) break;

    const entryPath = buf.subarray(nameStart, nameEnd).toString('utf8').slice(0, 260);
    const suspiciousPath = PATH_TRAVERSAL_RE.test(entryPath) || entryPath.startsWith('/') || DOUBLE_EXTENSION_RE.test(entryPath);
    if (suspiciousPath) warnings.push(`Archive member has suspicious path or extension: ${entryPath}`);
    if (compressedBytes > 0 && uncompressedBytes / compressedBytes > 100) {
      warnings.push(`High compression ratio (>100:1) observed on member: ${entryPath}`);
    }

    entries.push({
      path: entryPath,
      uncompressedBytes,
      compressedBytes,
      method: methodNum === 0 ? 'store' : methodNum === 8 ? 'deflate' : `method-${methodNum}`,
      encrypted: (flags & 0x1) !== 0,
      suspiciousPath,
    });
    offset = nameEnd + extraLen + commentLen;
    inspected++;
  }

  if (totalEntries > FORENSIC_LIMITS.maxArchiveEntries) {
    warnings.push(`Archive contains ${totalEntries} entries; inspection capped at ${FORENSIC_LIMITS.maxArchiveEntries}.`);
  }
  return { entries, warnings };
}

/**
 * Safe POSIX TAR header inspector: lists metadata only; never extracts bytes.
 */
function inspectTarHeaders(buf: Buffer): { entries: ArchiveEntryMeta[]; warnings: string[] } {
  const entries: ArchiveEntryMeta[] = [];
  const warnings: string[] = [];
  let offset = 0;

  while (offset + 512 <= buf.length && entries.length < FORENSIC_LIMITS.maxArchiveEntries) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const nameRaw = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const sizeOctal = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const size = parseInt(sizeOctal || '0', 8);
    if (!Number.isFinite(size) || size < 0) {
      warnings.push('Malformed TAR member size header encountered.');
      break;
    }
    const suspiciousPath = PATH_TRAVERSAL_RE.test(nameRaw) || nameRaw.startsWith('/') || DOUBLE_EXTENSION_RE.test(nameRaw);
    if (suspiciousPath) warnings.push(`TAR member has suspicious path or extension: ${nameRaw}`);
    entries.push({
      path: nameRaw.slice(0, 260),
      uncompressedBytes: size,
      compressedBytes: size,
      method: 'tar',
      encrypted: false,
      suspiciousPath,
    });
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return { entries, warnings };
}

/**
 * Safe PDF metadata dictionary scanner (regex over bounded ASCII header/trailer).
 * NEVER renders, evaluates, or executes PDF streams, JavaScript, or actions.
 */
function inspectPdfMetadata(buf: Buffer): { metadata: Record<string, string>; warnings: string[] } {
  const slice = buf.subarray(0, Math.min(buf.length, 262_144)).toString('latin1');
  const metadata: Record<string, string> = {};
  const warnings: string[] = [];

  const versionMatch = /^%PDF-(\d\.\d)/.exec(slice);
  if (versionMatch?.[1]) metadata['pdfVersion'] = versionMatch[1];

  const fields = ['Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer', 'CreationDate', 'ModDate'];
  for (const field of fields) {
    const re = new RegExp(`\\/${field}\\s*\\(([^)]{0,180})\\)`);
    const m = re.exec(slice);
    if (m?.[1]) {
      metadata[field] = redactSecretsText(m[1].replace(/[^\x20-\x7e]/g, '').trim());
    }
  }

  if (/\/(JavaScript|JS)\b/.test(slice)) {
    warnings.push('PDF dictionary references /JavaScript or /JS token (not executed).');
  }
  if (/\/OpenAction\b/.test(slice)) {
    warnings.push('PDF dictionary contains /OpenAction entry (not executed).');
  }
  if (/\/Launch\b/.test(slice)) {
    warnings.push('PDF dictionary contains /Launch entry (not executed).');
  }
  return { metadata, warnings };
}

export interface ExtractedIocCandidate {
  iocType: IocType;
  value: string;
  context: string;
}

export function extractIocCandidates(text: string): ExtractedIocCandidate[] {
  const bounded = text.slice(0, 262_144);
  const seen = new Set<string>();
  const out: ExtractedIocCandidate[] = [];

  const push = (iocType: IocType, rawValue: string, idx: number) => {
    const value = rawValue.trim();
    if (!value) return;
    const key = `${iocType}:${value.toLowerCase()}`;
    if (seen.has(key) || out.length >= 120) return;
    seen.add(key);
    const start = Math.max(0, idx - 28);
    const end = Math.min(bounded.length, idx + value.length + 28);
    const context = redactSecretsText(bounded.slice(start, end).replace(/\s+/g, ' ').trim());
    out.push({ iocType, value, context });
  };

  for (const m of bounded.matchAll(URL_RE)) push('url', m[0], m.index ?? 0);
  for (const m of bounded.matchAll(EMAIL_RE)) push('email', m[0], m.index ?? 0);
  for (const m of bounded.matchAll(IPV4_RE)) {
    const ip = m[0];
    if (ip === '0.0.0.0' || ip === '255.255.255.255' || ip === '127.0.0.1') continue;
    push('ipv4', ip, m.index ?? 0);
  }
  for (const m of bounded.matchAll(SHA256_RE)) push('sha256', m[0].toLowerCase(), m.index ?? 0);
  for (const m of bounded.matchAll(SHA1_RE)) {
    const v = m[0].toLowerCase();
    if (![...seen].some((k) => k.startsWith('sha256:') && k.includes(v))) {
      push('sha1', v, m.index ?? 0);
    }
  }
  for (const m of bounded.matchAll(MD5_RE)) {
    const v = m[0].toLowerCase();
    if (![...seen].some((k) => (k.startsWith('sha256:') || k.startsWith('sha1:')) && k.includes(v))) {
      push('md5', v, m.index ?? 0);
    }
  }
  for (const m of bounded.matchAll(DOMAIN_RE)) {
    const d = m[0].toLowerCase();
    if (/^\d+\.\d+\.\d+\.\d+$/.test(d)) continue;
    push('domain', d, m.index ?? 0);
  }

  return out;
}

export function extractTimestampsFromText(text: string): string[] {
  const bounded = text.slice(0, 131_072);
  const found = new Set<string>();
  for (const m of bounded.matchAll(ISO_TS_RE)) {
    found.add(m[0]);
    if (found.size >= 100) break;
  }
  for (const m of bounded.matchAll(CLF_TS_RE)) {
    found.add(m[0].slice(1, -1));
    if (found.size >= 100) break;
  }
  for (const m of bounded.matchAll(SYSLOG_TS_RE)) {
    found.add(m[0]);
    if (found.size >= 100) break;
  }
  return [...found];
}

export function analyzeEvidenceBuffer(params: {
  analysisId: string;
  caseId: string;
  evidenceId: string;
  filename?: string | null;
  sourceIdentifier: string;
  buffer: Buffer;
}): FileAnalysisResult {
  const { buffer, filename, sourceIdentifier } = params;
  const sha256 = computeSha256(buffer);
  const detected = detectFileType(buffer, filename);
  const entropy = computeEntropy(buffer);

  const pathFlags: string[] = [];
  const suspicious: string[] = [];
  const documentMetadata: Record<string, string> = {};
  let archiveEntries: ArchiveEntryMeta[] = [];
  let parsingStatus: ParsingStatus = 'parsed';
  let limitations = 'Static safe analysis only. Artefact contents are never executed or decompressed.';
  let logEntryCount = 0;
  let extractedTimestamps: string[] = [];
  let extractedIocCandidates: ExtractedIocCandidate[] = [];
  let textExcerpt = '';

  const targetPath = filename ?? sourceIdentifier;
  if (PATH_TRAVERSAL_RE.test(targetPath)) pathFlags.push('path-traversal-segment');
  if (DOUBLE_EXTENSION_RE.test(targetPath)) {
    pathFlags.push('double-extension');
    suspicious.push(`Double extension detected on filename "${targetPath}".`);
  }
  if (STAGING_DIR_RE.test(sourceIdentifier)) {
    pathFlags.push('staging-directory');
    suspicious.push(`Artefact originates from a temporary/staging path (${sourceIdentifier}).`);
  }
  if (/^\.[^/\\]/.test(filename ?? '')) {
    pathFlags.push('hidden-dotfile');
  }

  if (buffer.length > FORENSIC_LIMITS.maxEvidenceBytes && !detected.isPcap) {
    parsingStatus = 'oversized';
    limitations = `Artefact exceeds ${FORENSIC_LIMITS.maxEvidenceBytes} byte analysis limit.`;
  } else if (detected.format === 'pcap-extension-mismatch') {
    parsingStatus = 'malformed';
    suspicious.push('File extension is .pcap, but magic bytes do not match PCAP or PCAPNG.');
  } else if (detected.format === 'zip-archive' || detected.format === 'docx-zip' || detected.format === 'xlsx-zip') {
    const res = inspectZipCentralDirectory(buffer);
    archiveEntries = res.entries;
    suspicious.push(...res.warnings);
    limitations = 'ZIP central-directory metadata inspected without decompressing or executing entries.';
    if (res.entries.length === 0) parsingStatus = 'partial';
  } else if (detected.format === 'tar-archive') {
    const res = inspectTarHeaders(buffer);
    archiveEntries = res.entries;
    suspicious.push(...res.warnings);
    limitations = 'TAR member headers inspected without extracting or executing entries.';
  } else if (detected.isPdf) {
    const res = inspectPdfMetadata(buffer);
    Object.assign(documentMetadata, res.metadata);
    suspicious.push(...res.warnings);
    const asciiStrings = buffer.subarray(0, Math.min(buffer.length, 65_536)).toString('latin1');
    extractedIocCandidates = extractIocCandidates(asciiStrings);
    extractedTimestamps = extractTimestampsFromText(asciiStrings);
    limitations = 'PDF dictionary metadata extracted statically; streams, scripts, and actions are never executed.';
  } else if (detected.isText) {
    const text = buffer.toString('utf8');
    textExcerpt = redactSecretsText(text.slice(0, FORENSIC_LIMITS.maxTextPreviewBytes));
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
    logEntryCount = lines.length;
    extractedTimestamps = extractTimestampsFromText(text);
    extractedIocCandidates = extractIocCandidates(text);

    if (detected.format === 'json' || detected.format === 'json-lines') {
      try {
        if (detected.format === 'json') {
          const parsed = JSON.parse(text) as unknown;
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            documentMetadata['topLevelKeys'] = Object.keys(parsed).slice(0, 20).join(', ');
          } else if (Array.isArray(parsed)) {
            documentMetadata['recordCount'] = String(parsed.length);
            logEntryCount = parsed.length;
          }
        } else {
          let validLines = 0;
          for (const line of lines.slice(0, 2000)) {
            JSON.parse(line);
            validLines++;
          }
          documentMetadata['validJsonLines'] = String(validLines);
        }
      } catch {
        parsingStatus = 'partial';
        limitations = 'JSON/JSONL structure contained syntax errors; fell back to safe text extraction.';
      }
    }
    if (/(curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash)|base64\s+-d|nc\s+-e)/i.test(text)) {
      suspicious.push('Text contains shell download/decode pipeline pattern (never executed).');
    }
    if (/(chmod\s+\+x|\/etc\/shadow|authorized_keys|sudoers)/i.test(text)) {
      suspicious.push('Text references privilege/persistence paths or permission changes.');
    }
  } else if (detected.isPcap) {
    parsingStatus = 'parsed';
    limitations = 'Binary packet capture detected. Inspect detailed flows, DNS, HTTP, and TLS metadata in Network Analysis.';
  } else if (detected.format === 'elf-binary' || detected.format === 'pe-executable') {
    parsingStatus = 'partial';
    if (entropy >= 7.2) {
      suspicious.push(`High byte entropy (${entropy} bits/byte) may indicate compression, encryption, or packing.`);
    }
    limitations = 'Executable header identified safely; binary disassembly and dynamic execution are prohibited.';
  } else {
    parsingStatus = 'unsupported';
    if (entropy >= 7.5) {
      suspicious.push(`Very high byte entropy (${entropy} bits/byte) observed.`);
    }
    limitations = 'Unrecognized binary format. Only magic bytes, SHA-256 hash, and entropy were computed.';
  }

  return {
    id: params.analysisId,
    caseId: params.caseId,
    evidenceId: params.evidenceId,
    detectedFormat: detected.format,
    mimeType: detected.mimeType,
    magicHex: detected.magicHex,
    sha256,
    sizeBytes: buffer.length,
    entropyBitsPerByte: entropy,
    parsingStatus,
    pathFlags,
    suspiciousCharacteristics: suspicious,
    documentMetadata,
    archiveEntries,
    logEntryCount,
    extractedTimestamps,
    extractedIocCandidates,
    textExcerpt,
    limitations,
    analyzedAt: new Date().toISOString(),
  };
}
