import { createHash, randomUUID } from 'node:crypto';
import type {
  ForensicCaseDetail,
  ForensicReportDetail,
  ForensicReportSummary,
  ReportExportResult,
} from '@shared/contracts/forensics';
import type { DatabaseService } from '../services/database.service';
import type { SecurityAuditService } from '../execution/audit.service';
import { redactSecretsText } from '../security/redaction';
import { ForensicError } from './errors';

interface ReportRow {
  id: string;
  case_id: string;
  case_number: string;
  title: string;
  format_version: string;
  sha256: string;
  payload_json: string;
  evidence_count: number;
  finding_count: number;
  ioc_count: number;
  timeline_count: number;
  generated_by: string;
  created_at: string;
}

function pdfEscape(text: string): string {
  return text
    .replace(/[^\x20-\x7e]/g, '?')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapLine(text: string, maxChars: number): string[] {
  const clean = redactSecretsText(text).replace(/\r?\n/g, ' ');
  if (clean.length <= maxChars) return [clean];
  const out: string[] = [];
  let cursor = 0;
  while (cursor < clean.length) {
    out.push(clean.slice(cursor, cursor + maxChars));
    cursor += maxChars;
    if (out.length > 16) {
      out.push('... [truncated]');
      break;
    }
  }
  return out;
}

/**
 * Minimal, zero-dependency, standards-compliant PDF 1.4 generator.
 * Builds proper multi-page text content streams, Helvetica/Courier fonts,
 * and an exact byte-offset xref table. Zero external binaries or libraries.
 */
export function buildForensicPdf(reportPayload: Record<string, unknown>): Buffer {
  const lines: string[] = [];
  const push = (text = '', max = 92) => {
    if (text.length === 0) lines.push('');
    else lines.push(...wrapLine(text, max));
  };

  push(`KYJI CYBERLAB — FORENSIC INVESTIGATION REPORT`);
  push(`${String(reportPayload['caseNumber'] ?? '')} | ${String(reportPayload['title'] ?? '')}`);
  push(`Organisation: ${String(reportPayload['organisation'] ?? '')}`);
  push(`Generated: ${String(reportPayload['generatedAt'] ?? '')} | Digest: ${String(reportPayload['reportVersion'] ?? '1.0.0')}`);
  push('='.repeat(88));
  push();

  push('1. EXECUTIVE SUMMARY & SCOPE');
  push(String(reportPayload['description'] ?? 'No case summary recorded.'));
  push(`Integrity Note: ${String(reportPayload['integrityGuaranteeNote'] ?? '')}`);
  push();

  const evidence = (reportPayload['evidence'] as Record<string, unknown>[]) ?? [];
  push(`2. EVIDENCE INVENTORY (${evidence.length} artefact(s))`);
  if (evidence.length === 0) {
    push('  No evidence preserved in this case.');
  } else {
    for (const ev of evidence.slice(0, 60)) {
      push(`  [${String(ev['integrityStatus'])}] ${String(ev['label'])} (${String(ev['recognizedType'])}, ${String(ev['sizeBytes'])} B)`);
      push(`    SHA-256: ${String(ev['sha256'])} | Origin: ${String(ev['originClass'])} | Epistemic: ${String(ev['epistemicClass'])}`);
    }
  }
  push();

  const findings = (reportPayload['findings'] as Record<string, unknown>[]) ?? [];
  push(`3. FINDINGS & INTERPRETATIONS (${findings.length})`);
  if (findings.length === 0) {
    push('  No findings recorded yet.');
  } else {
    for (const f of findings.slice(0, 40)) {
      push(`  [${String(f['severity']).toUpperCase()} | ${String(f['confidence'])} | ${String(f['epistemicClass'])}] ${String(f['title'])}`);
      push(`    ${String(f['statement'])}`);
      if (f['limitations']) push(`    Limitations: ${String(f['limitations'])}`);
    }
  }
  push();

  const iocs = (reportPayload['iocs'] as Record<string, unknown>[]) ?? [];
  push(`4. INDICATORS OF COMPROMISE (${iocs.length})`);
  if (iocs.length === 0) {
    push('  No indicators recorded.');
  } else {
    for (const ioc of iocs.slice(0, 60)) {
      push(`  - [${String(ioc['iocType'])}] ${String(ioc['value'])} (${String(ioc['classification'])}, conf=${String(ioc['confidence'])}, matches=${String(ioc['matchCount'])})`);
    }
  }
  push();

  const timeline = (reportPayload['timeline'] as Record<string, unknown>[]) ?? [];
  push(`5. RECONSTRUCTED TIMELINE (${timeline.length} event(s))`);
  if (timeline.length === 0) {
    push('  No timeline events reconstructed.');
  } else {
    for (const t of timeline.slice(0, 80)) {
      const ts = String(t['normalizedTimestamp'] ?? t['originalTimestamp'] ?? 'undated');
      push(`  ${ts} [${String(t['timestampConfidence'])}] (${String(t['targetHost'] ?? 'n/a')}) ${String(t['summary'])}`);
    }
  }
  push();

  push('6. LIMITATIONS & PROVENANCE NOTICE');
  push(String(reportPayload['limitationsNote'] ?? ''));

  // Paginate at 54 lines per US Letter page
  const pageSize = 54;
  const pages: string[][] = [];
  for (let i = 0; i < Math.max(lines.length, 1); i += pageSize) {
    pages.push(lines.slice(i, i + pageSize));
  }

  const objects: string[] = [];
  // Obj 1: Catalog, Obj 2: Pages, Obj 3: Font (Courier)
  objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  const pageObjNums: number[] = [];
  const nextStart = 4;
  for (let p = 0; p < pages.length; p++) {
    pageObjNums.push(nextStart + p * 2);
  }
  objects.push(
    `2 0 obj\n<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(' ')}] /Count ${pages.length} >>\nendobj\n`,
  );
  objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n');

  for (let p = 0; p < pages.length; p++) {
    const pageObjNum = pageObjNums[p]!;
    const contentObjNum = pageObjNum + 1;
    const cmds = ['BT', '/F1 8.5 Tf', '36 756 Td', '12 TL'];
    for (const line of pages[p]!) {
      cmds.push(`(${pdfEscape(line)}) Tj T*`);
    }
    cmds.push(`() Tj T* (Page ${p + 1} of ${pages.length}) Tj`);
    cmds.push('ET');
    const stream = cmds.join('\n');
    objects.push(
      `${pageObjNum} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentObjNum} 0 R >>\nendobj\n`,
    );
    objects.push(
      `${contentObjNum} 0 obj\n<< /Length ${Buffer.byteLength(stream, 'ascii')} >>\nstream\n${stream}\nendstream\nendobj\n`,
    );
  }

  let body = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, 'ascii'));
    body += obj;
  }
  const xrefPos = Buffer.byteLength(body, 'ascii');
  body += `xref\n0 ${offsets.length}\n`;
  body += '0000000000 65535 f \n';
  for (let i = 1; i < offsets.length; i++) {
    body += `${String(offsets[i]!).padStart(10, '0')} 00000 n \n`;
  }
  body += `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(body, 'ascii');
}

export class ForensicReportGenerator {
  private readonly database: DatabaseService;
  private readonly audit: SecurityAuditService;

  constructor(database: DatabaseService, audit: SecurityAuditService) {
    this.database = database;
    this.audit = audit;
  }

  generateSnapshot(detail: ForensicCaseDetail, actor: string, customTitle?: string): ForensicReportDetail {
    const db = this.database.getConnection();
    const id = `rpt-${randomUUID()}`;
    const now = new Date().toISOString();
    const title = customTitle ?? `${detail.summary.caseNumber} — Investigation Report`;

    const payload: Record<string, unknown> = {
      reportVersion: '1.0.0',
      reportId: id,
      caseId: detail.summary.id,
      caseNumber: detail.summary.caseNumber,
      title,
      organisation: detail.summary.organisation,
      severity: detail.summary.severity,
      status: detail.summary.status,
      description: redactSecretsText(detail.summary.description),
      labId: detail.summary.labId,
      environmentId: detail.summary.environmentId,
      generatedBy: actor,
      generatedAt: now,
      integrityGuaranteeNote:
        'SHA-256 digests and local SQLite immutability triggers detect accidental modification and record provenance, but do not provide tamper-proof protection against an administrator with direct local disk access.',
      limitationsNote:
        'Secrets and detected credentials are redacted from report exports. Observed facts, parsed facts, derived findings, and analyst interpretations are explicitly tagged and must not be conflated. External threat-intelligence feeds are disabled.',
      evidence: detail.evidence.map((e) => ({
        id: e.id,
        label: e.originalFilename ?? e.sourceIdentifier,
        sourceTargetId: e.sourceTargetId,
        acquisitionMethod: e.acquisitionMethod,
        recognizedType: e.recognizedType,
        sizeBytes: e.sizeBytes,
        sha256: e.sha256,
        originClass: e.originClass,
        epistemicClass: e.epistemicClass,
        integrityStatus: e.integrityStatus,
        collectedAt: e.collectedAt,
        limitations: redactSecretsText(e.limitations),
      })),
      captures: detail.captures.map((c) => ({
        id: c.id,
        format: c.format,
        parsedPackets: c.parsedPackets,
        totalPackets: c.totalPackets,
        truncated: c.truncated,
        protocolCounts: c.protocolCounts,
        observedHosts: c.observedHosts,
        limitations: c.limitations,
      })),
      iocs: detail.iocs.map((i) => ({
        iocType: i.iocType,
        value: redactSecretsText(i.value),
        classification: i.classification,
        confidence: i.confidence,
        provenance: i.provenance,
        matchCount: i.matchCount,
      })),
      correlations: detail.correlations.map((c) => ({
        correlationType: c.correlationType,
        entityValue: redactSecretsText(c.entityValue),
        from: `${c.fromRefType}:${c.fromRefId}`,
        to: `${c.toRefType}:${c.toRefId}`,
        explanation: redactSecretsText(c.explanation),
        confidence: c.confidence,
        epistemicClass: c.epistemicClass,
      })),
      timeline: detail.timeline.map((t) => ({
        normalizedTimestamp: t.normalizedTimestamp,
        originalTimestamp: t.originalTimestamp,
        timestampConfidence: t.timestampConfidence,
        targetHost: t.targetHost,
        sourceType: t.sourceType,
        category: t.category,
        summary: redactSecretsText(t.summary),
        epistemicClass: t.epistemicClass,
      })),
      findings: detail.findings.map((f) => ({
        id: f.id,
        title: f.title,
        severity: f.severity,
        confidence: f.confidence,
        epistemicClass: f.epistemicClass,
        statement: redactSecretsText(f.statement),
        limitations: redactSecretsText(f.limitations),
        supportingEvidenceIds: f.supportingEvidenceIds,
      })),
    };

    const payloadJson = JSON.stringify(payload, null, 2);
    const sha256 = createHash('sha256').update(payloadJson, 'utf8').digest('hex');

    db.prepare(
      `INSERT INTO forensic_reports (
        id, case_id, case_number, title, format_version, sha256, payload_json,
        evidence_count, finding_count, ioc_count, timeline_count, generated_by, created_at
      ) VALUES (?, ?, ?, ?, '1.0.0', ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      detail.summary.id,
      detail.summary.caseNumber,
      title,
      sha256,
      payloadJson,
      detail.evidence.length,
      detail.findings.length,
      detail.iocs.length,
      detail.timeline.length,
      actor,
      now,
    );

    this.audit.record({
      eventType: 'forensic.report_generated',
      actor,
      labId: detail.summary.labId,
      decision: 'allow',
      outcome: 'created',
      message: `Generated immutable forensic report snapshot ${id} (${sha256.slice(0, 16)}).`,
      metadata: { caseId: detail.summary.id, reportId: id, sha256 },
    });

    return this.getReport(id);
  }

  getReport(reportId: string): ForensicReportDetail {
    const row = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_reports WHERE id = ?')
      .get(reportId) as ReportRow | undefined;
    if (!row) {
      throw new ForensicError('FORENSIC_REPORT_NOT_FOUND', `Report "${reportId}" was not found.`);
    }
    return {
      id: row.id,
      caseId: row.case_id,
      caseNumber: row.case_number,
      title: row.title,
      formatVersion: row.format_version,
      sha256: row.sha256,
      payloadJson: row.payload_json,
      evidenceCount: row.evidence_count,
      findingCount: row.finding_count,
      iocCount: row.ioc_count,
      timelineCount: row.timeline_count,
      generatedBy: row.generated_by,
      createdAt: row.created_at,
    };
  }

  listReports(caseId?: string): ForensicReportSummary[] {
    const db = this.database.getConnection();
    const rows = (
      caseId
        ? db.prepare('SELECT * FROM forensic_reports WHERE case_id = ? ORDER BY created_at DESC').all(caseId)
        : db.prepare('SELECT * FROM forensic_reports ORDER BY created_at DESC').all()
    ) as ReportRow[];
    return rows.map((row) => ({
      id: row.id,
      caseId: row.case_id,
      caseNumber: row.case_number,
      title: row.title,
      formatVersion: row.format_version,
      sha256: row.sha256,
      evidenceCount: row.evidence_count,
      findingCount: row.finding_count,
      iocCount: row.ioc_count,
      timelineCount: row.timeline_count,
      generatedBy: row.generated_by,
      createdAt: row.created_at,
    }));
  }

  exportReport(reportId: string, format: 'json' | 'pdf', actor: string): ReportExportResult {
    const report = this.getReport(reportId);
    const safeSlug = report.caseNumber.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
    let buf: Buffer;
    let mimeType: string;
    let fileName: string;

    if (format === 'json') {
      buf = Buffer.from(report.payloadJson, 'utf8');
      mimeType = 'application/json';
      fileName = `${safeSlug}-report.json`;
    } else {
      const parsed = JSON.parse(report.payloadJson) as Record<string, unknown>;
      buf = buildForensicPdf(parsed);
      mimeType = 'application/pdf';
      fileName = `${safeSlug}-report.pdf`;
    }

    const sha256 = createHash('sha256').update(buf).digest('hex');

    this.audit.record({
      eventType: 'forensic.report_exported',
      actor,
      decision: 'allow',
      outcome: 'exported',
      message: `Exported report ${reportId} as ${format.toUpperCase()} (${buf.length} bytes).`,
      metadata: { reportId, format, sha256 },
    });

    return {
      reportId: report.id,
      fileName,
      mimeType,
      contentBase64: buf.toString('base64'),
      sha256,
      sizeBytes: buf.length,
    };
  }
}
