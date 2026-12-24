import { randomUUID } from 'node:crypto';
import {
  FORENSIC_LIMITS,
  type AddFindingInput,
  type AddTimelineNoteInput,
  type AcquisitionOutcome,
  type AcquisitionTicket,
  type ConfirmAcquisitionInput,
  type CreateForensicCaseInput,
  type CreateIocInput,
  type FileAnalysisResult,
  type ForensicCaseDetail,
  type ForensicCasePackSummary,
  type ForensicCaseStatus,
  type ForensicCaseSummary,
  type ForensicEvidenceRecord,
  type ForensicFindingRecord,
  type ForensicReportDetail,
  type ForensicReportSummary,
  type ImportEvidenceInput,
  type ImportPlatformReferenceInput,
  type IocRecord,
  type NetworkCaptureRecord,
  type NetworkSessionRecord,
  type ReportExportResult,
  type RequestAcquisitionInput,
} from '@shared/contracts/forensics';
import type { DatabaseService } from '../services/database.service';
import type { IdentityService } from '../execution/identity.service';
import type { ExecutionBroker } from '../execution/broker.service';
import type { SecurityAuditService } from '../execution/audit.service';
import type { LabProvider } from '../range/provider';
import { redactSecretsText } from '../security/redaction';
import { ForensicAcquisitionService } from './acquisition.service';
import { getCasePack, listCasePacks } from './case-packs';
import { ForensicError } from './errors';
import { ForensicEvidenceStore } from './evidence-store';
import { analyzeEvidenceBuffer } from './file-analyzer';
import { ForensicIocEngine } from './ioc-engine';
import { parsePcapBuffer } from './pcap-parser';
import { ForensicReportGenerator } from './report-generator';
import { ForensicTimelineEngine } from './timeline-engine';

interface CaseRow {
  id: string;
  case_number: string;
  title: string;
  organisation: string;
  description: string;
  status: ForensicCaseStatus;
  severity: 'low' | 'medium' | 'high' | 'critical';
  lab_id: string | null;
  environment_id: string | null;
  created_at: string;
  updated_at: string;
}

interface AnalysisRow {
  id: string;
  case_id: string;
  evidence_id: string;
  detected_format: string;
  mime_type: string;
  magic_hex: string;
  sha256: string;
  size_bytes: number;
  entropy_bits: number;
  parsing_status: FileAnalysisResult['parsingStatus'];
  path_flags_json: string;
  suspicious_json: string;
  document_meta_json: string;
  archive_entries_json: string;
  log_entry_count: number;
  extracted_timestamps_json: string;
  extracted_iocs_json: string;
  text_excerpt: string;
  limitations: string;
  analyzed_at: string;
}

interface CaptureRow {
  id: string;
  case_id: string;
  evidence_id: string;
  format: NetworkCaptureRecord['format'];
  link_type: number | null;
  link_type_label: string;
  total_packets: number;
  parsed_packets: number;
  truncated: number;
  total_bytes: number;
  first_packet_at: string | null;
  last_packet_at: string | null;
  protocol_counts_json: string;
  observed_hosts_json: string;
  session_count: number;
  unsupported_count: number;
  parsing_status: NetworkCaptureRecord['parsingStatus'];
  limitations: string;
  created_at: string;
}

interface SessionRow {
  id: string;
  capture_id: string;
  case_id: string;
  protocol: string;
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  packet_count: number;
  byte_count: number;
  first_seen: string | null;
  last_seen: string | null;
  tcp_flags_json: string;
  dns_queries_json: string;
  dns_answers_json: string;
  http_summaries_json: string;
  tls_sni_json: string;
  tls_versions_json: string;
  observations_json: string;
  epistemic_class: NetworkSessionRecord['epistemicClass'];
}

interface FindingRow {
  id: string;
  case_id: string;
  title: string;
  category: string;
  severity: ForensicFindingRecord['severity'];
  confidence: ForensicFindingRecord['confidence'];
  epistemic_class: ForensicFindingRecord['epistemicClass'];
  statement: string;
  limitations: string;
  supporting_evidence_ids_json: string;
  author_actor: string;
  created_at: string;
  updated_at: string;
}

export class ForensicManagerService {
  readonly evidence: ForensicEvidenceStore;
  readonly acquisition: ForensicAcquisitionService;
  readonly iocs: ForensicIocEngine;
  readonly timeline: ForensicTimelineEngine;
  readonly reports: ForensicReportGenerator;

  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly audit: SecurityAuditService;

  constructor(params: {
    database: DatabaseService;
    identity: IdentityService;
    broker: ExecutionBroker;
    provider: LabProvider;
    audit: SecurityAuditService;
  }) {
    this.database = params.database;
    this.identity = params.identity;
    this.audit = params.audit;
    this.evidence = new ForensicEvidenceStore(params.database, params.audit);
    this.iocs = new ForensicIocEngine(params.database, params.audit);
    this.timeline = new ForensicTimelineEngine(params.database, params.audit);
    this.reports = new ForensicReportGenerator(params.database, params.audit);
    this.acquisition = new ForensicAcquisitionService({
      database: params.database,
      identity: params.identity,
      broker: params.broker,
      provider: params.provider,
      evidenceStore: this.evidence,
      audit: params.audit,
      onEvidencePreserved: (caseId, evidenceId, kind) => {
        try {
          if (kind === 'bounded-pcap') {
            this.parseNetworkCapture(caseId, evidenceId, 'execution-broker');
          } else {
            this.analyzeEvidence(caseId, evidenceId, 'execution-broker');
          }
        } catch {
          // Leave raw evidence preserved even if downstream auto-parse encounters an unsupported format
        }
      },
    });
  }

  getExecutionHandlers() {
    return this.acquisition.getExecutionHandlers();
  }

  reconcileOnStartup(): number {
    return this.acquisition.reconcileOnStartup();
  }

  listCasePacks(): ForensicCasePackSummary[] {
    return listCasePacks();
  }

  private nextCaseNumber(): string {
    const cnt = this.database
      .getConnection()
      .prepare('SELECT COUNT(*) AS c FROM forensic_cases')
      .get() as { c: number };
    return `CASE-2026-${String(101 + cnt.c).padStart(3, '0')}`;
  }

  private mapCaseSummary(row: CaseRow): ForensicCaseSummary {
    const db = this.database.getConnection();
    const count = (sql: string) => (db.prepare(sql).get(row.id) as { c: number }).c;
    return {
      id: row.id,
      caseNumber: row.case_number,
      title: row.title,
      organisation: row.organisation,
      description: row.description,
      status: row.status,
      severity: row.severity,
      labId: row.lab_id,
      environmentId: row.environment_id,
      evidenceCount: count('SELECT COUNT(*) AS c FROM forensic_evidence WHERE case_id = ?'),
      captureCount: count('SELECT COUNT(*) AS c FROM forensic_network_captures WHERE case_id = ?'),
      iocCount: count('SELECT COUNT(*) AS c FROM forensic_iocs WHERE case_id = ?'),
      timelineCount: count('SELECT COUNT(*) AS c FROM forensic_timeline_events WHERE case_id = ?'),
      findingCount: count('SELECT COUNT(*) AS c FROM forensic_findings WHERE case_id = ?'),
      integrityMismatchCount: count(
        `SELECT COUNT(*) AS c FROM forensic_evidence WHERE case_id = ? AND integrity_status = 'mismatch'`,
      ),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  listCases(): ForensicCaseSummary[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_cases ORDER BY updated_at DESC')
      .all() as CaseRow[];
    return rows.map((r) => this.mapCaseSummary(r));
  }

  createCase(input: CreateForensicCaseInput, actor: string): ForensicCaseSummary {
    const db = this.database.getConnection();
    if (input.labId && !this.identity.getLab(input.labId)) {
      throw new ForensicError('LAB_NOT_FOUND', `Lab "${input.labId}" was not found.`);
    }
    const id = `case-${randomUUID()}`;
    const caseNumber = this.nextCaseNumber();
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO forensic_cases (
        id, case_number, title, organisation, description, status, severity,
        lab_id, environment_id, pack_id, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, NULL, ?, ?)`,
    ).run(
      id,
      caseNumber,
      input.title,
      input.organisation,
      input.description ?? '',
      input.severity,
      input.labId ?? null,
      input.environmentId ?? null,
      now,
      now,
    );

    this.audit.record({
      eventType: 'forensic.case_created',
      actor,
      labId: input.labId ?? null,
      decision: 'allow',
      outcome: 'created',
      message: `Created forensic investigation ${caseNumber}: ${input.title}.`,
      metadata: { caseId: id, organisation: input.organisation },
    });

    const row = db.prepare('SELECT * FROM forensic_cases WHERE id = ?').get(id) as CaseRow;
    return this.mapCaseSummary(row);
  }

  updateCaseStatus(caseId: string, status: ForensicCaseStatus, actor: string): ForensicCaseSummary {
    const db = this.database.getConnection();
    const row = db.prepare('SELECT * FROM forensic_cases WHERE id = ?').get(caseId) as CaseRow | undefined;
    if (!row) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Investigation case "${caseId}" was not found.`);
    }
    db.prepare('UPDATE forensic_cases SET status = ?, updated_at = ? WHERE id = ?').run(
      status,
      new Date().toISOString(),
      caseId,
    );
    this.audit.record({
      eventType: 'forensic.finding_recorded',
      actor,
      labId: row.lab_id,
      decision: 'allow',
      outcome: status,
      message: `Updated investigation ${row.case_number} status to "${status}".`,
      metadata: { caseId, status },
    });
    const updated = db.prepare('SELECT * FROM forensic_cases WHERE id = ?').get(caseId) as CaseRow;
    return this.mapCaseSummary(updated);
  }

  loadCasePack(packId: string, actor: string): ForensicCaseDetail {
    const db = this.database.getConnection();
    const pack = getCasePack(packId);
    if (!pack) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Case pack "${packId}" was not found.`);
    }

    const existing = db
      .prepare('SELECT id FROM forensic_cases WHERE pack_id = ? LIMIT 1')
      .get(packId) as { id: string } | undefined;
    if (existing) {
      return this.getCaseDetail(existing.id);
    }

    const id = `case-${randomUUID()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO forensic_cases (
        id, case_number, title, organisation, description, status, severity,
        lab_id, environment_id, pack_id, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'active', ?, NULL, NULL, ?, ?, ?)`,
    ).run(id, pack.caseNumber, pack.title, pack.organisation, pack.description, pack.severity, pack.id, now, now);

    for (const art of pack.artefacts) {
      const ev = this.evidence.preserveEvidence({
        caseId: id,
        acquisitionMethod: 'case-pack-loader',
        sourceIdentifier: art.sourceIdentifier,
        originalFilename: art.filename,
        rawBuffer: art.content,
        originClass: 'reference-pack',
        epistemicClass: 'observed-fact',
        limitations: art.limitations,
        collectorActor: actor,
        sourceTimestamp: art.sourceTimestamp,
        maxBytesOverride: FORENSIC_LIMITS.maxPcapBytes,
      });

      if (art.filename.endsWith('.pcap') || art.filename.endsWith('.pcapng')) {
        this.parseNetworkCapture(id, ev.id, actor);
      } else {
        this.analyzeEvidence(id, ev.id, actor);
      }
    }

    for (const ioc of pack.seedIocs) {
      this.iocs.createIoc({
        caseId: id,
        iocType: ioc.iocType,
        value: ioc.value,
        classification: 'suspicious',
        confidence: 'medium',
        provenance: `${pack.caseNumber} intake`,
        epistemicClass: 'derived-finding',
        notes: ioc.notes,
        actor,
      });
    }

    this.iocs.correlateCaseIocs(id, actor);
    this.timeline.rebuildTimelineAndCorrelations(id, actor);
    return this.getCaseDetail(id);
  }

  async requestAcquisition(input: RequestAcquisitionInput, actor: string): Promise<AcquisitionTicket> {
    return this.acquisition.requestAcquisition(input, actor);
  }

  async confirmAcquisition(input: ConfirmAcquisitionInput, actor: string): Promise<AcquisitionOutcome> {
    return this.acquisition.confirmAcquisition(input, actor);
  }

  importEvidence(input: ImportEvidenceInput, actor: string): ForensicEvidenceRecord {
    const rawBuffer = Buffer.from(input.contentBase64, 'base64');
    const isCapture = /\.(pcap|pcapng)$/i.test(input.filename);
    const maxBytes = isCapture ? FORENSIC_LIMITS.maxPcapBytes : FORENSIC_LIMITS.maxEvidenceBytes;
    if (rawBuffer.length === 0) {
      throw new ForensicError('INVALID_PAYLOAD', 'Imported evidence payload is empty.');
    }
    const safeName = input.filename.replace(/^.*[/\\]/, '').slice(0, 180) || 'imported-artefact.bin';

    const record = this.evidence.preserveEvidence({
      caseId: input.caseId,
      acquisitionMethod: 'user-import',
      sourceIdentifier: input.sourceIdentifier ?? `import:${safeName}`,
      originalFilename: safeName,
      rawBuffer,
      originClass: 'imported-artefact',
      epistemicClass: 'observed-fact',
      limitations:
        input.limitations ??
        'Imported directly by operator; external collection provenance was not observed by KYJI CYBERLAB.',
      collectorActor: actor,
      sourceTimestamp: input.sourceTimestamp ?? null,
      maxBytesOverride: maxBytes,
    });

    if (isCapture) {
      this.parseNetworkCapture(input.caseId, record.id, actor);
    } else {
      this.analyzeEvidence(input.caseId, record.id, actor);
    }
    return this.evidence.getEvidence(input.caseId, record.id);
  }

  importPlatformReferences(
    input: ImportPlatformReferenceInput,
    actor: string,
  ): { importedCount: number; evidenceIds: string[] } {
    const db = this.database.getConnection();
    const caseRow = db
      .prepare('SELECT id, lab_id FROM forensic_cases WHERE id = ?')
      .get(input.caseId) as { id: string; lab_id: string | null } | undefined;
    if (!caseRow) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Investigation case "${input.caseId}" was not found.`);
    }
    const targetLabId = input.labId ?? caseRow.lab_id;
    if (caseRow.lab_id && input.labId && input.labId !== caseRow.lab_id) {
      throw new ForensicError('CROSS_LAB_LINK_DENIED', 'Cross-lab reference import rejected.');
    }

    const evidenceIds: string[] = [];

    if (input.sourceKind === 'phase5-operations') {
      const rows = (
        targetLabId
          ? db.prepare('SELECT * FROM operation_evidence WHERE lab_id = ? ORDER BY created_at DESC LIMIT 25').all(targetLabId)
          : db.prepare('SELECT * FROM operation_evidence ORDER BY created_at DESC LIMIT 25').all()
      ) as Record<string, unknown>[];

      for (const r of rows) {
        const refId = String(r['id']);
        const dup = db
          .prepare('SELECT id FROM forensic_evidence WHERE case_id = ? AND external_ref_type = ? AND external_ref_id = ?')
          .get(input.caseId, 'phase5-evidence', refId) as { id: string } | undefined;
        if (dup) continue;
        const buf = Buffer.from(redactSecretsText(JSON.stringify(r, null, 2)), 'utf8');
        const ev = this.evidence.preserveEvidence({
          caseId: input.caseId,
          sourceLabId: typeof r['lab_id'] === 'string' ? r['lab_id'] : null,
          sourceTargetId: typeof r['target_id'] === 'string' ? r['target_id'] : null,
          acquisitionMethod: 'phase5-reference-import',
          sourceIdentifier: `phase5:evidence:${refId}`,
          originalFilename: `op-evidence-${refId.slice(0, 8)}.json`,
          rawBuffer: buf,
          originClass: 'kyji-telemetry',
          epistemicClass: 'observed-fact',
          collectorActor: actor,
          sourceTimestamp: typeof r['created_at'] === 'string' ? r['created_at'] : null,
          externalRefType: 'phase5-evidence',
          externalRefId: refId,
          limitations: 'Reference snapshot imported from Phase 5 operational evidence store.',
        });
        evidenceIds.push(ev.id);
      }
    } else {
      const rows = (
        targetLabId
          ? db.prepare('SELECT * FROM security_events WHERE lab_id = ? ORDER BY observed_at DESC LIMIT 50').all(targetLabId)
          : db.prepare('SELECT * FROM security_events ORDER BY observed_at DESC LIMIT 50').all()
      ) as Record<string, unknown>[];

      if (rows.length > 0) {
        const buf = Buffer.from(
          rows.map((r) => redactSecretsText(JSON.stringify(r))).join('\n'),
          'utf8',
        );
        const ev = this.evidence.preserveEvidence({
          caseId: input.caseId,
          sourceLabId: targetLabId ?? null,
          acquisitionMethod: 'phase6-reference-import',
          sourceIdentifier: `phase6:security_events:${rows.length}`,
          originalFilename: `defensive-events-${new Date().toISOString().slice(0, 10)}.jsonl`,
          rawBuffer: buf,
          originClass: 'kyji-telemetry',
          epistemicClass: 'parsed-fact',
          collectorActor: actor,
          sourceTimestamp: typeof rows[0]?.['observed_at'] === 'string' ? rows[0]!['observed_at'] : null,
          externalRefType: 'phase6-events',
          externalRefId: `batch-${rows.length}`,
          limitations: 'Bounded snapshot of up to 50 recent Phase 6 normalized security events.',
        });
        this.analyzeEvidence(input.caseId, ev.id, actor);
        evidenceIds.push(ev.id);
      }
    }

    return { importedCount: evidenceIds.length, evidenceIds };
  }

  analyzeEvidence(caseId: string, evidenceId: string, actor: string): FileAnalysisResult {
    const db = this.database.getConnection();
    const { record, buffer } = this.evidence.getRawBuffer(caseId, evidenceId);
    const analysisId = `fa-${randomUUID()}`;
    const result = analyzeEvidenceBuffer({
      analysisId,
      caseId,
      evidenceId,
      filename: record.originalFilename,
      sourceIdentifier: record.sourceIdentifier,
      buffer,
    });

    db.prepare(
      `INSERT INTO forensic_file_analyses (
        id, case_id, evidence_id, detected_format, mime_type, magic_hex, sha256,
        size_bytes, entropy_bits, parsing_status, path_flags_json, suspicious_json,
        document_meta_json, archive_entries_json, log_entry_count,
        extracted_timestamps_json, extracted_iocs_json, text_excerpt, limitations, analyzed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(evidence_id) DO UPDATE SET
        detected_format = excluded.detected_format,
        mime_type = excluded.mime_type,
        entropy_bits = excluded.entropy_bits,
        parsing_status = excluded.parsing_status,
        path_flags_json = excluded.path_flags_json,
        suspicious_json = excluded.suspicious_json,
        document_meta_json = excluded.document_meta_json,
        archive_entries_json = excluded.archive_entries_json,
        log_entry_count = excluded.log_entry_count,
        extracted_timestamps_json = excluded.extracted_timestamps_json,
        extracted_iocs_json = excluded.extracted_iocs_json,
        text_excerpt = excluded.text_excerpt,
        limitations = excluded.limitations,
        analyzed_at = excluded.analyzed_at`,
    ).run(
      result.id,
      caseId,
      evidenceId,
      result.detectedFormat,
      result.mimeType,
      result.magicHex,
      result.sha256,
      result.sizeBytes,
      result.entropyBitsPerByte,
      result.parsingStatus,
      JSON.stringify(result.pathFlags),
      JSON.stringify(result.suspiciousCharacteristics),
      JSON.stringify(result.documentMetadata),
      JSON.stringify(result.archiveEntries),
      result.logEntryCount,
      JSON.stringify(result.extractedTimestamps),
      JSON.stringify(result.extractedIocCandidates),
      result.textExcerpt,
      result.limitations,
      result.analyzedAt,
    );

    this.evidence.updateParsingStatus(evidenceId, result.parsingStatus);

    this.audit.record({
      eventType: 'forensic.analysis_completed',
      actor,
      labId: record.sourceLabId,
      targetId: record.sourceTargetId,
      decision: 'allow',
      outcome: result.parsingStatus,
      message: `Analyzed artefact ${record.originalFilename ?? evidenceId} (${result.detectedFormat}, entropy=${result.entropyBitsPerByte}).`,
      metadata: { caseId, evidenceId, format: result.detectedFormat },
    });

    return result;
  }

  parseNetworkCapture(
    caseId: string,
    evidenceId: string,
    actor: string,
  ): { capture: NetworkCaptureRecord; sessions: NetworkSessionRecord[] } {
    const db = this.database.getConnection();
    const { record, buffer } = this.evidence.getRawBuffer(caseId, evidenceId);
    const parsed = parsePcapBuffer({ caseId, evidenceId, buffer });

    const existing = db
      .prepare('SELECT id FROM forensic_network_captures WHERE evidence_id = ?')
      .get(evidenceId) as { id: string } | undefined;
    if (existing) {
      db.prepare('DELETE FROM forensic_network_sessions WHERE capture_id = ?').run(existing.id);
      db.prepare('DELETE FROM forensic_network_captures WHERE id = ?').run(existing.id);
    }

    const { capture, sessions } = parsed;
    db.prepare(
      `INSERT INTO forensic_network_captures (
        id, case_id, evidence_id, format, link_type, link_type_label,
        total_packets, parsed_packets, truncated, total_bytes, first_packet_at,
        last_packet_at, protocol_counts_json, observed_hosts_json, session_count,
        unsupported_count, parsing_status, limitations, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      capture.id,
      capture.caseId,
      capture.evidenceId,
      capture.format,
      capture.linkType,
      capture.linkTypeLabel,
      capture.totalPackets,
      capture.parsedPackets,
      capture.truncated ? 1 : 0,
      capture.totalBytes,
      capture.firstPacketAt,
      capture.lastPacketAt,
      JSON.stringify(capture.protocolCounts),
      JSON.stringify(capture.observedHosts),
      capture.sessionCount,
      capture.unsupportedCount,
      capture.parsingStatus,
      capture.limitations,
      capture.createdAt,
    );

    const insertSess = db.prepare(
      `INSERT INTO forensic_network_sessions (
        id, capture_id, case_id, protocol, src_ip, src_port, dst_ip, dst_port,
        packet_count, byte_count, first_seen, last_seen, tcp_flags_json,
        dns_queries_json, dns_answers_json, http_summaries_json,
        tls_sni_json, tls_versions_json, observations_json, epistemic_class
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const s of sessions) {
      insertSess.run(
        s.id,
        s.captureId,
        s.caseId,
        s.protocol,
        s.srcIp,
        s.srcPort,
        s.dstIp,
        s.dstPort,
        s.packetCount,
        s.byteCount,
        s.firstSeen,
        s.lastSeen,
        JSON.stringify(s.tcpFlags),
        JSON.stringify(s.dnsQueries),
        JSON.stringify(s.dnsAnswers),
        JSON.stringify(s.httpSummaries),
        JSON.stringify(s.tlsSni),
        JSON.stringify(s.tlsVersions),
        JSON.stringify(s.observations),
        s.epistemicClass,
      );
    }

    this.evidence.updateParsingStatus(evidenceId, capture.parsingStatus);

    this.audit.record({
      eventType: 'forensic.pcap_parsed',
      actor,
      labId: record.sourceLabId,
      targetId: record.sourceTargetId,
      decision: 'allow',
      outcome: capture.parsingStatus,
      message: `Parsed capture ${record.originalFilename ?? evidenceId}: ${capture.parsedPackets}/${capture.totalPackets} packet(s), ${sessions.length} session(s).`,
      metadata: { caseId, evidenceId, captureId: capture.id, format: capture.format },
    });

    return parsed;
  }

  createIoc(input: CreateIocInput, actor: string): IocRecord {
    return this.iocs.createIoc({ ...input, actor });
  }

  addTimelineNote(input: AddTimelineNoteInput): void {
    if (input.evidenceId) {
      this.evidence.getEvidence(input.caseId, input.evidenceId);
    }
    this.timeline.addEvent({
      caseId: input.caseId,
      evidenceId: input.evidenceId ?? null,
      sourceType: 'analyst-note',
      targetHost: input.targetHost ?? null,
      category: 'analyst-annotation',
      summary: input.summary,
      originalTimestamp: input.originalTimestamp ?? null,
      epistemicClass: 'analyst-interpretation',
      confidence: 'medium',
      analystNote: input.analystNote ?? '',
    });
  }

  addFinding(input: AddFindingInput, actor: string): ForensicFindingRecord {
    const db = this.database.getConnection();
    const caseRow = db
      .prepare('SELECT id, lab_id FROM forensic_cases WHERE id = ?')
      .get(input.caseId) as { id: string; lab_id: string | null } | undefined;
    if (!caseRow) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Investigation case "${input.caseId}" was not found.`);
    }

    for (const evId of input.supportingEvidenceIds) {
      // Strictly verifies evidence exists AND belongs to the same case
      this.evidence.getEvidence(input.caseId, evId);
    }

    const cnt = db
      .prepare('SELECT COUNT(*) AS c FROM forensic_findings WHERE case_id = ?')
      .get(input.caseId) as { c: number };
    if (cnt.c >= FORENSIC_LIMITS.maxFindingsPerCase) {
      throw new ForensicError('RESOURCE_LIMIT_EXCEEDED', `Case finding limit (${FORENSIC_LIMITS.maxFindingsPerCase}) reached.`);
    }

    const id = `fnd-${randomUUID()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO forensic_findings (
        id, case_id, title, category, severity, confidence, epistemic_class,
        statement, limitations, supporting_evidence_ids_json, author_actor, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      input.caseId,
      input.title,
      input.category,
      input.severity,
      input.confidence,
      input.epistemicClass,
      redactSecretsText(input.statement),
      redactSecretsText(input.limitations ?? ''),
      JSON.stringify([...new Set(input.supportingEvidenceIds)]),
      actor,
      now,
      now,
    );

    this.audit.record({
      eventType: 'forensic.finding_recorded',
      actor,
      labId: caseRow.lab_id,
      decision: 'allow',
      outcome: 'created',
      message: `Recorded finding "${input.title}" (${input.epistemicClass}, ${input.confidence}).`,
      metadata: { caseId: input.caseId, findingId: id },
    });

    const row = db.prepare('SELECT * FROM forensic_findings WHERE id = ?').get(id) as FindingRow;
    return {
      id: row.id,
      caseId: row.case_id,
      title: row.title,
      category: row.category,
      severity: row.severity,
      confidence: row.confidence,
      epistemicClass: row.epistemic_class,
      statement: row.statement,
      limitations: row.limitations,
      supportingEvidenceIds: JSON.parse(row.supporting_evidence_ids_json) as string[],
      authorActor: row.author_actor,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  generateReport(caseId: string, actor: string, title?: string): ForensicReportDetail {
    return this.reports.generateSnapshot(this.getCaseDetail(caseId), actor, title);
  }

  listReports(caseId?: string): ForensicReportSummary[] {
    return this.reports.listReports(caseId);
  }

  getReport(reportId: string): ForensicReportDetail {
    return this.reports.getReport(reportId);
  }

  exportReport(reportId: string, format: 'json' | 'pdf', actor: string): ReportExportResult {
    return this.reports.exportReport(reportId, format, actor);
  }

  getCaseDetail(caseId: string): ForensicCaseDetail {
    const db = this.database.getConnection();
    const row = db.prepare('SELECT * FROM forensic_cases WHERE id = ?').get(caseId) as CaseRow | undefined;
    if (!row) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Investigation case "${caseId}" was not found.`);
    }

    const analysisRows = db
      .prepare('SELECT * FROM forensic_file_analyses WHERE case_id = ? ORDER BY analyzed_at DESC')
      .all(caseId) as AnalysisRow[];

    const captureRows = db
      .prepare('SELECT * FROM forensic_network_captures WHERE case_id = ? ORDER BY created_at DESC')
      .all(caseId) as CaptureRow[];

    const sessionRows = db
      .prepare('SELECT * FROM forensic_network_sessions WHERE case_id = ? ORDER BY packet_count DESC')
      .all(caseId) as SessionRow[];

    const findingRows = db
      .prepare('SELECT * FROM forensic_findings WHERE case_id = ? ORDER BY created_at DESC')
      .all(caseId) as FindingRow[];

    return {
      summary: this.mapCaseSummary(row),
      evidence: this.evidence.listEvidence(caseId),
      evidenceLinks: this.evidence.listLinks(caseId),
      acquisitions: this.acquisition.listAcquisitions(caseId),
      analyses: analysisRows.map((a) => ({
        id: a.id,
        caseId: a.case_id,
        evidenceId: a.evidence_id,
        detectedFormat: a.detected_format,
        mimeType: a.mime_type,
        magicHex: a.magic_hex,
        sha256: a.sha256,
        sizeBytes: a.size_bytes,
        entropyBitsPerByte: a.entropy_bits,
        parsingStatus: a.parsing_status,
        pathFlags: JSON.parse(a.path_flags_json) as string[],
        suspiciousCharacteristics: JSON.parse(a.suspicious_json) as string[],
        documentMetadata: JSON.parse(a.document_meta_json) as Record<string, string>,
        archiveEntries: JSON.parse(a.archive_entries_json) as FileAnalysisResult['archiveEntries'],
        logEntryCount: a.log_entry_count,
        extractedTimestamps: JSON.parse(a.extracted_timestamps_json) as string[],
        extractedIocCandidates: JSON.parse(a.extracted_iocs_json) as FileAnalysisResult['extractedIocCandidates'],
        textExcerpt: a.text_excerpt,
        limitations: a.limitations,
        analyzedAt: a.analyzed_at,
      })),
      captures: captureRows.map((c) => ({
        id: c.id,
        caseId: c.case_id,
        evidenceId: c.evidence_id,
        format: c.format,
        linkType: c.link_type,
        linkTypeLabel: c.link_type_label,
        totalPackets: c.total_packets,
        parsedPackets: c.parsed_packets,
        truncated: c.truncated === 1,
        totalBytes: c.total_bytes,
        firstPacketAt: c.first_packet_at,
        lastPacketAt: c.last_packet_at,
        protocolCounts: JSON.parse(c.protocol_counts_json) as Record<string, number>,
        observedHosts: JSON.parse(c.observed_hosts_json) as string[],
        sessionCount: c.session_count,
        unsupportedCount: c.unsupported_count,
        parsingStatus: c.parsing_status,
        limitations: c.limitations,
        createdAt: c.created_at,
      })),
      sessions: sessionRows.map((s) => ({
        id: s.id,
        captureId: s.capture_id,
        caseId: s.case_id,
        protocol: s.protocol,
        srcIp: s.src_ip,
        srcPort: s.src_port,
        dstIp: s.dst_ip,
        dstPort: s.dst_port,
        packetCount: s.packet_count,
        byteCount: s.byte_count,
        firstSeen: s.first_seen,
        lastSeen: s.last_seen,
        tcpFlags: JSON.parse(s.tcp_flags_json) as string[],
        dnsQueries: JSON.parse(s.dns_queries_json) as string[],
        dnsAnswers: JSON.parse(s.dns_answers_json) as string[],
        httpSummaries: JSON.parse(s.http_summaries_json) as string[],
        tlsSni: JSON.parse(s.tls_sni_json) as string[],
        tlsVersions: JSON.parse(s.tls_versions_json) as string[],
        observations: JSON.parse(s.observations_json) as string[],
        epistemicClass: s.epistemic_class,
      })),
      iocs: this.iocs.listIocs(caseId),
      iocMatches: this.iocs.listMatches(caseId),
      timeline: this.timeline.listTimeline(caseId),
      correlations: this.timeline.listCorrelations(caseId),
      findings: findingRows.map((f) => ({
        id: f.id,
        caseId: f.case_id,
        title: f.title,
        category: f.category,
        severity: f.severity,
        confidence: f.confidence,
        epistemicClass: f.epistemic_class,
        statement: f.statement,
        limitations: f.limitations,
        supportingEvidenceIds: JSON.parse(f.supporting_evidence_ids_json) as string[],
        authorActor: f.author_actor,
        createdAt: f.created_at,
        updatedAt: f.updated_at,
      })),
      reports: this.reports.listReports(caseId),
    };
  }
}
