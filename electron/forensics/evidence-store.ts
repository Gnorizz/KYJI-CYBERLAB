import { randomUUID } from 'node:crypto';
import {
  FORENSIC_LIMITS,
  type EpistemicClass,
  type EvidenceOriginClass,
  type ForensicEvidenceLink,
  type ForensicEvidenceRecord,
  type IntegrityStatus,
  type ParsingStatus,
} from '@shared/contracts/forensics';
import type { DatabaseService } from '../services/database.service';
import type { SecurityAuditService } from '../execution/audit.service';
import { redactSecretsText } from '../security/redaction';
import { ForensicError } from './errors';
import { computeSha256, detectFileType } from './file-analyzer';

interface EvidenceRow {
  id: string;
  case_id: string;
  source_lab_id: string | null;
  source_target_id: string | null;
  acquisition_job_id: string | null;
  approval_id: string | null;
  acquisition_method: string;
  source_identifier: string;
  original_filename: string | null;
  mime_type: string;
  recognized_type: string;
  size_bytes: number;
  sha256: string;
  raw_content_b64: string;
  text_preview: string | null;
  origin_class: EvidenceOriginClass;
  epistemic_class: EpistemicClass;
  parsing_status: ParsingStatus;
  integrity_status: IntegrityStatus;
  limitations: string;
  collector_actor: string;
  source_timestamp: string | null;
  collected_at: string;
  last_verified_at: string | null;
  external_ref_type: string | null;
  external_ref_id: string | null;
  duplicate_of_evidence_id: string | null;
  metadata_json: string;
}

interface LinkRow {
  id: string;
  case_id: string;
  from_evidence_id: string;
  to_evidence_id: string;
  relation_type: ForensicEvidenceLink['relationType'];
  note: string;
  created_at: string;
}

function mapEvidenceRow(row: EvidenceRow): ForensicEvidenceRecord {
  let metadata: Record<string, unknown> = {};
  try {
    metadata = JSON.parse(row.metadata_json) as Record<string, unknown>;
  } catch {
    metadata = {};
  }
  return {
    id: row.id,
    caseId: row.case_id,
    sourceLabId: row.source_lab_id,
    sourceTargetId: row.source_target_id,
    acquisitionJobId: row.acquisition_job_id,
    approvalId: row.approval_id,
    acquisitionMethod: row.acquisition_method,
    sourceIdentifier: row.source_identifier,
    originalFilename: row.original_filename,
    mimeType: row.mime_type,
    recognizedType: row.recognized_type,
    sizeBytes: row.size_bytes,
    sha256: row.sha256,
    originClass: row.origin_class,
    epistemicClass: row.epistemic_class,
    parsingStatus: row.parsing_status,
    integrityStatus: row.integrity_status,
    limitations: row.limitations,
    collectorActor: row.collector_actor,
    sourceTimestamp: row.source_timestamp,
    collectedAt: row.collected_at,
    lastVerifiedAt: row.last_verified_at,
    textPreview: row.text_preview,
    externalRefType: row.external_ref_type,
    externalRefId: row.external_ref_id,
    duplicateOfEvidenceId: row.duplicate_of_evidence_id,
    metadata,
  };
}

export class ForensicEvidenceStore {
  private readonly database: DatabaseService;
  private readonly audit: SecurityAuditService;

  constructor(database: DatabaseService, audit: SecurityAuditService) {
    this.database = database;
    this.audit = audit;
  }

  preserveEvidence(params: {
    caseId: string;
    sourceLabId?: string | null;
    sourceTargetId?: string | null;
    acquisitionJobId?: string | null;
    approvalId?: string | null;
    acquisitionMethod: string;
    sourceIdentifier: string;
    originalFilename?: string | null;
    rawBuffer: Buffer;
    originClass: EvidenceOriginClass;
    epistemicClass: EpistemicClass;
    limitations?: string;
    collectorActor: string;
    sourceTimestamp?: string | null;
    externalRefType?: string | null;
    externalRefId?: string | null;
    metadata?: Record<string, unknown>;
    maxBytesOverride?: number;
  }): ForensicEvidenceRecord {
    const db = this.database.getConnection();
    const caseRow = db
      .prepare('SELECT id, lab_id FROM forensic_cases WHERE id = ?')
      .get(params.caseId) as { id: string; lab_id: string | null } | undefined;
    if (!caseRow) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Investigation case "${params.caseId}" was not found.`);
    }

    // Cross-lab enforcement when case is bound to a specific lab.
    if (caseRow.lab_id && params.sourceLabId && params.sourceLabId !== caseRow.lab_id) {
      throw new ForensicError(
        'CROSS_LAB_LINK_DENIED',
        `Cannot attach evidence from lab "${params.sourceLabId}" to case bound to lab "${caseRow.lab_id}".`,
      );
    }

    const maxBytes = params.maxBytesOverride ?? FORENSIC_LIMITS.maxEvidenceBytes;
    if (params.rawBuffer.length > maxBytes) {
      throw new ForensicError(
        'FORENSIC_PAYLOAD_TOO_LARGE',
        `Evidence payload (${params.rawBuffer.length} bytes) exceeds limit of ${maxBytes} bytes.`,
      );
    }

    const countRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM forensic_evidence WHERE case_id = ?')
      .get(params.caseId) as { cnt: number };
    if (countRow.cnt >= FORENSIC_LIMITS.maxEvidencePerCase) {
      throw new ForensicError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Case evidence retention cap (${FORENSIC_LIMITS.maxEvidencePerCase}) reached.`,
      );
    }

    const sha256 = computeSha256(params.rawBuffer);
    const detected = detectFileType(params.rawBuffer, params.originalFilename);
    const duplicate = db
      .prepare('SELECT id FROM forensic_evidence WHERE case_id = ? AND sha256 = ? LIMIT 1')
      .get(params.caseId, sha256) as { id: string } | undefined;

    const textPreview = detected.isText
      ? redactSecretsText(params.rawBuffer.subarray(0, FORENSIC_LIMITS.maxTextPreviewBytes).toString('utf8'))
      : null;

    const id = `ev-${randomUUID()}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO forensic_evidence (
        id, case_id, source_lab_id, source_target_id, acquisition_job_id, approval_id,
        acquisition_method, source_identifier, original_filename, mime_type, recognized_type,
        size_bytes, sha256, raw_content_b64, text_preview, origin_class, epistemic_class,
        parsing_status, integrity_status, limitations, collector_actor, source_timestamp,
        collected_at, last_verified_at, external_ref_type, external_ref_id,
        duplicate_of_evidence_id, metadata_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unparsed', 'verified', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      params.caseId,
      params.sourceLabId ?? null,
      params.sourceTargetId ?? null,
      params.acquisitionJobId ?? null,
      params.approvalId ?? null,
      params.acquisitionMethod,
      params.sourceIdentifier,
      params.originalFilename ?? null,
      detected.mimeType,
      detected.format,
      params.rawBuffer.length,
      sha256,
      params.rawBuffer.toString('base64'),
      textPreview,
      params.originClass,
      params.epistemicClass,
      params.limitations ?? '',
      params.collectorActor,
      params.sourceTimestamp ?? null,
      now,
      now,
      params.externalRefType ?? null,
      params.externalRefId ?? null,
      duplicate?.id ?? null,
      JSON.stringify(params.metadata ?? {}),
    );

    if (duplicate) {
      this.createLink({
        caseId: params.caseId,
        fromEvidenceId: id,
        toEvidenceId: duplicate.id,
        relationType: 'duplicate-of',
        note: `Matching SHA-256 digest ${sha256.slice(0, 16)}…`,
      });
    }

    this.audit.record({
      eventType:
        params.originClass === 'imported-artefact'
          ? 'forensic.evidence_imported'
          : 'forensic.evidence_preserved',
      actor: params.collectorActor,
      labId: params.sourceLabId ?? caseRow.lab_id ?? null,
      targetId: params.sourceTargetId ?? null,
      decision: 'allow',
      outcome: 'preserved',
      message: `Preserved evidence "${params.originalFilename ?? params.sourceIdentifier}" (${params.rawBuffer.length} bytes, sha256=${sha256.slice(0, 16)}).`,
      metadata: {
        caseId: params.caseId,
        evidenceId: id,
        originClass: params.originClass,
        duplicateOf: duplicate?.id ?? null,
      },
    });

    db.prepare('UPDATE forensic_cases SET updated_at = ? WHERE id = ?').run(now, params.caseId);
    return this.getEvidence(params.caseId, id);
  }

  getEvidence(caseId: string, evidenceId: string): ForensicEvidenceRecord {
    const row = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_evidence WHERE id = ?')
      .get(evidenceId) as EvidenceRow | undefined;
    if (!row) {
      throw new ForensicError('FORENSIC_EVIDENCE_NOT_FOUND', `Evidence "${evidenceId}" was not found.`);
    }
    if (row.case_id !== caseId) {
      throw new ForensicError(
        'FORENSIC_CROSS_CASE_DENIED',
        `Evidence "${evidenceId}" does not belong to investigation case "${caseId}".`,
      );
    }
    return mapEvidenceRow(row);
  }

  getRawBuffer(caseId: string, evidenceId: string): { record: ForensicEvidenceRecord; buffer: Buffer } {
    const row = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_evidence WHERE id = ?')
      .get(evidenceId) as EvidenceRow | undefined;
    if (!row) {
      throw new ForensicError('FORENSIC_EVIDENCE_NOT_FOUND', `Evidence "${evidenceId}" was not found.`);
    }
    if (row.case_id !== caseId) {
      throw new ForensicError(
        'FORENSIC_CROSS_CASE_DENIED',
        `Evidence "${evidenceId}" does not belong to investigation case "${caseId}".`,
      );
    }
    return {
      record: mapEvidenceRow(row),
      buffer: Buffer.from(row.raw_content_b64, 'base64'),
    };
  }

  listEvidence(caseId: string): ForensicEvidenceRecord[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_evidence WHERE case_id = ? ORDER BY collected_at DESC')
      .all(caseId) as EvidenceRow[];
    return rows.map(mapEvidenceRow);
  }

  updateParsingStatus(evidenceId: string, status: ParsingStatus): void {
    this.database
      .getConnection()
      .prepare('UPDATE forensic_evidence SET parsing_status = ? WHERE id = ?')
      .run(status, evidenceId);
  }

  verifyIntegrity(caseId: string, evidenceId: string, actor: string): ForensicEvidenceRecord {
    const db = this.database.getConnection();
    const { record, buffer } = this.getRawBuffer(caseId, evidenceId);
    const recomputed = computeSha256(buffer);
    const matches = recomputed === record.sha256;
    const status: IntegrityStatus = matches ? 'verified' : 'mismatch';
    const now = new Date().toISOString();

    db.prepare(
      'UPDATE forensic_evidence SET integrity_status = ?, last_verified_at = ? WHERE id = ?',
    ).run(status, now, evidenceId);

    this.audit.record({
      eventType: matches ? 'forensic.integrity_verified' : 'forensic.integrity_mismatch',
      actor,
      labId: record.sourceLabId,
      targetId: record.sourceTargetId,
      decision: matches ? 'allow' : 'error',
      outcome: status,
      message: matches
        ? `Integrity verified for evidence ${evidenceId} (${recomputed.slice(0, 16)}).`
        : `INTEGRITY MISMATCH detected for evidence ${evidenceId}: stored=${record.sha256.slice(0, 16)}, computed=${recomputed.slice(0, 16)}.`,
      metadata: { caseId, evidenceId, matches },
    });

    return this.getEvidence(caseId, evidenceId);
  }

  createLink(params: {
    caseId: string;
    fromEvidenceId: string;
    toEvidenceId: string;
    relationType: ForensicEvidenceLink['relationType'];
    note?: string;
  }): ForensicEvidenceLink {
    const db = this.database.getConnection();
    const from = this.getEvidence(params.caseId, params.fromEvidenceId);
    const to = this.getEvidence(params.caseId, params.toEvidenceId);
    const id = `evlink-${randomUUID()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO forensic_evidence_links (id, case_id, from_evidence_id, to_evidence_id, relation_type, note, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).run(id, params.caseId, from.id, to.id, params.relationType, params.note ?? '', now);
    return {
      id,
      caseId: params.caseId,
      fromEvidenceId: from.id,
      toEvidenceId: to.id,
      relationType: params.relationType,
      note: params.note ?? '',
      createdAt: now,
    };
  }

  listLinks(caseId: string): ForensicEvidenceLink[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_evidence_links WHERE case_id = ? ORDER BY created_at DESC')
      .all(caseId) as LinkRow[];
    return rows.map((r) => ({
      id: r.id,
      caseId: r.case_id,
      fromEvidenceId: r.from_evidence_id,
      toEvidenceId: r.to_evidence_id,
      relationType: r.relation_type,
      note: r.note,
      createdAt: r.created_at,
    }));
  }
}
