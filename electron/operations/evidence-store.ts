import { createHash } from 'node:crypto';
import type {
  FindingConfidence,
  OperationEvidenceRecord,
  OperationEvidenceTrustClass,
  ToolId,
} from '@shared/contracts/operations';
import { generateSecureId } from '../execution/canonical';
import { redactSecretsText, redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';

export const MAX_EVIDENCE_BYTES = 32_768;

interface EvidenceRow {
  id: string;
  run_id: string;
  lab_id: string;
  target_id: string;
  tool_id: ToolId;
  evidence_type: OperationEvidenceRecord['evidenceType'];
  trust_class: OperationEvidenceTrustClass;
  confidence: FindingConfidence;
  content_hash: string;
  size_bytes: number;
  truncated: number;
  redacted: number;
  summary: string;
  payload_json: string;
  created_at: string;
}

function mapEvidenceRow(row: EvidenceRow): OperationEvidenceRecord {
  return {
    id: row.id,
    runId: row.run_id,
    labId: row.lab_id,
    targetId: row.target_id,
    toolId: row.tool_id,
    evidenceType: row.evidence_type,
    trustClass: row.trust_class,
    confidence: row.confidence,
    contentHash: row.content_hash,
    sizeBytes: row.size_bytes,
    truncated: row.truncated === 1,
    redacted: row.redacted === 1,
    summary: row.summary,
    payloadJson: row.payload_json,
    createdAt: row.created_at,
  };
}

export interface RecordOperationEvidenceInput {
  readonly runId: string;
  readonly labId: string;
  readonly targetId: string;
  readonly toolId: ToolId;
  readonly evidenceType: OperationEvidenceRecord['evidenceType'];
  readonly confidence: FindingConfidence;
  readonly summary: string;
  readonly payload: unknown;
}

/**
 * Persists redacted, size-bounded, SHA-256 hashed operational evidence.
 *
 * Security invariants:
 * - Tool output is ALWAYS assigned `trust_class = 'tool-observation'`;
 *   it cannot self-declare `provider-fact` or higher trust.
 * - Secret patterns are redacted prior to persistence and hashing.
 * - Payloads exceeding MAX_EVIDENCE_BYTES (32 KB) are truncated cleanly.
 * - Local SQLite is NOT tamper-proof against an OS administrator.
 */
export class OperationEvidenceStore {
  private readonly database: DatabaseService;

  constructor(database: DatabaseService) {
    this.database = database;
  }

  record(input: RecordOperationEvidenceInput): OperationEvidenceRecord {
    const rawJson = JSON.stringify(input.payload);
    const redactedJson = redactSecretsText(rawJson);
    const wasRedacted = redactedJson !== rawJson;
    const rawBuf = Buffer.from(redactedJson, 'utf8');
    const truncated = rawBuf.byteLength > MAX_EVIDENCE_BYTES;
    const boundedJson = truncated
      ? JSON.stringify({
          truncated: true,
          originalBytes: rawBuf.byteLength,
          excerpt: rawBuf.subarray(0, MAX_EVIDENCE_BYTES - 128).toString('utf8'),
        })
      : redactedJson;

    const finalBytes = Buffer.byteLength(boundedJson, 'utf8');
    const contentHash = createHash('sha256').update(boundedJson, 'utf8').digest('hex');
    const id = generateSecureId('oevd');
    const createdAt = new Date().toISOString();
    const safeSummary = redactString(input.summary).slice(0, 400);

    const db = this.database.getConnection();
    db.prepare(`
      INSERT INTO operational_evidence (
        id, run_id, lab_id, target_id, tool_id, evidence_type,
        trust_class, confidence, content_hash, size_bytes,
        truncated, redacted, summary, payload_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'tool-observation', ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      input.runId,
      input.labId,
      input.targetId,
      input.toolId,
      input.evidenceType,
      input.confidence,
      contentHash,
      finalBytes,
      truncated ? 1 : 0,
      wasRedacted ? 1 : 0,
      safeSummary,
      boundedJson,
      createdAt,
    );

    return {
      id,
      runId: input.runId,
      labId: input.labId,
      targetId: input.targetId,
      toolId: input.toolId,
      evidenceType: input.evidenceType,
      trustClass: 'tool-observation',
      confidence: input.confidence,
      contentHash,
      sizeBytes: finalBytes,
      truncated,
      redacted: wasRedacted,
      summary: safeSummary,
      payloadJson: boundedJson,
      createdAt,
    };
  }

  list(query?: { labId?: string; runId?: string; limit?: number }): OperationEvidenceRecord[] {
    const db = this.database.getConnection();
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (query?.labId) {
      clauses.push('lab_id = ?');
      params.push(query.labId);
    }
    if (query?.runId) {
      clauses.push('run_id = ?');
      params.push(query.runId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(query?.limit ?? 50, 1), 100);
    params.push(limit);

    const rows = db
      .prepare(`SELECT * FROM operational_evidence ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params) as EvidenceRow[];

    return rows.map(mapEvidenceRow);
  }
}
