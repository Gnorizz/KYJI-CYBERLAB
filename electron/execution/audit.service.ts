import type {
  AuditEvent,
  AuditEventType,
  AuditQuery,
  OperationCategory,
} from '@shared/contracts/execution';
import { redactString, sanitizeLogContext } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { LoggerService } from '../services/logger.service';
import { generateSecureId } from './canonical';

export class AuditPersistenceError extends Error {
  readonly code = 'AUDIT_PERSISTENCE_FAILED' as const;

  constructor(message: string, cause?: unknown) {
    super(message, { cause });
    this.name = 'AuditPersistenceError';
  }
}

export interface RecordAuditInput {
  readonly eventType: AuditEventType;
  readonly actor: string;
  readonly jobId?: string | null;
  readonly labId?: string | null;
  readonly targetId?: string | null;
  readonly operation?: OperationCategory | null;
  readonly decision?: 'allow' | 'deny' | 'info' | 'error' | null;
  readonly reasonCode?: string | null;
  readonly approvalId?: string | null;
  readonly providerId?: string | null;
  readonly outcome: string;
  readonly errorCode?: string | null;
  readonly message: string;
  readonly metadata?: Record<string, unknown>;
}

interface AuditEventRow {
  id: string;
  timestamp: string;
  event_type: AuditEventType;
  actor: string;
  job_id: string | null;
  lab_id: string | null;
  target_id: string | null;
  operation: OperationCategory | null;
  decision: 'allow' | 'deny' | 'info' | 'error' | null;
  reason_code: string | null;
  approval_id: string | null;
  provider_id: string | null;
  outcome: string;
  error_code: string | null;
  message: string;
  metadata_json: string | null;
}

/**
 * Persistent local security audit foundation stored in SQLite (`security_audit_events`).
 *
 * Security invariants:
 * - Append-oriented (enforced by SQLite BEFORE UPDATE / BEFORE DELETE triggers).
 * - Parameterized SQL queries only.
 * - Redacts secrets and credential-named fields before persisting.
 * - Does NOT silently ignore persistence failures: throws AuditPersistenceError so callers
 *   fail closed on consequential authorisation and execution steps.
 *
 * Documented limitation: Local SQLite storage is NOT tamper-proof or externally trusted
 * forensic storage against an administrator with direct filesystem access.
 */
export class SecurityAuditService {
  private readonly database: DatabaseService;
  private readonly logger?: LoggerService;

  constructor(database: DatabaseService, logger?: LoggerService) {
    this.database = database;
    this.logger = logger;
  }

  isAvailable(): boolean {
    if (!this.database.isReady()) return false;
    try {
      const db = this.database.getConnection();
      const row = db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'security_audit_events'",
        )
        .get();
      return Boolean(row);
    } catch {
      return false;
    }
  }

  record(input: RecordAuditInput): AuditEvent {
    const id = generateSecureId('aud');
    const timestamp = new Date().toISOString();
    const safeMetadata = input.metadata ? sanitizeLogContext(input.metadata) : undefined;
    const safeMessage = redactString(input.message).slice(0, 1000);
    const safeActor = redactString(input.actor).slice(0, 128);
    const safeOutcome = redactString(input.outcome).slice(0, 64);
    const safeReason = input.reasonCode ? redactString(input.reasonCode) : null;
    const safeErrorCode = input.errorCode ? redactString(input.errorCode) : null;

    try {
      const db = this.database.getConnection();
      db.prepare(`
        INSERT INTO security_audit_events (
          id, timestamp, event_type, actor, job_id, lab_id, target_id,
          operation, decision, reason_code, approval_id, provider_id,
          outcome, error_code, message, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        timestamp,
        input.eventType,
        safeActor,
        input.jobId ?? null,
        input.labId ?? null,
        input.targetId ?? null,
        input.operation ?? null,
        input.decision ?? null,
        safeReason,
        input.approvalId ?? null,
        input.providerId ?? null,
        safeOutcome,
        safeErrorCode,
        safeMessage,
        safeMetadata ? JSON.stringify(safeMetadata) : null,
      );

      return {
        id,
        timestamp,
        eventType: input.eventType,
        actor: safeActor,
        jobId: input.jobId ?? null,
        labId: input.labId ?? null,
        targetId: input.targetId ?? null,
        operation: input.operation ?? null,
        decision: input.decision ?? null,
        reasonCode: safeReason,
        approvalId: input.approvalId ?? null,
        providerId: input.providerId ?? null,
        outcome: safeOutcome,
        errorCode: safeErrorCode,
        message: safeMessage,
        ...(safeMetadata ? { metadata: safeMetadata } : {}),
      };
    } catch (error) {
      const detail = error instanceof Error ? redactString(error.message) : 'Unknown audit write error.';
      this.logger?.error('audit', 'persistence-failed', detail, {
        context: { eventType: input.eventType },
        errorCode: 'AUDIT_PERSISTENCE_FAILED',
      });
      throw new AuditPersistenceError(`Failed to persist security audit event: ${detail}`, error);
    }
  }

  list(query?: AuditQuery): AuditEvent[] {
    const db = this.database.getConnection();
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (query?.eventType) {
      conditions.push('event_type = ?');
      params.push(query.eventType);
    }
    if (query?.labId) {
      conditions.push('lab_id = ?');
      params.push(query.labId);
    }
    if (query?.jobId) {
      conditions.push('job_id = ?');
      params.push(query.jobId);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const limit = Math.min(Math.max(query?.limit ?? 100, 1), 200);
    params.push(limit);

    const rows = db
      .prepare(
        `SELECT id, timestamp, event_type, actor, job_id, lab_id, target_id,
                operation, decision, reason_code, approval_id, provider_id,
                outcome, error_code, message, metadata_json
           FROM security_audit_events
           ${whereClause}
           ORDER BY timestamp DESC, rowid DESC
           LIMIT ?`,
      )
      .all(...params) as AuditEventRow[];

    return rows.map((row) => {
      let metadata: Record<string, unknown> | undefined;
      if (row.metadata_json) {
        try {
          const parsed = JSON.parse(row.metadata_json) as unknown;
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            metadata = parsed as Record<string, unknown>;
          }
        } catch {
          metadata = undefined;
        }
      }
      return {
        id: row.id,
        timestamp: row.timestamp,
        eventType: row.event_type,
        actor: row.actor,
        jobId: row.job_id,
        labId: row.lab_id,
        targetId: row.target_id,
        operation: row.operation,
        decision: row.decision,
        reasonCode: row.reason_code,
        approvalId: row.approval_id,
        providerId: row.provider_id,
        outcome: row.outcome,
        errorCode: row.error_code,
        message: row.message,
        ...(metadata ? { metadata } : {}),
      };
    });
  }

  count(): number {
    if (!this.isAvailable()) return 0;
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT COUNT(*) AS count FROM security_audit_events')
      .get() as { count: number };
    return row.count;
  }
}
