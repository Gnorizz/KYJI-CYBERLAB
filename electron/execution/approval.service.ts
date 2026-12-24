import {
  ApprovalDecisionInputSchema,
  ApprovalRecordSchema,
  ApprovalSummarySchema,
  type ApprovalDecisionInput,
  type ApprovalRecord,
  type ApprovalStatus,
  type ApprovalSummary,
  type ApprovalsQuery,
  type OperationCategory,
} from '@shared/contracts/execution';
import type { DatabaseService } from '../services/database.service';
import type { SecurityAuditService } from './audit.service';
import {
  constantTimeHashEquals,
  generateApprovalToken,
  generateSecureId,
  sha256Hex,
} from './canonical';
import type { IdentityService } from './identity.service';

interface ApprovalRow {
  id: string;
  job_id: string | null;
  lab_id: string;
  target_id: string;
  topology_revision: number;
  target_identity_revision: number;
  operation: OperationCategory;
  request_digest: string;
  token_hash: string;
  status: ApprovalStatus;
  summary_json: string;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  consumed_at: string | null;
  invalidation_reason: string | null;
  updated_at: string;
}

export class ApprovalError extends Error {
  readonly code:
    | 'APPROVAL_NOT_FOUND'
    | 'APPROVAL_INVALID_STATE'
    | 'APPROVAL_EXPIRED'
    | 'APPROVAL_MISMATCH';

  constructor(
    code: 'APPROVAL_NOT_FOUND' | 'APPROVAL_INVALID_STATE' | 'APPROVAL_EXPIRED' | 'APPROVAL_MISMATCH',
    message: string,
  ) {
    super(message);
    this.name = 'ApprovalError';
    this.code = code;
  }
}

export interface CreateApprovalRequestInput {
  readonly jobId: string;
  readonly labId: string;
  readonly targetId: string;
  readonly topologyRevision: number;
  readonly targetIdentityRevision: number;
  readonly operation: OperationCategory;
  readonly requestDigest: string;
  readonly summary: ApprovalSummary;
  readonly ttlMs?: number;
}

export interface ConsumeApprovalContext {
  readonly approvalId: string;
  readonly rawToken?: string;
  readonly labId: string;
  readonly targetId: string;
  readonly topologyRevision: number;
  readonly targetIdentityRevision: number;
  readonly operation: OperationCategory;
  readonly requestDigest: string;
}

function mapApprovalRow(row: ApprovalRow): ApprovalRecord {
  return ApprovalRecordSchema.parse({
    id: row.id,
    jobId: row.job_id,
    labId: row.lab_id,
    targetId: row.target_id,
    topologyRevision: row.topology_revision,
    targetIdentityRevision: row.target_identity_revision,
    operation: row.operation,
    requestDigest: row.request_digest,
    status: row.status,
    summary: JSON.parse(row.summary_json) as ApprovalSummary,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    decidedAt: row.decided_at,
    consumedAt: row.consumed_at,
    invalidationReason: row.invalidation_reason,
    updatedAt: row.updated_at,
  });
}

export const DEFAULT_APPROVAL_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const MAX_APPROVAL_TTL_MS = 15 * 60 * 1000; // 15 minutes ceiling

/**
 * Single-use, operation-bound ApprovalService.
 *
 * Security invariants:
 * - Generates CSPRNG approval IDs and tokens; persists ONLY SHA-256 hash of token.
 * - Binds every approval to labId, targetId, topologyRevision, targetIdentityRevision,
 *   operation, and canonical requestDigest.
 * - Rejects replay, expiry, revocation, AI-initiated approvals, and context mismatch.
 * - Consumes atomically inside a SQLite transaction checking `changes === 1`.
 */
export class ApprovalService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly audit: SecurityAuditService;
  private readonly nowFn: () => Date;

  constructor(
    database: DatabaseService,
    identity: IdentityService,
    audit: SecurityAuditService,
    nowFn: () => Date = () => new Date(),
  ) {
    this.database = database;
    this.identity = identity;
    this.audit = audit;
    this.nowFn = nowFn;

    // Automatically revoke affected approvals when lab/target/scope state changes.
    this.identity.onTopologyChange(({ labId, targetId, reason }) => {
      this.invalidateForStateChange(labId, targetId, reason);
    });
  }

  requestApproval(input: CreateApprovalRequestInput): { record: ApprovalRecord; token: string } {
    const summary = ApprovalSummarySchema.parse(input.summary);
    const ttlMs = Math.min(Math.max(input.ttlMs ?? DEFAULT_APPROVAL_TTL_MS, 1000), MAX_APPROVAL_TTL_MS);
    const now = this.nowFn();
    const expiresAt = new Date(now.getTime() + ttlMs);
    const id = generateSecureId('apr');
    const token = generateApprovalToken();
    const tokenHash = sha256Hex(token);

    const db = this.database.getConnection();
    db.prepare(`
      INSERT INTO execution_approvals (
        id, job_id, lab_id, target_id, topology_revision, target_identity_revision,
        operation, request_digest, token_hash, status, summary_json,
        created_at, expires_at, decided_at, consumed_at, invalidation_reason, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, NULL, NULL, NULL, ?)
    `).run(
      id,
      input.jobId,
      input.labId,
      input.targetId,
      input.topologyRevision,
      input.targetIdentityRevision,
      input.operation,
      input.requestDigest,
      tokenHash,
      JSON.stringify(summary),
      now.toISOString(),
      expiresAt.toISOString(),
      now.toISOString(),
    );

    this.audit.record({
      eventType: 'approval.requested',
      actor: 'execution-broker',
      jobId: input.jobId,
      labId: input.labId,
      targetId: input.targetId,
      operation: input.operation,
      decision: 'info',
      approvalId: id,
      outcome: 'pending',
      message: `Requested single-use approval for "${input.operation}" on target "${input.targetId}".`,
      metadata: {
        topologyRevision: input.topologyRevision,
        targetIdentityRevision: input.targetIdentityRevision,
        expiresAt: expiresAt.toISOString(),
        riskLevel: summary.riskLevel,
      },
    });

    return { record: this.getApproval(id)!, token };
  }

  getApproval(approvalId: string): ApprovalRecord | null {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM execution_approvals WHERE id = ?')
      .get(approvalId) as ApprovalRow | undefined;
    return row ? mapApprovalRow(row) : null;
  }

  listApprovals(query?: ApprovalsQuery): ApprovalRecord[] {
    const db = this.database.getConnection();
    const limit = Math.min(Math.max(query?.limit ?? 50, 1), 100);
    if (query?.status) {
      const rows = db
        .prepare('SELECT * FROM execution_approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?')
        .all(query.status, limit) as ApprovalRow[];
      return rows.map(mapApprovalRow);
    }
    const rows = db
      .prepare('SELECT * FROM execution_approvals ORDER BY created_at DESC LIMIT ?')
      .all(limit) as ApprovalRow[];
    return rows.map(mapApprovalRow);
  }

  countPending(): number {
    if (!this.database.isReady()) return 0;
    const db = this.database.getConnection();
    const nowIso = this.nowFn().toISOString();
    return (
      db
        .prepare(
          "SELECT COUNT(*) AS count FROM execution_approvals WHERE status = 'pending' AND expires_at > ?",
        )
        .get(nowIso) as { count: number }
    ).count;
  }

  decideApproval(rawInput: ApprovalDecisionInput, actor: string): ApprovalRecord {
    // AI actors are explicitly barred from approving consequential operations.
    if (actor.toLowerCase().includes('ai')) {
      throw new ApprovalError('APPROVAL_INVALID_STATE', 'AI components are prohibited from granting approvals.');
    }

    const input = ApprovalDecisionInputSchema.parse(rawInput);
    const db = this.database.getConnection();
    const nowIso = this.nowFn().toISOString();

    const row = db
      .prepare('SELECT * FROM execution_approvals WHERE id = ?')
      .get(input.approvalId) as ApprovalRow | undefined;

    if (!row) {
      throw new ApprovalError('APPROVAL_NOT_FOUND', `Approval "${input.approvalId}" was not found.`);
    }

    if (row.status !== 'pending') {
      throw new ApprovalError(
        'APPROVAL_INVALID_STATE',
        `Approval "${input.approvalId}" cannot be decided from state "${row.status}".`,
      );
    }

    if (Date.parse(row.expires_at) <= Date.parse(nowIso)) {
      db.prepare(`
        UPDATE execution_approvals
           SET status = 'expired', invalidation_reason = 'expired-before-decision', updated_at = ?
         WHERE id = ? AND status = 'pending'
      `).run(nowIso, row.id);
      this.audit.record({
        eventType: 'approval.expired',
        actor,
        jobId: row.job_id,
        labId: row.lab_id,
        targetId: row.target_id,
        operation: row.operation,
        decision: 'deny',
        approvalId: row.id,
        outcome: 'expired',
        message: 'Approval expired before user decision.',
      });
      throw new ApprovalError('APPROVAL_EXPIRED', 'Approval request has expired.');
    }

    // Verify lab/target revisions still match when granting.
    if (input.decision === 'grant') {
      const lab = this.identity.getLab(row.lab_id);
      const target = this.identity.getTarget(row.target_id);
      if (
        !lab ||
        !target ||
        target.labId !== lab.id ||
        lab.topologyRevision !== row.topology_revision ||
        target.identityRevision !== row.target_identity_revision
      ) {
        db.prepare(`
          UPDATE execution_approvals
             SET status = 'revoked', invalidation_reason = 'stale-topology-at-decision', updated_at = ?
           WHERE id = ? AND status = 'pending'
        `).run(nowIso, row.id);
        this.audit.record({
          eventType: 'approval.revoked',
          actor,
          jobId: row.job_id,
          labId: row.lab_id,
          targetId: row.target_id,
          operation: row.operation,
          decision: 'deny',
          approvalId: row.id,
          outcome: 'revoked',
          message: 'Approval invalidated because lab or target state changed before decision.',
        });
        throw new ApprovalError(
          'APPROVAL_MISMATCH',
          'Approval is stale because lab or target identity changed.',
        );
      }
    }

    const nextStatus: ApprovalStatus = input.decision === 'grant' ? 'granted' : 'denied';
    const result = db.prepare(`
      UPDATE execution_approvals
         SET status = ?,
             decided_at = ?,
             invalidation_reason = ?,
             updated_at = ?
       WHERE id = ? AND status = 'pending' AND expires_at > ?
    `).run(
      nextStatus,
      nowIso,
      input.decision === 'deny' ? (input.reason ?? 'denied-by-user') : null,
      nowIso,
      row.id,
      nowIso,
    );

    if (result.changes !== 1) {
      throw new ApprovalError(
        'APPROVAL_INVALID_STATE',
        'Approval state changed concurrently and could not be updated.',
      );
    }

    this.audit.record({
      eventType: input.decision === 'grant' ? 'approval.granted' : 'approval.denied',
      actor,
      jobId: row.job_id,
      labId: row.lab_id,
      targetId: row.target_id,
      operation: row.operation,
      decision: input.decision === 'grant' ? 'allow' : 'deny',
      approvalId: row.id,
      outcome: nextStatus,
      message:
        input.decision === 'grant'
          ? 'User granted single-use execution approval.'
          : `User denied execution approval${input.reason ? `: ${input.reason}` : '.'}`,
    });

    return this.getApproval(row.id)!;
  }

  revokeApproval(approvalId: string, reason: string, actor = 'system'): ApprovalRecord {
    const db = this.database.getConnection();
    const nowIso = this.nowFn().toISOString();
    const row = db
      .prepare('SELECT * FROM execution_approvals WHERE id = ?')
      .get(approvalId) as ApprovalRow | undefined;

    if (!row) {
      throw new ApprovalError('APPROVAL_NOT_FOUND', `Approval "${approvalId}" was not found.`);
    }

    if (row.status !== 'pending' && row.status !== 'granted') {
      throw new ApprovalError(
        'APPROVAL_INVALID_STATE',
        `Approval "${approvalId}" in state "${row.status}" cannot be revoked.`,
      );
    }

    db.prepare(`
      UPDATE execution_approvals
         SET status = 'revoked',
             invalidation_reason = ?,
             updated_at = ?
       WHERE id = ? AND status IN ('pending','granted')
    `).run(reason, nowIso, approvalId);

    this.audit.record({
      eventType: 'approval.revoked',
      actor,
      jobId: row.job_id,
      labId: row.lab_id,
      targetId: row.target_id,
      operation: row.operation,
      decision: 'deny',
      approvalId,
      outcome: 'revoked',
      message: `Approval revoked: ${reason}`,
    });

    return this.getApproval(approvalId)!;
  }

  invalidateForStateChange(labId: string, targetId: string | undefined, reason: string): number {
    const db = this.database.getConnection();
    const nowIso = this.nowFn().toISOString();

    const affected = targetId
      ? (db
          .prepare(
            "SELECT id, job_id, target_id, operation FROM execution_approvals WHERE lab_id = ? AND target_id = ? AND status IN ('pending','granted')",
          )
          .all(labId, targetId) as Array<{
          id: string;
          job_id: string | null;
          target_id: string;
          operation: OperationCategory;
        }>)
      : (db
          .prepare(
            "SELECT id, job_id, target_id, operation FROM execution_approvals WHERE lab_id = ? AND status IN ('pending','granted')",
          )
          .all(labId) as Array<{
          id: string;
          job_id: string | null;
          target_id: string;
          operation: OperationCategory;
        }>);

    if (affected.length === 0) return 0;

    const updateStmt = db.prepare(`
      UPDATE execution_approvals
         SET status = 'revoked',
             invalidation_reason = ?,
             updated_at = ?
       WHERE id = ? AND status IN ('pending','granted')
    `);

    const run = db.transaction(() => {
      for (const row of affected) {
        updateStmt.run(reason, nowIso, row.id);
        this.audit.record({
          eventType: 'approval.revoked',
          actor: 'identity-service',
          jobId: row.job_id,
          labId,
          targetId: row.target_id,
          operation: row.operation,
          decision: 'deny',
          approvalId: row.id,
          outcome: 'revoked',
          message: `Approval invalidated by state change: ${reason}`,
        });
      }
    });

    run();
    return affected.length;
  }

  /**
   * Atomically validates and consumes a granted single-use approval.
   * Rejects replay, expiry, revocation, token mismatch, and any context substitution.
   */
  consumeAtomically(ctx: ConsumeApprovalContext): ApprovalRecord {
    const db = this.database.getConnection();
    const nowIso = this.nowFn().toISOString();

    const consumeTx = db.transaction((): ApprovalRecord => {
      const row = db
        .prepare('SELECT * FROM execution_approvals WHERE id = ?')
        .get(ctx.approvalId) as ApprovalRow | undefined;

      if (!row) {
        throw new ApprovalError('APPROVAL_NOT_FOUND', `Approval "${ctx.approvalId}" was not found.`);
      }

      if (row.status === 'consumed') {
        throw new ApprovalError('APPROVAL_INVALID_STATE', 'Approval has already been consumed.');
      }

      if (row.status === 'revoked' || row.status === 'denied') {
        throw new ApprovalError('APPROVAL_INVALID_STATE', `Approval is ${row.status} and cannot be used.`);
      }

      if (row.status === 'pending') {
        throw new ApprovalError('APPROVAL_INVALID_STATE', 'Approval has not yet been granted by the user.');
      }

      if (row.status === 'expired' || Date.parse(row.expires_at) <= Date.parse(nowIso)) {
        db.prepare(`
          UPDATE execution_approvals
             SET status = 'expired', invalidation_reason = 'expired-before-consumption', updated_at = ?
           WHERE id = ? AND status = 'granted'
        `).run(nowIso, row.id);
        this.audit.record({
          eventType: 'approval.expired',
          actor: 'execution-broker',
          jobId: row.job_id,
          labId: row.lab_id,
          targetId: row.target_id,
          operation: row.operation,
          decision: 'deny',
          approvalId: row.id,
          outcome: 'expired',
          message: 'Approval expired before consumption.',
        });
        throw new ApprovalError('APPROVAL_EXPIRED', 'Approval has expired.');
      }

      if (ctx.rawToken !== undefined) {
        const providedHash = sha256Hex(ctx.rawToken);
        if (!constantTimeHashEquals(providedHash, row.token_hash)) {
          throw new ApprovalError('APPROVAL_MISMATCH', 'Approval token verification failed.');
        }
      }

      if (
        row.lab_id !== ctx.labId ||
        row.target_id !== ctx.targetId ||
        row.topology_revision !== ctx.topologyRevision ||
        row.target_identity_revision !== ctx.targetIdentityRevision ||
        row.operation !== ctx.operation ||
        row.request_digest !== ctx.requestDigest
      ) {
        throw new ApprovalError(
          'APPROVAL_MISMATCH',
          'Approval binding does not match requested lab, target, revision, operation, or parameters.',
        );
      }

      const update = db.prepare(`
        UPDATE execution_approvals
           SET status = 'consumed',
               consumed_at = ?,
               updated_at = ?
         WHERE id = ?
           AND status = 'granted'
           AND consumed_at IS NULL
           AND expires_at > ?
      `).run(nowIso, nowIso, row.id, nowIso);

      if (update.changes !== 1) {
        throw new ApprovalError(
          'APPROVAL_INVALID_STATE',
          'Approval could not be consumed atomically (already consumed or invalidated).',
        );
      }

      this.audit.record({
        eventType: 'approval.consumed',
        actor: 'execution-broker',
        jobId: row.job_id,
        labId: row.lab_id,
        targetId: row.target_id,
        operation: row.operation,
        decision: 'allow',
        approvalId: row.id,
        outcome: 'consumed',
        message: 'Consumed single-use operation-bound approval.',
      });

      return this.getApproval(row.id)!;
    });

    return consumeTx();
  }
}
