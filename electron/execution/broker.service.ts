import { z } from 'zod';
import {
  DEFAULT_RESOURCE_POLICY,
  ExecutionJobSchema,
  OperationCategorySchema,
  ResourcePolicySchema,
  RiskLevelSchema,
  type ApprovalDecisionInput,
  type ApprovalRecord,
  type ApprovalSummary,
  type ExecutionJob,
  type ExecutionSystemStatus,
  type JobState,
  type JobsQuery,
  type LabIdentity,
  type OperationCategory,
  type PolicyDecision,
  type ResourcePolicy,
  type RiskLevel,
  type TargetIdentity,
} from '@shared/contracts/execution';
import type { IpcErrorCode } from '@shared/contracts/errors';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { LoggerService } from '../services/logger.service';
import type { ExecutionAdapter, ProviderReadiness } from './adapter';
import { ApprovalError, type ApprovalService } from './approval.service';
import type { SecurityAuditService } from './audit.service';
import {
  canonicalizeJson,
  computeExecutionRequestDigest,
  generateSecureId,
} from './canonical';
import type { IdentityService } from './identity.service';
import {
  ACTIVE_JOB_STATES,
  assertValidJobTransition,
  isTerminalJobState,
} from './job-state-machine';
import type { ScopePolicyService } from './scope-policy.service';
import { ConcurrencyLimitError, type JobSupervisor } from './supervision.service';

interface JobRow {
  id: string;
  idempotency_key: string | null;
  lab_id: string;
  target_id: string;
  topology_revision: number;
  target_identity_revision: number;
  operation: OperationCategory;
  request_digest: string;
  parameters_json: string;
  initiated_by: 'user' | 'system' | 'ai-proposal';
  state: JobState;
  execution_truth: 'not-executed' | 'real' | 'simulated';
  provider_id: string | null;
  approval_id: string | null;
  policy_reason_code: ExecutionJob['policyReasonCode'];
  policy_explanation: string | null;
  resource_policy_json: string;
  failure_reason: string | null;
  cleanup_status: 'not-needed' | 'pending' | 'verified' | 'failed';
  cleanup_detail: string | null;
  exit_code: number | null;
  output_truncated: number;
  created_at: string;
  updated_at: string;
  started_at: string | null;
  completed_at: string | null;
}

const FORBIDDEN_TRUST_OVERRIDE_KEYS = [
  'approved',
  'isApproved',
  'preApproved',
  'bypassApproval',
  'bypassScope',
  'bypassPolicy',
  'permissions',
  'trustedPermissions',
  'allowHostExecution',
  'role',
] as const;

export const SubmitJobRequestSchema = z
  .object({
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    operation: OperationCategorySchema,
    parameters: z.record(z.string(), z.unknown()).optional(),
    initiatedBy: z.enum(['user', 'system', 'ai-proposal']).optional(),
    idempotencyKey: z.string().min(1).max(128).optional(),
    requestedPort: z.number().int().min(1).max(65535).optional(),
    requestedHost: z.string().min(1).max(253).optional(),
    requestedSubnetCidr: z.string().min(1).max(64).optional(),
    expectedEffect: z.string().min(1).max(500).optional(),
    riskLevel: RiskLevelSchema.optional(),
    reversible: z.enum(['yes', 'no', 'unknown']).optional(),
    resourcePolicy: ResourcePolicySchema.partial().optional(),
    requiresApproval: z.boolean().optional(),
    approvalTtlMs: z.number().int().min(1000).max(15 * 60 * 1000).optional(),
  })
  .strict();

export type SubmitJobRequest = z.infer<typeof SubmitJobRequestSchema>;

export interface SubmitJobResult {
  readonly job: ExecutionJob;
  readonly policyDecision: PolicyDecision;
  readonly approval: ApprovalRecord | null;
  /**
   * Raw single-use token returned strictly to the trusted main-process caller.
   * Must NEVER be persisted in plaintext, written to logs/audit, or exposed broadly.
   */
  readonly approvalToken: string | null;
}

export interface ExecuteAuthorisedJobInput {
  readonly jobId: string;
  readonly approvalId: string;
  readonly approvalToken: string;
  readonly requestedPort?: number;
  readonly requestedHost?: string;
  readonly requestedSubnetCidr?: string;
}

export interface ExecuteJobResult {
  readonly job: ExecutionJob;
  readonly output: string;
  readonly outputTruncated: boolean;
}

export class BrokerError extends Error {
  readonly code: IpcErrorCode;
  readonly policyDecision?: PolicyDecision;

  constructor(code: IpcErrorCode, message: string, policyDecision?: PolicyDecision) {
    super(message);
    this.name = 'BrokerError';
    this.code = code;
    this.policyDecision = policyDecision;
  }
}

export interface ExecutionBrokerDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly approvals: ApprovalService;
  readonly supervisor: JobSupervisor;
  readonly audit: SecurityAuditService;
  readonly adapter: ExecutionAdapter;
  readonly logger?: LoggerService;
}

function mapJobRow(row: JobRow): ExecutionJob {
  return ExecutionJobSchema.parse({
    id: row.id,
    idempotencyKey: row.idempotency_key,
    labId: row.lab_id,
    targetId: row.target_id,
    topologyRevision: row.topology_revision,
    targetIdentityRevision: row.target_identity_revision,
    operation: row.operation,
    requestDigest: row.request_digest,
    parametersJson: row.parameters_json,
    initiatedBy: row.initiated_by,
    state: row.state,
    executionTruth: row.execution_truth,
    providerId: row.provider_id,
    approvalId: row.approval_id,
    policyReasonCode: row.policy_reason_code,
    policyExplanation: row.policy_explanation,
    resourcePolicy: JSON.parse(row.resource_policy_json) as ResourcePolicy,
    failureReason: row.failure_reason,
    cleanupStatus: row.cleanup_status,
    cleanupDetail: row.cleanup_detail,
    exitCode: row.exit_code,
    outputTruncated: row.output_truncated === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    startedAt: row.started_at,
    completedAt: row.completed_at,
  });
}

function mergeResourcePolicy(
  partial: Partial<ResourcePolicy> | undefined,
  enforcesResourceLimits: boolean,
): ResourcePolicy {
  const merged = {
    timeoutMs: partial?.timeoutMs ?? DEFAULT_RESOURCE_POLICY.timeoutMs,
    maxOutputBytes: partial?.maxOutputBytes ?? DEFAULT_RESOURCE_POLICY.maxOutputBytes,
    maxEvents: partial?.maxEvents ?? DEFAULT_RESOURCE_POLICY.maxEvents,
    ...(partial?.maxCpuCores !== undefined ? { maxCpuCores: partial.maxCpuCores } : {}),
    ...(partial?.maxMemoryMb !== undefined ? { maxMemoryMb: partial.maxMemoryMb } : {}),
    ...(partial?.maxPids !== undefined ? { maxPids: partial.maxPids } : {}),
    enforcementBoundary: enforcesResourceLimits
      ? ('provider-and-broker' as const)
      : ('broker-policy-only' as const),
  };
  return ResourcePolicySchema.parse(merged);
}

function defaultRiskLevelForOperation(operation: OperationCategory): RiskLevel {
  switch (operation) {
    case 'inspect':
    case 'health-check':
    case 'defensive-query':
    case 'evidence-read':
      return 'low';
    case 'network-discovery':
    case 'enumeration':
      return 'medium';
    case 'web-assessment':
    case 'lab-lifecycle':
      return 'high';
  }
}

function buildApprovalSummary(
  lab: LabIdentity,
  target: TargetIdentity,
  operation: OperationCategory,
  parameters: Record<string, unknown>,
  resourcePolicy: ResourcePolicy,
  overrides: {
    expectedEffect?: string;
    riskLevel?: RiskLevel;
    reversible?: 'yes' | 'no' | 'unknown';
  },
): ApprovalSummary {
  const paramKeys = Object.keys(parameters).sort();
  const safeParamSummary =
    paramKeys.length === 0
      ? 'No extra parameters.'
      : redactString(canonicalizeJson(parameters)).slice(0, 950);
  const scopeParts = [
    `Lab ${lab.name} (rev ${lab.topologyRevision})`,
    `Target ${target.name} (rev ${target.identityRevision})`,
  ];
  if (target.ipAddress) scopeParts.push(`IP ${target.ipAddress}`);
  if (target.hostname) scopeParts.push(`Host ${target.hostname}`);

  const resourceParts = [
    `Timeout ${resourcePolicy.timeoutMs}ms`,
    `Max output ${resourcePolicy.maxOutputBytes}B`,
    `Max events ${resourcePolicy.maxEvents}`,
    `Boundary: ${resourcePolicy.enforcementBoundary}`,
  ];

  return {
    labName: lab.name,
    targetName: target.name,
    operation,
    parameterSummary: safeParamSummary,
    scopeSummary: scopeParts.join(' · ').slice(0, 500),
    expectedEffect: (
      overrides.expectedEffect ?? `Execute scoped "${operation}" against target "${target.name}".`
    ).slice(0, 500),
    riskLevel: overrides.riskLevel ?? defaultRiskLevelForOperation(operation),
    timeoutMs: resourcePolicy.timeoutMs,
    resourceSummary: resourceParts.join(' · ').slice(0, 500),
    reversible: overrides.reversible ?? 'unknown',
  };
}

/**
 * Central Execution Broker — the sole authorisation boundary for consequential
 * cybersecurity operations in KYJI CYBERLAB.
 *
 * Security invariants:
 * - Default-deny scope enforcement resolved strictly from trusted SQLite state.
 * - Zero host-shell / OS execution fallback.
 * - Fails closed when execution provider is unavailable, isolation is unverified,
 *   or security audit persistence fails.
 * - Revalidates lab/target identity, topology revision, scope policy, readiness,
 *   and single-use operation-bound approval immediately before invoking any adapter.
 * - Preserves `cleanup_required` honestly whenever cleanup verification fails or
 *   an active job is interrupted across process restarts.
 */
export class ExecutionBroker {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly approvals: ApprovalService;
  private readonly supervisor: JobSupervisor;
  private readonly audit: SecurityAuditService;
  private readonly adapter: ExecutionAdapter;
  private readonly logger?: LoggerService;

  constructor(deps: ExecutionBrokerDependencies) {
    this.database = deps.database;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.approvals = deps.approvals;
    this.supervisor = deps.supervisor;
    this.audit = deps.audit;
    this.adapter = deps.adapter;
    this.logger = deps.logger;
  }

  private assertNoTrustOverrides(rawRequest: unknown): void {
    if (!rawRequest || typeof rawRequest !== 'object' || Array.isArray(rawRequest)) {
      return;
    }
    const record = rawRequest as Record<string, unknown>;
    for (const key of FORBIDDEN_TRUST_OVERRIDE_KEYS) {
      if (key in record) {
        this.audit.record({
          eventType: 'scope.denied',
          actor: 'untrusted-caller',
          decision: 'deny',
          reasonCode: 'DENY_OPERATION_NOT_ALLOWLISTED',
          outcome: 'rejected',
          errorCode: 'POLICY_DENIED',
          message: `Blocked request attempting to supply untrusted authorisation field "${key}".`,
        });
        throw new BrokerError(
          'POLICY_DENIED',
          `Untrusted authorisation override field "${key}" is prohibited.`,
        );
      }
    }
  }

  private transitionJobState(
    jobId: string,
    to: JobState,
    updates: Partial<{
      executionTruth: ExecutionJob['executionTruth'];
      providerId: string | null;
      approvalId: string | null;
      policyReasonCode: ExecutionJob['policyReasonCode'];
      policyExplanation: string | null;
      failureReason: string | null;
      cleanupStatus: ExecutionJob['cleanupStatus'];
      cleanupDetail: string | null;
      exitCode: number | null;
      outputTruncated: boolean;
      startedAt: string | null;
      completedAt: string | null;
    }> = {},
  ): ExecutionJob {
    const db = this.database.getConnection();
    const current = this.getJob(jobId);
    if (!current) {
      throw new BrokerError('JOB_NOT_FOUND', `Execution job "${jobId}" was not found.`);
    }

    assertValidJobTransition(current.state, to);

    const now = new Date().toISOString();
    const nextExecutionTruth = updates.executionTruth ?? current.executionTruth;
    const nextProviderId = updates.providerId !== undefined ? updates.providerId : current.providerId;
    const nextApprovalId = updates.approvalId !== undefined ? updates.approvalId : current.approvalId;
    const nextPolicyReason =
      updates.policyReasonCode !== undefined ? updates.policyReasonCode : current.policyReasonCode;
    const nextPolicyExplanation =
      updates.policyExplanation !== undefined
        ? updates.policyExplanation
        : current.policyExplanation;
    const nextFailureReason =
      updates.failureReason !== undefined ? updates.failureReason : current.failureReason;
    const nextCleanupStatus = updates.cleanupStatus ?? current.cleanupStatus;
    const nextCleanupDetail =
      updates.cleanupDetail !== undefined ? updates.cleanupDetail : current.cleanupDetail;
    const nextExitCode = updates.exitCode !== undefined ? updates.exitCode : current.exitCode;
    const nextOutputTruncated =
      updates.outputTruncated !== undefined ? updates.outputTruncated : current.outputTruncated;
    const nextStartedAt = updates.startedAt !== undefined ? updates.startedAt : current.startedAt;
    const nextCompletedAt =
      updates.completedAt !== undefined ? updates.completedAt : current.completedAt;

    const result = db.prepare(`
      UPDATE execution_jobs
         SET state = ?,
             execution_truth = ?,
             provider_id = ?,
             approval_id = ?,
             policy_reason_code = ?,
             policy_explanation = ?,
             failure_reason = ?,
             cleanup_status = ?,
             cleanup_detail = ?,
             exit_code = ?,
             output_truncated = ?,
             started_at = ?,
             completed_at = ?,
             updated_at = ?
       WHERE id = ? AND state = ?
    `).run(
      to,
      nextExecutionTruth,
      nextProviderId,
      nextApprovalId,
      nextPolicyReason,
      nextPolicyExplanation,
      nextFailureReason ? redactString(nextFailureReason).slice(0, 1000) : null,
      nextCleanupStatus,
      nextCleanupDetail ? redactString(nextCleanupDetail).slice(0, 1000) : null,
      nextExitCode,
      nextOutputTruncated ? 1 : 0,
      nextStartedAt,
      nextCompletedAt,
      now,
      jobId,
      current.state,
    );

    if (result.changes !== 1) {
      throw new BrokerError(
        'JOB_INVALID_TRANSITION',
        `Job "${jobId}" state changed concurrently from "${current.state}".`,
      );
    }

    return this.getJob(jobId)!;
  }

  private insertJobRow(params: {
    id: string;
    idempotencyKey: string | null;
    labId: string;
    targetId: string;
    topologyRevision: number;
    targetIdentityRevision: number;
    operation: OperationCategory;
    requestDigest: string;
    parametersJson: string;
    initiatedBy: 'user' | 'system' | 'ai-proposal';
    state: JobState;
    providerId: string | null;
    policyReasonCode: ExecutionJob['policyReasonCode'];
    policyExplanation: string | null;
    resourcePolicy: ResourcePolicy;
    failureReason?: string | null;
  }): ExecutionJob {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const completedAt = isTerminalJobState(params.state) ? now : null;

    db.prepare(`
      INSERT INTO execution_jobs (
        id, idempotency_key, lab_id, target_id, topology_revision, target_identity_revision,
        operation, request_digest, parameters_json, initiated_by, state, execution_truth,
        provider_id, approval_id, policy_reason_code, policy_explanation, resource_policy_json,
        failure_reason, cleanup_status, cleanup_detail, exit_code, output_truncated,
        created_at, updated_at, started_at, completed_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, 'not-executed',
        ?, NULL, ?, ?, ?,
        ?, 'not-needed', NULL, NULL, 0,
        ?, ?, NULL, ?
      )
    `).run(
      params.id,
      params.idempotencyKey,
      params.labId,
      params.targetId,
      params.topologyRevision,
      params.targetIdentityRevision,
      params.operation,
      params.requestDigest,
      params.parametersJson,
      params.initiatedBy,
      params.state,
      params.providerId,
      params.policyReasonCode,
      params.policyExplanation,
      JSON.stringify(params.resourcePolicy),
      params.failureReason ? redactString(params.failureReason).slice(0, 1000) : null,
      now,
      now,
      completedAt,
    );

    return this.getJob(params.id)!;
  }

  /**
   * Reconciles interrupted jobs left in active states across process restarts.
   * Marks them `cleanup_required` rather than silently pretending they completed.
   */
  reconcileOnStartup(): number {
    if (!this.database.isReady()) return 0;
    const db = this.database.getConnection();
    const stuckRows = db
      .prepare(
        "SELECT id, lab_id, target_id, operation, state FROM execution_jobs WHERE state IN ('queued','running','cancelling')",
      )
      .all() as Array<{
      id: string;
      lab_id: string;
      target_id: string;
      operation: OperationCategory;
      state: JobState;
    }>;

    for (const row of stuckRows) {
      this.transitionJobState(row.id, 'cleanup_required', {
        cleanupStatus: 'pending',
        cleanupDetail: `Process restarted while job was "${row.state}". Verification required.`,
        failureReason: `Interrupted in state "${row.state}" during previous session.`,
      });
      this.audit.record({
        eventType: 'recovery.reconciled',
        actor: 'execution-broker',
        jobId: row.id,
        labId: row.lab_id,
        targetId: row.target_id,
        operation: row.operation,
        decision: 'error',
        outcome: 'cleanup_required',
        message: `Reconciled interrupted job from "${row.state}" to "cleanup_required" on startup.`,
      });
    }

    return stuckRows.length;
  }

  /**
   * Submits a request through the broker's authorisation pipeline.
   * Fails closed on policy denial, unknown lab/target, unavailable provider,
   * unverified isolation, duplicate idempotency key, or audit persistence failure.
   */
  async submitJob(rawRequest: SubmitJobRequest): Promise<SubmitJobResult> {
    this.assertNoTrustOverrides(rawRequest);
    const request = SubmitJobRequestSchema.parse(rawRequest);

    const initiatedBy = request.initiatedBy ?? 'user';
    const rawParams = { ...(request.parameters ?? {}) };

    const paramPort = typeof rawParams['requestedPort'] === 'number' ? rawParams['requestedPort'] : undefined;
    const paramHost = typeof rawParams['requestedHost'] === 'string' ? rawParams['requestedHost'] : undefined;
    const paramSubnet =
      typeof rawParams['requestedSubnetCidr'] === 'string'
        ? rawParams['requestedSubnetCidr']
        : undefined;

    if (request.requestedPort !== undefined && paramPort !== undefined && request.requestedPort !== paramPort) {
      throw new BrokerError('INVALID_PAYLOAD', 'Top-level requestedPort does not match parameters.requestedPort.');
    }
    if (request.requestedHost !== undefined && paramHost !== undefined && request.requestedHost !== paramHost) {
      throw new BrokerError('INVALID_PAYLOAD', 'Top-level requestedHost does not match parameters.requestedHost.');
    }
    if (
      request.requestedSubnetCidr !== undefined &&
      paramSubnet !== undefined &&
      request.requestedSubnetCidr !== paramSubnet
    ) {
      throw new BrokerError(
        'INVALID_PAYLOAD',
        'Top-level requestedSubnetCidr does not match parameters.requestedSubnetCidr.',
      );
    }

    const effectiveRequestedPort = request.requestedPort ?? paramPort;
    const effectiveRequestedHost = request.requestedHost ?? paramHost;
    const effectiveRequestedSubnetCidr = request.requestedSubnetCidr ?? paramSubnet;

    if (effectiveRequestedPort !== undefined) {
      rawParams['requestedPort'] = effectiveRequestedPort;
    }
    if (effectiveRequestedHost !== undefined) {
      rawParams['requestedHost'] = effectiveRequestedHost;
    }
    if (effectiveRequestedSubnetCidr !== undefined) {
      rawParams['requestedSubnetCidr'] = effectiveRequestedSubnetCidr;
    }

    const parameters = rawParams;
    const parametersJson = canonicalizeJson(parameters);

    if (request.idempotencyKey) {
      const db = this.database.getConnection();
      const existing = db
        .prepare('SELECT id FROM execution_jobs WHERE idempotency_key = ?')
        .get(request.idempotencyKey) as { id: string } | undefined;
      if (existing) {
        throw new BrokerError(
          'JOB_DUPLICATE_REQUEST',
          `Duplicate execution request rejected for idempotency key "${request.idempotencyKey}".`,
        );
      }
    }

    // 1. Audit proposal before evaluation (fail closed if audit persistence fails).
    const jobId = generateSecureId('job');
    this.audit.record({
      eventType: 'job.proposed',
      actor: initiatedBy,
      jobId,
      labId: request.labId,
      targetId: request.targetId,
      operation: request.operation,
      decision: 'info',
      outcome: 'proposed',
      message: `Proposed "${request.operation}" against target "${request.targetId}" in lab "${request.labId}".`,
    });

    // 2. Evaluate default-deny scope policy against authoritative SQLite identity state.
    const decision = this.scopePolicy.evaluate({
      labId: request.labId,
      targetId: request.targetId,
      operation: request.operation,
      requestedPort: effectiveRequestedPort,
      requestedHost: effectiveRequestedHost,
      requestedSubnetCidr: effectiveRequestedSubnetCidr,
    });

    this.audit.record({
      eventType: 'permission.evaluated',
      actor: 'execution-broker',
      jobId,
      labId: request.labId,
      targetId: request.targetId,
      operation: request.operation,
      decision: decision.allowed ? 'allow' : 'deny',
      reasonCode: decision.reasonCode,
      outcome: decision.allowed ? 'allowed' : 'denied',
      message: decision.explanation,
    });

    const lab = this.identity.getLab(request.labId);
    const target = this.identity.getTarget(request.targetId);
    const canPersistJobRow = Boolean(lab && target);

    if (!decision.allowed) {
      this.audit.record({
        eventType: 'scope.denied',
        actor: 'execution-broker',
        jobId,
        labId: request.labId,
        targetId: request.targetId,
        operation: request.operation,
        decision: 'deny',
        reasonCode: decision.reasonCode,
        outcome: 'rejected',
        errorCode: 'POLICY_DENIED',
        message: decision.explanation,
      });

      if (canPersistJobRow && lab && target) {
        const digest = computeExecutionRequestDigest({
          labId: lab.id,
          targetId: target.id,
          topologyRevision: lab.topologyRevision,
          targetIdentityRevision: target.identityRevision,
          operation: request.operation,
          parameters,
          requestedPort: effectiveRequestedPort,
          requestedHost: effectiveRequestedHost,
          requestedSubnetCidr: effectiveRequestedSubnetCidr,
        });
        const resourcePolicy = mergeResourcePolicy(request.resourcePolicy, false);
        this.insertJobRow({
          id: jobId,
          idempotencyKey: request.idempotencyKey ?? null,
          labId: lab.id,
          targetId: target.id,
          topologyRevision: lab.topologyRevision,
          targetIdentityRevision: target.identityRevision,
          operation: request.operation,
          requestDigest: digest,
          parametersJson,
          initiatedBy,
          state: 'rejected',
          providerId: null,
          policyReasonCode: decision.reasonCode,
          policyExplanation: decision.explanation,
          resourcePolicy,
          failureReason: decision.explanation,
        });
        this.audit.record({
          eventType: 'job.rejected',
          actor: 'execution-broker',
          jobId,
          labId: lab.id,
          targetId: target.id,
          operation: request.operation,
          decision: 'deny',
          reasonCode: decision.reasonCode,
          outcome: 'rejected',
          message: `Job rejected by default-deny policy: ${decision.reasonCode}`,
        });
      }

      throw new BrokerError('POLICY_DENIED', decision.explanation, decision);
    }

    // Policy passed => lab and target are guaranteed non-null and matching.
    const verifiedLab = lab!;
    const verifiedTarget = target!;

    this.audit.record({
      eventType: 'scope.allowed',
      actor: 'execution-broker',
      jobId,
      labId: verifiedLab.id,
      targetId: verifiedTarget.id,
      operation: request.operation,
      decision: 'allow',
      reasonCode: decision.reasonCode,
      outcome: 'allowed',
      message: decision.explanation,
    });

    // 3. Check provider readiness & isolation verification (never fall back to host execution).
    const readiness = await this.adapter.checkReadiness(verifiedLab, verifiedTarget);
    const requestDigest = computeExecutionRequestDigest({
      labId: verifiedLab.id,
      targetId: verifiedTarget.id,
      topologyRevision: verifiedLab.topologyRevision,
      targetIdentityRevision: verifiedTarget.identityRevision,
      operation: request.operation,
      parameters,
      requestedPort: effectiveRequestedPort,
      requestedHost: effectiveRequestedHost,
      requestedSubnetCidr: effectiveRequestedSubnetCidr,
    });
    const resourcePolicy = mergeResourcePolicy(
      request.resourcePolicy,
      readiness.enforcesResourceLimits,
    );

    if (!readiness.available) {
      const reason =
        readiness.reason ?? `Execution provider "${readiness.providerId}" is unavailable.`;
      this.audit.record({
        eventType: 'provider.readiness_failed',
        actor: 'execution-broker',
        jobId,
        labId: verifiedLab.id,
        targetId: verifiedTarget.id,
        operation: request.operation,
        providerId: readiness.providerId,
        decision: 'deny',
        reasonCode: 'DENY_PROVIDER_UNAVAILABLE',
        outcome: 'unavailable',
        errorCode: 'PROVIDER_UNAVAILABLE',
        message: reason,
      });
      this.insertJobRow({
        id: jobId,
        idempotencyKey: request.idempotencyKey ?? null,
        labId: verifiedLab.id,
        targetId: verifiedTarget.id,
        topologyRevision: verifiedLab.topologyRevision,
        targetIdentityRevision: verifiedTarget.identityRevision,
        operation: request.operation,
        requestDigest,
        parametersJson,
        initiatedBy,
        state: 'rejected',
        providerId: readiness.providerId,
        policyReasonCode: 'DENY_PROVIDER_UNAVAILABLE',
        policyExplanation: reason,
        resourcePolicy,
        failureReason: reason,
      });
      throw new BrokerError('PROVIDER_UNAVAILABLE', reason);
    }

    if (!readiness.isolationVerified) {
      const reason =
        readiness.reason ??
        `Execution provider "${readiness.providerId}" failed isolation verification.`;
      this.audit.record({
        eventType: 'isolation.verification_failed',
        actor: 'execution-broker',
        jobId,
        labId: verifiedLab.id,
        targetId: verifiedTarget.id,
        operation: request.operation,
        providerId: readiness.providerId,
        decision: 'deny',
        reasonCode: 'DENY_ISOLATION_UNVERIFIED',
        outcome: 'rejected',
        errorCode: 'ISOLATION_VERIFICATION_FAILED',
        message: reason,
      });
      this.insertJobRow({
        id: jobId,
        idempotencyKey: request.idempotencyKey ?? null,
        labId: verifiedLab.id,
        targetId: verifiedTarget.id,
        topologyRevision: verifiedLab.topologyRevision,
        targetIdentityRevision: verifiedTarget.identityRevision,
        operation: request.operation,
        requestDigest,
        parametersJson,
        initiatedBy,
        state: 'rejected',
        providerId: readiness.providerId,
        policyReasonCode: 'DENY_ISOLATION_UNVERIFIED',
        policyExplanation: reason,
        resourcePolicy,
        failureReason: reason,
      });
      throw new BrokerError('ISOLATION_VERIFICATION_FAILED', reason);
    }

    // 4. Create job & require single-use operation-bound approval by default.
    const requiresApproval = request.requiresApproval !== false;
    const job = this.insertJobRow({
      id: jobId,
      idempotencyKey: request.idempotencyKey ?? null,
      labId: verifiedLab.id,
      targetId: verifiedTarget.id,
      topologyRevision: verifiedLab.topologyRevision,
      targetIdentityRevision: verifiedTarget.identityRevision,
      operation: request.operation,
      requestDigest,
      parametersJson,
      initiatedBy,
      state: 'proposed',
      providerId: readiness.providerId,
      policyReasonCode: decision.reasonCode,
      policyExplanation: decision.explanation,
      resourcePolicy,
    });

    if (!requiresApproval) {
      const authorised = this.transitionJobState(job.id, 'authorised', {
        providerId: readiness.providerId,
      });
      this.audit.record({
        eventType: 'job.authorised',
        actor: 'execution-broker',
        jobId: authorised.id,
        labId: verifiedLab.id,
        targetId: verifiedTarget.id,
        operation: request.operation,
        providerId: readiness.providerId,
        decision: 'allow',
        outcome: 'authorised',
        message: 'Job authorised without interactive approval under explicit trusted policy.',
      });
      return { job: authorised, policyDecision: decision, approval: null, approvalToken: null };
    }

    const summary = buildApprovalSummary(
      verifiedLab,
      verifiedTarget,
      request.operation,
      parameters,
      resourcePolicy,
      {
        expectedEffect: request.expectedEffect,
        riskLevel: request.riskLevel,
        reversible: request.reversible,
      },
    );

    const { record: approval, token } = this.approvals.requestApproval({
      jobId: job.id,
      labId: verifiedLab.id,
      targetId: verifiedTarget.id,
      topologyRevision: verifiedLab.topologyRevision,
      targetIdentityRevision: verifiedTarget.identityRevision,
      operation: request.operation,
      requestDigest,
      summary,
      ttlMs: request.approvalTtlMs,
    });

    const awaitingJob = this.transitionJobState(job.id, 'awaiting_approval', {
      approvalId: approval.id,
    });

    return {
      job: awaitingJob,
      policyDecision: decision,
      approval,
      approvalToken: token,
    };
  }

  /**
   * Executes a job after immediate revalidation of identity, revision, scope policy,
   * provider readiness, isolation, concurrency limit, and single-use approval consumption.
   */
  async executeAuthorisedJob(input: ExecuteAuthorisedJobInput): Promise<ExecuteJobResult> {
    const initialJob = this.getJob(input.jobId);
    if (!initialJob) {
      throw new BrokerError('JOB_NOT_FOUND', `Execution job "${input.jobId}" was not found.`);
    }

    if (initialJob.state !== 'awaiting_approval') {
      throw new BrokerError(
        'JOB_INVALID_TRANSITION',
        `Job "${input.jobId}" in state "${initialJob.state}" cannot begin authorised execution.`,
      );
    }

    if (initialJob.approvalId !== input.approvalId) {
      throw new BrokerError(
        'APPROVAL_MISMATCH',
        'Provided approval ID is not bound to this execution job.',
      );
    }

    // 1. Re-resolve authoritative lab & target state and reject drift/substitution.
    const lab = this.identity.getLab(initialJob.labId);
    const target = this.identity.getTarget(initialJob.targetId);
    if (!lab || !target || target.labId !== lab.id) {
      throw new BrokerError(
        'POLICY_DENIED',
        'Authoritative lab or target identity is no longer valid for execution.',
      );
    }

    const parameters = JSON.parse(initialJob.parametersJson) as Record<string, unknown>;
    const boundPort =
      typeof parameters['requestedPort'] === 'number' ? parameters['requestedPort'] : undefined;
    const boundHost =
      typeof parameters['requestedHost'] === 'string' ? parameters['requestedHost'] : undefined;
    const boundSubnetCidr =
      typeof parameters['requestedSubnetCidr'] === 'string'
        ? parameters['requestedSubnetCidr']
        : undefined;

    if (
      (input.requestedPort !== undefined && input.requestedPort !== boundPort) ||
      (input.requestedHost !== undefined && input.requestedHost !== boundHost) ||
      (input.requestedSubnetCidr !== undefined && input.requestedSubnetCidr !== boundSubnetCidr)
    ) {
      throw new BrokerError(
        'APPROVAL_MISMATCH',
        'Execution host, port, or subnet override does not match the approved job parameters.',
      );
    }

    const currentDigest = computeExecutionRequestDigest({
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: initialJob.operation,
      parameters,
      requestedPort: boundPort,
      requestedHost: boundHost,
      requestedSubnetCidr: boundSubnetCidr,
    });

    if (
      lab.topologyRevision !== initialJob.topologyRevision ||
      target.identityRevision !== initialJob.targetIdentityRevision ||
      currentDigest !== initialJob.requestDigest
    ) {
      throw new BrokerError(
        'APPROVAL_MISMATCH',
        'Lab topology, target identity, or request digest changed after approval request.',
      );
    }

    // 2. Revalidate scope policy immediately before execution.
    const effectivePort = boundPort;
    const effectiveHost = boundHost;
    const effectiveSubnetCidr = boundSubnetCidr;

    const decision = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: initialJob.operation,
      expectedTopologyRevision: initialJob.topologyRevision,
      expectedTargetIdentityRevision: initialJob.targetIdentityRevision,
      requestedPort: effectivePort,
      requestedHost: effectiveHost,
      requestedSubnetCidr: effectiveSubnetCidr,
    });

    if (!decision.allowed) {
      this.audit.record({
        eventType: 'scope.denied',
        actor: 'execution-broker',
        jobId: initialJob.id,
        labId: lab.id,
        targetId: target.id,
        operation: initialJob.operation,
        decision: 'deny',
        reasonCode: decision.reasonCode,
        approvalId: input.approvalId,
        outcome: 'denied',
        errorCode: 'POLICY_DENIED',
        message: `Pre-execution scope revalidation denied: ${decision.explanation}`,
      });
      throw new BrokerError('POLICY_DENIED', decision.explanation, decision);
    }

    // 3. Re-verify provider readiness & isolation.
    const readiness = await this.adapter.checkReadiness(lab, target);
    if (!readiness.available) {
      const reason = readiness.reason ?? 'Execution provider became unavailable.';
      this.audit.record({
        eventType: 'provider.readiness_failed',
        actor: 'execution-broker',
        jobId: initialJob.id,
        labId: lab.id,
        targetId: target.id,
        operation: initialJob.operation,
        providerId: readiness.providerId,
        decision: 'deny',
        reasonCode: 'DENY_PROVIDER_UNAVAILABLE',
        outcome: 'unavailable',
        errorCode: 'PROVIDER_UNAVAILABLE',
        message: reason,
      });
      throw new BrokerError('PROVIDER_UNAVAILABLE', reason);
    }

    if (!readiness.isolationVerified) {
      const reason = readiness.reason ?? 'Provider isolation verification failed before execution.';
      this.audit.record({
        eventType: 'isolation.verification_failed',
        actor: 'execution-broker',
        jobId: initialJob.id,
        labId: lab.id,
        targetId: target.id,
        operation: initialJob.operation,
        providerId: readiness.providerId,
        decision: 'deny',
        reasonCode: 'DENY_ISOLATION_UNVERIFIED',
        outcome: 'denied',
        errorCode: 'ISOLATION_VERIFICATION_FAILED',
        message: reason,
      });
      throw new BrokerError('ISOLATION_VERIFICATION_FAILED', reason);
    }

    // 4. Fail before consuming approval if concurrency limit is already saturated.
    if (this.supervisor.getActiveCount() >= this.supervisor.maxConcurrentJobs) {
      throw new BrokerError(
        'RESOURCE_LIMIT_EXCEEDED',
        new ConcurrencyLimitError(this.supervisor.maxConcurrentJobs).message,
      );
    }

    // 5. Atomically consume the single-use, operation-bound approval.
    try {
      this.approvals.consumeAtomically({
        approvalId: input.approvalId,
        rawToken: input.approvalToken,
        labId: lab.id,
        targetId: target.id,
        topologyRevision: initialJob.topologyRevision,
        targetIdentityRevision: initialJob.targetIdentityRevision,
        operation: initialJob.operation,
        requestDigest: initialJob.requestDigest,
      });
    } catch (error) {
      if (error instanceof ApprovalError) {
        throw new BrokerError(error.code, error.message);
      }
      throw error;
    }

    // 6. Transition awaiting_approval -> authorised -> supervised execution (audit before execute).
    const job = this.transitionJobState(initialJob.id, 'authorised', {
      providerId: readiness.providerId,
    });
    this.audit.record({
      eventType: 'job.authorised',
      actor: 'execution-broker',
      jobId: job.id,
      labId: lab.id,
      targetId: target.id,
      operation: job.operation,
      approvalId: input.approvalId,
      providerId: readiness.providerId,
      decision: 'allow',
      outcome: 'authorised',
      message: 'Job authorised after immediate revalidation and atomic approval consumption.',
    });

    return this.runSupervisedExecution(job, lab, target, readiness, parameters);
  }

  /**
   * Executes a pre-authorised read-only `defensive-query` job submitted with `requiresApproval: false`.
   * Strictly prohibited for mutating, offensive, or response operations.
   */
  async executeReadOnlyDefensiveQuery(jobId: string): Promise<ExecuteJobResult> {
    const initialJob = this.getJob(jobId);
    if (!initialJob) {
      throw new BrokerError('JOB_NOT_FOUND', `Execution job "${jobId}" was not found.`);
    }
    if (initialJob.operation !== 'defensive-query') {
      throw new BrokerError(
        'POLICY_DENIED',
        `Operation "${initialJob.operation}" requires single-use user approval and cannot use read-only defensive execution.`,
      );
    }
    if (initialJob.state !== 'authorised') {
      throw new BrokerError(
        'JOB_INVALID_TRANSITION',
        `Job "${jobId}" in state "${initialJob.state}" cannot begin read-only defensive execution.`,
      );
    }

    const lab = this.identity.getLab(initialJob.labId);
    const target = this.identity.getTarget(initialJob.targetId);
    if (!lab || !target || target.labId !== lab.id) {
      throw new BrokerError(
        'POLICY_DENIED',
        'Authoritative lab or target identity is no longer valid for defensive query.',
      );
    }

    const parameters = JSON.parse(initialJob.parametersJson) as Record<string, unknown>;
    const currentDigest = computeExecutionRequestDigest({
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: initialJob.operation,
      parameters,
    });
    if (
      lab.topologyRevision !== initialJob.topologyRevision ||
      target.identityRevision !== initialJob.targetIdentityRevision ||
      currentDigest !== initialJob.requestDigest
    ) {
      throw new BrokerError(
        'APPROVAL_MISMATCH',
        'Lab topology, target identity, or request digest changed before defensive collection.',
      );
    }

    const decision = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: 'defensive-query',
      expectedTopologyRevision: initialJob.topologyRevision,
      expectedTargetIdentityRevision: initialJob.targetIdentityRevision,
    });
    if (!decision.allowed) {
      this.audit.record({
        eventType: 'scope.denied',
        actor: 'execution-broker',
        jobId: initialJob.id,
        labId: lab.id,
        targetId: target.id,
        operation: 'defensive-query',
        decision: 'deny',
        reasonCode: decision.reasonCode,
        outcome: 'denied',
        errorCode: 'POLICY_DENIED',
        message: decision.explanation,
      });
      throw new BrokerError('POLICY_DENIED', decision.explanation, decision);
    }

    const readiness = await this.adapter.checkReadiness(lab, target);
    if (!readiness.available) {
      throw new BrokerError(
        'PROVIDER_UNAVAILABLE',
        readiness.reason ?? 'Execution provider unavailable for defensive query.',
      );
    }
    if (!readiness.isolationVerified) {
      throw new BrokerError(
        'ISOLATION_VERIFICATION_FAILED',
        readiness.reason ?? 'Provider isolation verification failed before defensive query.',
      );
    }

    if (this.supervisor.getActiveCount() >= this.supervisor.maxConcurrentJobs) {
      throw new BrokerError(
        'RESOURCE_LIMIT_EXCEEDED',
        new ConcurrencyLimitError(this.supervisor.maxConcurrentJobs).message,
      );
    }

    return this.runSupervisedExecution(initialJob, lab, target, readiness, parameters);
  }

  private async runSupervisedExecution(
    authorisedJob: ExecutionJob,
    lab: LabIdentity,
    target: TargetIdentity,
    readiness: ProviderReadiness,
    parameters: Record<string, unknown>,
  ): Promise<ExecuteJobResult> {
    let job = this.transitionJobState(authorisedJob.id, 'queued');
    this.audit.record({
      eventType: 'job.queued',
      actor: 'execution-broker',
      jobId: job.id,
      labId: lab.id,
      targetId: target.id,
      operation: job.operation,
      providerId: readiness.providerId,
      decision: 'info',
      outcome: 'queued',
      message: 'Job queued for supervised execution.',
    });

    let handle;
    try {
      handle = this.supervisor.registerJob(job.id, job.resourcePolicy, () => {
        // Timeout fired — actual DB transition & cleanup handled in execute path below.
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Concurrency limit exceeded.';
      this.transitionJobState(job.id, 'failed', {
        failureReason: msg,
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'job.failed',
        actor: 'execution-broker',
        jobId: job.id,
        labId: lab.id,
        targetId: target.id,
        operation: job.operation,
        providerId: readiness.providerId,
        decision: 'error',
        outcome: 'failed',
        errorCode: 'RESOURCE_LIMIT_EXCEEDED',
        message: msg,
      });
      throw new BrokerError('RESOURCE_LIMIT_EXCEEDED', msg);
    }

    const startedAt = new Date().toISOString();
    try {
      job = this.transitionJobState(job.id, 'running', { startedAt });
      this.audit.record({
        eventType: 'job.started',
        actor: 'execution-broker',
        jobId: job.id,
        labId: lab.id,
        targetId: target.id,
        operation: job.operation,
        providerId: readiness.providerId,
        decision: 'info',
        outcome: 'running',
        message: `Started supervised execution via provider "${readiness.providerId}".`,
      });

      const execResult = await this.adapter.execute({
        jobId: job.id,
        lab,
        target,
        operation: job.operation,
        parameters,
        resourcePolicy: job.resourcePolicy,
        signal: handle.abortController.signal,
        onOutput: (chunk: string) => {
          this.supervisor.appendOutput(job.id, chunk);
        },
      });

      const buffered = this.supervisor.getBufferedOutput(job.id);
      const currentAfterExec = this.getJob(job.id)!;

      // Determine whether timeout, cancellation, explicit cleanup, or failure applies.
      if (handle.timedOut) {
        return await this.finalizeWithCleanup(job.id, lab, target, 'timed_out', {
          executionTruth: execResult.executionTruth,
          exitCode: execResult.exitCode,
          output: buffered.output,
          outputTruncated: buffered.truncated,
          failureReason: `Job exceeded configured timeout (${job.resourcePolicy.timeoutMs}ms).`,
          providerId: readiness.providerId,
        });
      }

      if (handle.cancellationRequested || currentAfterExec.state === 'cancelling') {
        return await this.finalizeWithCleanup(job.id, lab, target, 'cancelled', {
          executionTruth: execResult.executionTruth,
          exitCode: execResult.exitCode,
          output: buffered.output,
          outputTruncated: buffered.truncated,
          failureReason: 'Job was cancelled before completion.',
          providerId: readiness.providerId,
        });
      }

      if (execResult.cleanupRequired) {
        const cleanup = await this.runAdapterCleanup(job.id, lab, target, readiness.providerId);
        if (!cleanup.verified) {
          const cleanupJob = this.transitionJobState(job.id, 'cleanup_required', {
            executionTruth: execResult.executionTruth,
            exitCode: execResult.exitCode,
            outputTruncated: buffered.truncated,
            cleanupStatus: 'failed',
            cleanupDetail: cleanup.detail,
            failureReason: execResult.failureReason ?? 'Cleanup verification failed after execution.',
          });
          return {
            job: cleanupJob,
            output: buffered.output,
            outputTruncated: buffered.truncated,
          };
        }

        const finalState: JobState = execResult.success ? 'completed' : 'failed';
        const finalized = this.transitionJobState(job.id, finalState, {
          executionTruth: execResult.executionTruth,
          exitCode: execResult.exitCode,
          outputTruncated: buffered.truncated,
          cleanupStatus: 'verified',
          cleanupDetail: cleanup.detail,
          failureReason: execResult.success ? null : (execResult.failureReason ?? 'Execution failed.'),
          completedAt: new Date().toISOString(),
        });
        this.audit.record({
          eventType: execResult.success ? 'job.completed' : 'job.failed',
          actor: 'execution-broker',
          jobId: finalized.id,
          labId: lab.id,
          targetId: target.id,
          operation: finalized.operation,
          providerId: readiness.providerId,
          decision: execResult.success ? 'allow' : 'error',
          outcome: finalState,
          message: execResult.success
            ? 'Job completed and required cleanup verified.'
            : (execResult.failureReason ?? 'Job failed and cleanup verified.'),
        });
        return { job: finalized, output: buffered.output, outputTruncated: buffered.truncated };
      }

      if (execResult.success) {
        const completed = this.transitionJobState(job.id, 'completed', {
          executionTruth: execResult.executionTruth,
          exitCode: execResult.exitCode,
          outputTruncated: buffered.truncated,
          cleanupStatus: 'not-needed',
          completedAt: new Date().toISOString(),
        });
        this.audit.record({
          eventType: 'job.completed',
          actor: 'execution-broker',
          jobId: completed.id,
          labId: lab.id,
          targetId: target.id,
          operation: completed.operation,
          providerId: readiness.providerId,
          decision: 'allow',
          outcome: 'completed',
          message: `Job completed (${execResult.executionTruth}).`,
          metadata: { exitCode: execResult.exitCode, outputTruncated: buffered.truncated },
        });
        return { job: completed, output: buffered.output, outputTruncated: buffered.truncated };
      }

      return await this.finalizeWithCleanup(job.id, lab, target, 'failed', {
        executionTruth: execResult.executionTruth,
        exitCode: execResult.exitCode,
        output: buffered.output,
        outputTruncated: buffered.truncated,
        failureReason: execResult.failureReason ?? 'Execution adapter returned failure.',
        providerId: readiness.providerId,
      });
    } catch (error) {
      const buffered = this.supervisor.getBufferedOutput(job.id);
      const currentAfterErr = this.getJob(job.id);
      const targetOutcome: 'timed_out' | 'cancelled' | 'failed' = handle.timedOut
        ? 'timed_out'
        : handle.cancellationRequested || currentAfterErr?.state === 'cancelling'
          ? 'cancelled'
          : 'failed';
      const reason = error instanceof Error ? redactString(error.message) : 'Unexpected execution failure.';

      if (currentAfterErr && !isTerminalJobState(currentAfterErr.state)) {
        return await this.finalizeWithCleanup(job.id, lab, target, targetOutcome, {
          executionTruth: 'not-executed',
          exitCode: null,
          output: buffered.output,
          outputTruncated: buffered.truncated,
          failureReason: reason,
          providerId: readiness.providerId,
        });
      }
      throw error;
    } finally {
      this.supervisor.releaseJob(job.id);
    }
  }

  private async runAdapterCleanup(
    jobId: string,
    lab: LabIdentity,
    target: TargetIdentity,
    providerId: string,
  ): Promise<{ verified: boolean; detail: string }> {
    try {
      const result = await this.adapter.cleanup(jobId);
      if (!result.verified) {
        this.audit.record({
          eventType: 'supervision.cleanup_failed',
          actor: 'execution-broker',
          jobId,
          labId: lab.id,
          targetId: target.id,
          providerId,
          decision: 'error',
          outcome: 'cleanup_failed',
          message: `Cleanup verification failed: ${result.detail}`,
        });
      }
      return result;
    } catch (error) {
      const detail =
        error instanceof Error ? redactString(error.message) : 'Unknown cleanup exception.';
      this.audit.record({
        eventType: 'supervision.cleanup_failed',
        actor: 'execution-broker',
        jobId,
        labId: lab.id,
        targetId: target.id,
        providerId,
        decision: 'error',
        outcome: 'cleanup_failed',
        message: `Cleanup threw error: ${detail}`,
      });
      return { verified: false, detail };
    }
  }

  private async finalizeWithCleanup(
    jobId: string,
    lab: LabIdentity,
    target: TargetIdentity,
    desiredTerminalState: 'cancelled' | 'timed_out' | 'failed',
    details: {
      executionTruth: ExecutionJob['executionTruth'];
      exitCode: number | null;
      output: string;
      outputTruncated: boolean;
      failureReason: string;
      providerId: string;
    },
  ): Promise<ExecuteJobResult> {
    const cleanup = await this.runAdapterCleanup(jobId, lab, target, details.providerId);
    if (!cleanup.verified) {
      const job = this.transitionJobState(jobId, 'cleanup_required', {
        executionTruth: details.executionTruth,
        exitCode: details.exitCode,
        outputTruncated: details.outputTruncated,
        cleanupStatus: 'failed',
        cleanupDetail: cleanup.detail,
        failureReason: details.failureReason,
      });
      return { job, output: details.output, outputTruncated: details.outputTruncated };
    }

    const job = this.transitionJobState(jobId, desiredTerminalState, {
      executionTruth: details.executionTruth,
      exitCode: details.exitCode,
      outputTruncated: details.outputTruncated,
      cleanupStatus: 'verified',
      cleanupDetail: cleanup.detail,
      failureReason: details.failureReason,
      completedAt: new Date().toISOString(),
    });

    const eventType =
      desiredTerminalState === 'cancelled'
        ? 'job.cancelled'
        : desiredTerminalState === 'timed_out'
          ? 'job.timed_out'
          : 'job.failed';

    this.audit.record({
      eventType,
      actor: 'execution-broker',
      jobId: job.id,
      labId: lab.id,
      targetId: target.id,
      operation: job.operation,
      providerId: details.providerId,
      decision: desiredTerminalState === 'failed' ? 'error' : 'info',
      outcome: desiredTerminalState,
      message: details.failureReason,
    });

    return { job, output: details.output, outputTruncated: details.outputTruncated };
  }

  /**
   * Idempotently cancels an awaiting, authorised, queued, or running job.
   */
  async cancelJob(
    jobId: string,
    reason = 'Cancelled by user.',
    actor = 'local-user',
  ): Promise<ExecutionJob> {
    const job = this.getJob(jobId);
    if (!job) {
      throw new BrokerError('JOB_NOT_FOUND', `Execution job "${jobId}" was not found.`);
    }

    if (job.state === 'cancelled') {
      return job;
    }

    if (isTerminalJobState(job.state)) {
      throw new BrokerError(
        'JOB_INVALID_TRANSITION',
        `Job "${jobId}" is already in terminal state "${job.state}" and cannot be cancelled.`,
      );
    }

    if (job.state === 'cleanup_required') {
      throw new BrokerError(
        'JOB_INVALID_TRANSITION',
        `Job "${jobId}" requires cleanup verification before transitioning to a final state.`,
      );
    }

    if (job.state === 'awaiting_approval') {
      if (job.approvalId) {
        const approval = this.approvals.getApproval(job.approvalId);
        if (approval && (approval.status === 'pending' || approval.status === 'granted')) {
          this.approvals.revokeApproval(approval.id, reason, actor);
        }
      }
      const cancelled = this.transitionJobState(job.id, 'cancelled', {
        failureReason: reason,
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'job.cancelled',
        actor,
        jobId: job.id,
        labId: job.labId,
        targetId: job.targetId,
        operation: job.operation,
        decision: 'info',
        outcome: 'cancelled',
        message: reason,
      });
      return cancelled;
    }

    if (job.state === 'authorised') {
      const cancelled = this.transitionJobState(job.id, 'cancelled', {
        failureReason: reason,
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'job.cancelled',
        actor,
        jobId: job.id,
        labId: job.labId,
        targetId: job.targetId,
        operation: job.operation,
        decision: 'info',
        outcome: 'cancelled',
        message: reason,
      });
      return cancelled;
    }

    if (job.state === 'cancelling') {
      this.supervisor.requestCancellation(job.id, reason);
      return job;
    }

    // queued or running
    const cancelling = this.transitionJobState(job.id, 'cancelling', {
      failureReason: reason,
    });
    const signalled = this.supervisor.requestCancellation(job.id, reason);
    if (signalled) {
      return cancelling;
    }

    // Orphaned queued/running job with no in-memory handle: verify cleanup explicitly.
    const lab = this.identity.getLab(job.labId);
    const target = this.identity.getTarget(job.targetId);
    if (!lab || !target) {
      return this.transitionJobState(job.id, 'cleanup_required', {
        cleanupStatus: 'failed',
        cleanupDetail: 'Lab or target missing during orphaned job cancellation.',
        failureReason: reason,
      });
    }
    const finalized = await this.finalizeWithCleanup(job.id, lab, target, 'cancelled', {
      executionTruth: job.executionTruth,
      exitCode: job.exitCode,
      output: '',
      outputTruncated: job.outputTruncated,
      failureReason: reason,
      providerId: job.providerId ?? this.adapter.providerId,
    });
    return finalized.job;
  }

  /**
   * Attempts cleanup verification for a job stuck in `cleanup_required`.
   */
  async resolveCleanup(jobId: string, actor = 'local-user'): Promise<ExecutionJob> {
    const job = this.getJob(jobId);
    if (!job) {
      throw new BrokerError('JOB_NOT_FOUND', `Execution job "${jobId}" was not found.`);
    }
    if (job.state !== 'cleanup_required') {
      throw new BrokerError(
        'JOB_INVALID_TRANSITION',
        `Job "${jobId}" is in state "${job.state}", not "cleanup_required".`,
      );
    }

    const lab = this.identity.getLab(job.labId);
    const target = this.identity.getTarget(job.targetId);
    if (!lab || !target) {
      throw new BrokerError(
        'POLICY_DENIED',
        'Cannot verify cleanup because parent lab or target record is missing.',
      );
    }

    const cleanup = await this.runAdapterCleanup(
      job.id,
      lab,
      target,
      job.providerId ?? this.adapter.providerId,
    );
    if (!cleanup.verified) {
      const db = this.database.getConnection();
      const now = new Date().toISOString();
      db.prepare(
        "UPDATE execution_jobs SET cleanup_status = 'failed', cleanup_detail = ?, updated_at = ? WHERE id = ?",
      ).run(redactString(cleanup.detail).slice(0, 1000), now, job.id);
      return this.getJob(job.id)!;
    }

    const resolved = this.transitionJobState(job.id, 'failed', {
      cleanupStatus: 'verified',
      cleanupDetail: cleanup.detail,
      completedAt: new Date().toISOString(),
    });
    this.audit.record({
      eventType: 'job.failed',
      actor,
      jobId: job.id,
      labId: job.labId,
      targetId: job.targetId,
      operation: job.operation,
      providerId: job.providerId,
      decision: 'info',
      outcome: 'cleanup_verified',
      message: `Cleanup verified for previously interrupted job: ${cleanup.detail}`,
    });
    return resolved;
  }

  /**
   * Records a user decision (grant/deny) on an approval request.
   * When denied, transitions the linked awaiting_approval job to `rejected`.
   */
  decideApproval(input: ApprovalDecisionInput, actor = 'local-user'): ApprovalRecord {
    const decided = this.approvals.decideApproval(input, actor);
    if (decided.status === 'denied' && decided.jobId) {
      const linkedJob = this.getJob(decided.jobId);
      if (linkedJob && linkedJob.state === 'awaiting_approval') {
        this.transitionJobState(linkedJob.id, 'rejected', {
          failureReason: decided.invalidationReason ?? 'Approval denied by user.',
          completedAt: new Date().toISOString(),
        });
        this.audit.record({
          eventType: 'job.rejected',
          actor,
          jobId: linkedJob.id,
          labId: linkedJob.labId,
          targetId: linkedJob.targetId,
          operation: linkedJob.operation,
          approvalId: decided.id,
          decision: 'deny',
          outcome: 'rejected',
          message: 'Job rejected following user denial of execution approval.',
        });
      }
    }
    return decided;
  }

  getJob(jobId: string): ExecutionJob | null {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM execution_jobs WHERE id = ?')
      .get(jobId) as JobRow | undefined;
    return row ? mapJobRow(row) : null;
  }

  listJobs(query?: JobsQuery): ExecutionJob[] {
    const db = this.database.getConnection();
    const limit = Math.min(Math.max(query?.limit ?? 50, 1), 100);
    if (query?.state) {
      const rows = db
        .prepare('SELECT * FROM execution_jobs WHERE state = ? ORDER BY created_at DESC LIMIT ?')
        .all(query.state, limit) as JobRow[];
      return rows.map(mapJobRow);
    }
    const rows = db
      .prepare('SELECT * FROM execution_jobs ORDER BY created_at DESC LIMIT ?')
      .all(limit) as JobRow[];
    return rows.map(mapJobRow);
  }

  getStatus(): ExecutionSystemStatus {
    const dbReady = this.database.isReady();
    const auditReady = this.audit.isAvailable();

    let activeJobsCount = 0;
    let cleanupRequiredCount = 0;
    if (dbReady) {
      const db = this.database.getConnection();
      const activeList = [...ACTIVE_JOB_STATES].map((s) => `'${s}'`).join(',');
      activeJobsCount = (
        db
          .prepare(`SELECT COUNT(*) AS count FROM execution_jobs WHERE state IN (${activeList})`)
          .get() as { count: number }
      ).count;
      cleanupRequiredCount = (
        db
          .prepare("SELECT COUNT(*) AS count FROM execution_jobs WHERE state = 'cleanup_required'")
          .get() as { count: number }
      ).count;
    }

    const providerState: ExecutionSystemStatus['executionProviderState'] =
      this.adapter.providerId === 'none-configured' ? 'none-configured' : 'available';

    const brokerState: ExecutionSystemStatus['brokerState'] = !dbReady
      ? 'unavailable'
      : !auditReady
        ? 'degraded'
        : 'ready';

    return {
      brokerState,
      defaultPolicy: 'default-deny',
      hostExecutionFallback: false,
      executionProviderState: providerState,
      executionProviderLabel: this.adapter.label,
      auditPersistenceState: auditReady ? 'ready' : 'unavailable',
      registeredLabsCount: dbReady ? this.identity.countLabs() : 0,
      registeredTargetsCount: dbReady ? this.identity.countTargets() : 0,
      pendingApprovalsCount: dbReady ? this.approvals.countPending() : 0,
      activeJobsCount,
      cleanupRequiredCount,
      auditEventCount: auditReady ? this.audit.count() : 0,
      maxConcurrentJobs: this.supervisor.maxConcurrentJobs,
      checkedAt: new Date().toISOString(),
    };
  }

  shutdown(): string[] {
    const cancelledIds = this.supervisor.cancelAllOnShutdown();
    if (cancelledIds.length > 0) {
      this.logger?.info(
        'broker',
        'shutdown-cancel',
        `Requested shutdown cancellation for ${cancelledIds.length} active job(s).`,
      );
    }
    return cancelledIds;
  }
}
