import { z } from 'zod';

/* -------------------------------------------------------------------------- */
/*  Lab & Target Identity Models                                              */
/* -------------------------------------------------------------------------- */

export const LabLifecycleStateSchema = z.enum([
  'draft',
  'provisioning',
  'ready',
  'running',
  'stopping',
  'stopped',
  'resetting',
  'error',
  'destroyed',
]);
export type LabLifecycleState = z.infer<typeof LabLifecycleStateSchema>;

export const TargetLifecycleStateSchema = z.enum([
  'registered',
  'starting',
  'ready',
  'stopped',
  'unreachable',
  'error',
  'removed',
]);
export type TargetLifecycleState = z.infer<typeof TargetLifecycleStateSchema>;

export const TargetTypeSchema = z.enum([
  'linux-host',
  'windows-host',
  'web-app',
  'database',
  'network-service',
  'log-source',
  'container',
  'vm',
]);
export type TargetType = z.infer<typeof TargetTypeSchema>;

export const OperationCategorySchema = z.enum([
  'inspect',
  'health-check',
  'network-discovery',
  'enumeration',
  'web-assessment',
  'defensive-query',
  'evidence-read',
  'lab-lifecycle',
]);
export type OperationCategory = z.infer<typeof OperationCategorySchema>;

export const RiskLevelSchema = z.enum(['low', 'medium', 'high', 'critical']);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;

export const LabIdentitySchema = z
  .object({
    id: z.string().min(1).max(128),
    name: z.string().min(1).max(200),
    providerId: z.string().min(1).max(64),
    lifecycleState: LabLifecycleStateSchema,
    topologyRevision: z.number().int().min(1),
    owner: z.string().min(1).max(128),
    provenance: z.enum(['user-created', 'mission-template', 'system-test']),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type LabIdentity = z.infer<typeof LabIdentitySchema>;

export const TargetIdentitySchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    name: z.string().min(1).max(200),
    targetType: TargetTypeSchema,
    providerRef: z.string().min(1).max(256).nullable(),
    lifecycleState: TargetLifecycleStateSchema,
    ipAddress: z.string().min(1).max(64).nullable(),
    hostname: z.string().min(1).max(253).nullable(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(256),
    identityRevision: z.number().int().min(1),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type TargetIdentity = z.infer<typeof TargetIdentitySchema>;

/* -------------------------------------------------------------------------- */
/*  Scope & Security Policy Models                                            */
/* -------------------------------------------------------------------------- */

export const LabScopePolicySchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    allowedTargetIds: z.array(z.string().min(1).max(128)).max(256),
    allowedOperations: z.array(OperationCategorySchema).max(32),
    allowedCidrs: z.array(z.string().min(1).max(64)).max(64),
    allowedHostnames: z.array(z.string().min(1).max(253)).max(128),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(256),
    allowPublicTargets: z.boolean(),
    status: z.enum(['active', 'revoked', 'expired']),
    policyRevision: z.number().int().min(1),
    expiresAt: z.string().nullable(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type LabScopePolicy = z.infer<typeof LabScopePolicySchema>;

export const PolicyReasonCodeSchema = z.enum([
  'ALLOW_SCOPED',
  'DENY_LAB_NOT_FOUND',
  'DENY_LAB_INACTIVE',
  'DENY_TARGET_NOT_FOUND',
  'DENY_TARGET_LAB_MISMATCH',
  'DENY_TARGET_INACTIVE',
  'DENY_EMPTY_SCOPE',
  'DENY_POLICY_REVOKED',
  'DENY_POLICY_EXPIRED',
  'DENY_TARGET_NOT_IN_ALLOWLIST',
  'DENY_OPERATION_NOT_ALLOWLISTED',
  'DENY_WILDCARD_PROHIBITED',
  'DENY_PUBLIC_TARGET_PROHIBITED',
  'DENY_INVALID_NETWORK_RANGE',
  'DENY_NETWORK_OUT_OF_SCOPE',
  'DENY_HOSTNAME_OUT_OF_SCOPE',
  'DENY_PORT_OUT_OF_SCOPE',
  'DENY_STALE_TOPOLOGY_REVISION',
  'DENY_STALE_TARGET_REVISION',
  'DENY_PROVIDER_UNAVAILABLE',
  'DENY_ISOLATION_UNVERIFIED',
  'DENY_RESOURCE_LIMIT_EXCEEDED',
]);
export type PolicyReasonCode = z.infer<typeof PolicyReasonCodeSchema>;

export const PolicyDecisionSchema = z
  .object({
    allowed: z.boolean(),
    reasonCode: PolicyReasonCodeSchema,
    explanation: z.string().min(1).max(500),
    labId: z.string().nullable(),
    targetId: z.string().nullable(),
    scopeId: z.string().nullable(),
    policyRevision: z.number().int().nullable(),
    evaluatedAt: z.string().min(1),
  })
  .strict();
export type PolicyDecision = z.infer<typeof PolicyDecisionSchema>;

/* -------------------------------------------------------------------------- */
/*  Resource Limits & Timeout Policy                                          */
/* -------------------------------------------------------------------------- */

export const ResourcePolicySchema = z
  .object({
    timeoutMs: z.number().int().min(100).max(60 * 60 * 1000),
    maxOutputBytes: z.number().int().min(1024).max(10 * 1024 * 1024),
    maxEvents: z.number().int().min(10).max(5000),
    maxCpuCores: z.number().positive().max(16).optional(),
    maxMemoryMb: z.number().int().min(16).max(16384).optional(),
    maxPids: z.number().int().min(1).max(4096).optional(),
    enforcementBoundary: z.enum(['broker-policy-only', 'provider-and-broker']),
  })
  .strict();
export type ResourcePolicy = z.infer<typeof ResourcePolicySchema>;

export const DEFAULT_RESOURCE_POLICY: ResourcePolicy = {
  timeoutMs: 30_000,
  maxOutputBytes: 256 * 1024,
  maxEvents: 500,
  enforcementBoundary: 'broker-policy-only',
};

/* -------------------------------------------------------------------------- */
/*  Approvals                                                                 */
/* -------------------------------------------------------------------------- */

export const ApprovalStatusSchema = z.enum([
  'pending',
  'granted',
  'denied',
  'expired',
  'revoked',
  'consumed',
]);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const ApprovalSummarySchema = z
  .object({
    labName: z.string().min(1),
    targetName: z.string().min(1),
    operation: OperationCategorySchema,
    parameterSummary: z.string().min(1).max(1000),
    scopeSummary: z.string().min(1).max(500),
    expectedEffect: z.string().min(1).max(500),
    riskLevel: RiskLevelSchema,
    timeoutMs: z.number().int().positive(),
    resourceSummary: z.string().min(1).max(500),
    reversible: z.enum(['yes', 'no', 'unknown']),
  })
  .strict();
export type ApprovalSummary = z.infer<typeof ApprovalSummarySchema>;

export const ApprovalRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    jobId: z.string().min(1).max(128).nullable(),
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    topologyRevision: z.number().int().min(1),
    targetIdentityRevision: z.number().int().min(1),
    operation: OperationCategorySchema,
    requestDigest: z.string().length(64),
    status: ApprovalStatusSchema,
    summary: ApprovalSummarySchema,
    createdAt: z.string().min(1),
    expiresAt: z.string().min(1),
    decidedAt: z.string().nullable(),
    consumedAt: z.string().nullable(),
    invalidationReason: z.string().nullable(),
    updatedAt: z.string().min(1),
  })
  .strict();
export type ApprovalRecord = z.infer<typeof ApprovalRecordSchema>;

export const ApprovalDecisionInputSchema = z
  .object({
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type ApprovalDecisionInput = z.infer<typeof ApprovalDecisionInputSchema>;

/* -------------------------------------------------------------------------- */
/*  Execution Jobs                                                            */
/* -------------------------------------------------------------------------- */

export const JobStateSchema = z.enum([
  'proposed',
  'awaiting_approval',
  'rejected',
  'authorised',
  'queued',
  'running',
  'cancelling',
  'cancelled',
  'timed_out',
  'completed',
  'failed',
  'cleanup_required',
]);
export type JobState = z.infer<typeof JobStateSchema>;

export const ExecutionTruthSchema = z.enum(['not-executed', 'real', 'simulated']);
export type ExecutionTruth = z.infer<typeof ExecutionTruthSchema>;

export const ExecutionJobSchema = z
  .object({
    id: z.string().min(1).max(128),
    idempotencyKey: z.string().min(1).max(128).nullable(),
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    topologyRevision: z.number().int().min(1),
    targetIdentityRevision: z.number().int().min(1),
    operation: OperationCategorySchema,
    requestDigest: z.string().length(64),
    parametersJson: z.string(),
    initiatedBy: z.enum(['user', 'system', 'ai-proposal']),
    state: JobStateSchema,
    executionTruth: ExecutionTruthSchema,
    providerId: z.string().min(1).max(64).nullable(),
    approvalId: z.string().min(1).max(128).nullable(),
    policyReasonCode: PolicyReasonCodeSchema.nullable(),
    policyExplanation: z.string().nullable(),
    resourcePolicy: ResourcePolicySchema,
    failureReason: z.string().nullable(),
    cleanupStatus: z.enum(['not-needed', 'pending', 'verified', 'failed']),
    cleanupDetail: z.string().nullable(),
    exitCode: z.number().int().nullable(),
    outputTruncated: z.boolean(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
    startedAt: z.string().nullable(),
    completedAt: z.string().nullable(),
  })
  .strict();
export type ExecutionJob = z.infer<typeof ExecutionJobSchema>;

export const CancelJobInputSchema = z
  .object({
    jobId: z.string().min(1).max(128),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type CancelJobInput = z.infer<typeof CancelJobInputSchema>;

/* -------------------------------------------------------------------------- */
/*  Persistent Local Security Audit Events                                    */
/* -------------------------------------------------------------------------- */

export const AuditEventTypeSchema = z.enum([
  'job.proposed',
  'permission.evaluated',
  'scope.allowed',
  'scope.denied',
  'approval.requested',
  'approval.granted',
  'approval.denied',
  'approval.expired',
  'approval.revoked',
  'approval.consumed',
  'job.authorised',
  'job.queued',
  'job.started',
  'job.completed',
  'job.cancelled',
  'job.timed_out',
  'job.failed',
  'job.rejected',
  'provider.readiness_failed',
  'isolation.verification_failed',
  'supervision.cleanup_failed',
  'recovery.reconciled',
  'identity.topology_changed',
  'scope.policy_updated',
  'range.provider_checked',
  'range.lab_created',
  'range.lab_provisioned',
  'range.lab_started',
  'range.lab_stopped',
  'range.lab_restarted',
  'range.lab_removed',
  'range.reconciled',
  'range.orphan_removed',
  'mission.started',
  'mission.environment_prepared',
  'mission.objective_unlocked',
  'mission.challenge_submitted',
  'mission.validation_completed',
  'mission.hint_revealed',
  'mission.evidence_recorded',
  'mission.score_calculated',
  'mission.completed',
  'mission.failed',
  'mission.cancelled',
  'mission.reset',
  'mission.recovery_required',
  'tool.requested',
  'tool.started',
  'tool.completed',
  'tool.failed',
  'tool.cancelled',
  'tool.timed_out',
  'tool.blocked',
  'tool.evidence_created',
  'session.opened',
  'session.command_submitted',
  'session.closed',
  'session.invalidated',
  'defensive.collection_requested',
  'defensive.collection_completed',
  'defensive.collection_failed',
  'defensive.fixture_loaded',
  'defensive.detection_run',
  'defensive.rule_updated',
  'defensive.alert_created',
  'defensive.alert_transitioned',
  'defensive.investigation_created',
  'defensive.investigation_updated',
  'defensive.finding_added',
  'defensive.response_requested',
  'defensive.response_executed',
  'defensive.response_failed',
  'defensive.response_blocked',
  'env.created',
  'env.template_instantiated',
  'env.network_created',
  'env.attachment_changed',
  'env.topology_verified',
  'env.provisioned',
  'env.started',
  'env.stopped',
  'env.paused',
  'env.resumed',
  'env.target_restarted',
  'env.removed',
  'env.reconciled',
  'env.provider_checked',
  'forensic.case_created',
  'forensic.acquisition_requested',
  'forensic.acquisition_completed',
  'forensic.acquisition_failed',
  'forensic.evidence_preserved',
  'forensic.evidence_imported',
  'forensic.integrity_verified',
  'forensic.integrity_mismatch',
  'forensic.analysis_completed',
  'forensic.pcap_parsed',
  'forensic.ioc_created',
  'forensic.ioc_correlated',
  'forensic.timeline_built',
  'forensic.finding_recorded',
  'forensic.report_generated',
  'forensic.report_exported',
  'ai.provider_configured',
  'ai.provider_checked',
  'ai.credential_updated',
  'ai.request_started',
  'ai.request_completed',
  'ai.request_cancelled',
  'ai.request_failed',
  'ai.proposal_created',
  'ai.proposal_submitted',
  'ai.proposal_rejected',
  'ai.report_draft_generated',
  'ai.scenario_draft_generated',
  'academy.course_enrolled',
  'academy.lesson_completed',
  'academy.assessment_submitted',
  'academy.course_completed',
  'academy.achievement_earned',
  'authoring.draft_saved',
  'authoring.draft_validated',
  'authoring.draft_reviewed',
  'authoring.version_published',
  'authoring.version_archived',
]);
export type AuditEventType = z.infer<typeof AuditEventTypeSchema>;

export const AuditEventSchema = z
  .object({
    id: z.string().min(1),
    timestamp: z.string().min(1),
    eventType: AuditEventTypeSchema,
    actor: z.string().min(1).max(128),
    jobId: z.string().nullable(),
    labId: z.string().nullable(),
    targetId: z.string().nullable(),
    operation: OperationCategorySchema.nullable(),
    decision: z.enum(['allow', 'deny', 'info', 'error']).nullable(),
    reasonCode: z.string().nullable(),
    approvalId: z.string().nullable(),
    providerId: z.string().nullable(),
    outcome: z.string().min(1).max(64),
    errorCode: z.string().nullable(),
    message: z.string().min(1).max(1000),
    metadata: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();
export type AuditEvent = z.infer<typeof AuditEventSchema>;

export const AuditQuerySchema = z
  .object({
    eventType: AuditEventTypeSchema.optional(),
    labId: z.string().min(1).max(128).optional(),
    jobId: z.string().min(1).max(128).optional(),
    limit: z.number().int().min(1).max(200).optional(),
  })
  .strict();
export type AuditQuery = z.infer<typeof AuditQuerySchema>;

export const ApprovalsQuerySchema = z
  .object({
    status: ApprovalStatusSchema.optional(),
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type ApprovalsQuery = z.infer<typeof ApprovalsQuerySchema>;

export const JobsQuerySchema = z
  .object({
    state: JobStateSchema.optional(),
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type JobsQuery = z.infer<typeof JobsQuerySchema>;

/* -------------------------------------------------------------------------- */
/*  Broker Status Summary (honest, real counts from SQLite)                   */
/* -------------------------------------------------------------------------- */

export const ExecutionSystemStatusSchema = z
  .object({
    brokerState: z.enum(['ready', 'degraded', 'unavailable']),
    defaultPolicy: z.literal('default-deny'),
    hostExecutionFallback: z.literal(false),
    executionProviderState: z.enum(['none-configured', 'available', 'unavailable']),
    executionProviderLabel: z.string().min(1),
    auditPersistenceState: z.enum(['ready', 'unavailable']),
    registeredLabsCount: z.number().int().nonnegative(),
    registeredTargetsCount: z.number().int().nonnegative(),
    pendingApprovalsCount: z.number().int().nonnegative(),
    activeJobsCount: z.number().int().nonnegative(),
    cleanupRequiredCount: z.number().int().nonnegative(),
    auditEventCount: z.number().int().nonnegative(),
    maxConcurrentJobs: z.number().int().positive(),
    checkedAt: z.string().min(1),
  })
  .strict();
export type ExecutionSystemStatus = z.infer<typeof ExecutionSystemStatusSchema>;
