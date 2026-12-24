import { z } from 'zod';
import {
  LabLifecycleStateSchema,
  RiskLevelSchema,
  TargetTypeSchema,
  type LabLifecycleState,
} from './execution';

/* -------------------------------------------------------------------------- */
/*  Provider Abstraction Contracts                                            */
/* -------------------------------------------------------------------------- */

export const ProviderAvailabilityStateSchema = z.enum([
  'available',
  'unavailable',
  'stopped',
  'inaccessible',
  'unsupported',
  'unknown',
]);
export type ProviderAvailabilityState = z.infer<typeof ProviderAvailabilityStateSchema>;

export const CapabilityEnforcementStateSchema = z.enum([
  'enforced',
  'supported-not-configured',
  'unsupported',
  'unknown',
]);
export type CapabilityEnforcementState = z.infer<typeof CapabilityEnforcementStateSchema>;

export const ProviderCapabilitiesSchema = z
  .object({
    internalIsolatedNetworks: CapabilityEnforcementStateSchema,
    cpuLimits: CapabilityEnforcementStateSchema,
    memoryLimits: CapabilityEnforcementStateSchema,
    pidLimits: CapabilityEnforcementStateSchema,
    storageQuotas: CapabilityEnforcementStateSchema,
    readOnlyRootFs: CapabilityEnforcementStateSchema,
    capDropAll: CapabilityEnforcementStateSchema,
    noNewPrivileges: CapabilityEnforcementStateSchema,
    rootlessMode: CapabilityEnforcementStateSchema,
    containerStats: CapabilityEnforcementStateSchema,
  })
  .strict();
export type ProviderCapabilities = z.infer<typeof ProviderCapabilitiesSchema>;

export const ProviderStatusSchema = z
  .object({
    providerId: z.string().min(1).max(64),
    providerKind: z.enum(['docker', 'hyper-v', 'virtualbox']),
    displayName: z.string().min(1).max(120),
    availability: ProviderAvailabilityStateSchema,
    daemonRunning: z.boolean(),
    version: z.string().min(1).max(120).nullable(),
    apiVersion: z.string().min(1).max(64).nullable(),
    capabilities: ProviderCapabilitiesSchema,
    message: z.string().min(1).max(500),
    guidance: z.string().max(500).nullable(),
    checkedAt: z.string().min(1),
    isStale: z.boolean(),
  })
  .strict();
export type ProviderStatus = z.infer<typeof ProviderStatusSchema>;

/* -------------------------------------------------------------------------- */
/*  Controlled Image & Hardening Models                                       */
/* -------------------------------------------------------------------------- */

export const ImageTrustClassSchema = z.enum([
  'trusted-local',
  'pinned-registry',
  'unverified',
]);
export type ImageTrustClass = z.infer<typeof ImageTrustClassSchema>;

export const ImagePullPolicySchema = z.enum([
  'never-pull',
]);
export type ImagePullPolicy = z.infer<typeof ImagePullPolicySchema>;

export const LabImageRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    reference: z.string().min(1).max(256),
    source: z.string().min(1).max(256),
    digest: z.string().max(128).nullable(),
    versionTag: z.string().min(1).max(128),
    trustClass: ImageTrustClassSchema,
    purpose: z.string().min(1).max(300),
    pullPolicy: ImagePullPolicySchema,
    presentLocally: z.boolean().nullable(),
    lastCheckedAt: z.string().nullable(),
  })
  .strict();
export type LabImageRecord = z.infer<typeof LabImageRecordSchema>;

export const MountPolicyInputSchema = z
  .object({
    sourcePath: z.string().min(1).max(512),
    targetPath: z.string().min(1).max(256),
    readOnly: z.boolean(),
  })
  .strict();
export type MountPolicyInput = z.infer<typeof MountPolicyInputSchema>;

export const ContainerHardeningSpecSchema = z
  .object({
    privileged: z.literal(false),
    readOnlyRootFs: z.boolean(),
    capDropAll: z.literal(true),
    noNewPrivileges: z.literal(true),
    nonRootUser: z.string().min(1).max(64).nullable(),
    tmpfsPaths: z.array(z.string().min(1).max(128)).max(4),
    mounts: z.array(MountPolicyInputSchema).max(4),
  })
  .strict();
export type ContainerHardeningSpec = z.infer<typeof ContainerHardeningSpecSchema>;

export const DEFAULT_CONTAINER_HARDENING: ContainerHardeningSpec = {
  privileged: false,
  readOnlyRootFs: true,
  capDropAll: true,
  noNewPrivileges: true,
  nonRootUser: null,
  tmpfsPaths: ['/tmp'],
  mounts: [],
};

/* -------------------------------------------------------------------------- */
/*  Lab Network Isolation Policy                                              */
/* -------------------------------------------------------------------------- */

export const NetworkIsolationModeSchema = z.enum([
  'isolated-internal',
]);
export type NetworkIsolationMode = z.infer<typeof NetworkIsolationModeSchema>;

export const PublishedPortSpecSchema = z
  .object({
    containerPort: z.number().int().min(1).max(65535),
    hostPort: z.number().int().min(1024).max(65535),
    hostIp: z.string().min(1).max(64),
    protocol: z.enum(['tcp', 'udp']),
    justification: z.string().min(1).max(200),
  })
  .strict();
export type PublishedPortSpec = z.infer<typeof PublishedPortSpecSchema>;

export const LabNetworkRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    name: z.string().min(1).max(128),
    providerNetworkId: z.string().max(128).nullable(),
    subnetCidr: z.string().min(7).max(64),
    gatewayIp: z.string().max(64).nullable(),
    isolationMode: NetworkIsolationModeSchema,
    allowInternet: z.boolean(),
    allowHostNetwork: z.literal(false),
    allowCrossLab: z.literal(false),
    publishedPorts: z.array(PublishedPortSpecSchema).max(8),
    state: z.enum(['planned', 'active', 'missing', 'cleanup_required', 'removed', 'unknown']),
    enforcementStatus: CapabilityEnforcementStateSchema,
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type LabNetworkRecord = z.infer<typeof LabNetworkRecordSchema>;

/* -------------------------------------------------------------------------- */
/*  Resource Limits (Conservative defaults for modest dual-core laptops)      */
/* -------------------------------------------------------------------------- */

export const TargetResourceLimitsSchema = z
  .object({
    cpuCores: z.number().min(0.1).max(2.0),
    memoryMb: z.number().int().min(64).max(2048),
    pidsLimit: z.number().int().min(16).max(512),
    storageMb: z.number().int().min(64).max(4096).nullable(),
    operationTimeoutMs: z.number().int().min(1000).max(120_000),
  })
  .strict();
export type TargetResourceLimits = z.infer<typeof TargetResourceLimitsSchema>;

export const LabResourceLimitsSchema = z
  .object({
    maxContainers: z.number().int().min(1).max(4),
    maxTotalCpuCores: z.number().min(0.25).max(2.0),
    maxTotalMemoryMb: z.number().int().min(128).max(4096),
    maxTotalPids: z.number().int().min(32).max(1024),
    operationTimeoutMs: z.number().int().min(1000).max(120_000),
  })
  .strict();
export type LabResourceLimits = z.infer<typeof LabResourceLimitsSchema>;

export const DEFAULT_TARGET_RESOURCE_LIMITS: TargetResourceLimits = {
  cpuCores: 0.5,
  memoryMb: 256,
  pidsLimit: 64,
  storageMb: null,
  operationTimeoutMs: 30_000,
};

export const DEFAULT_LAB_RESOURCE_LIMITS: LabResourceLimits = {
  maxContainers: 2,
  maxTotalCpuCores: 1.0,
  maxTotalMemoryMb: 512,
  maxTotalPids: 128,
  operationTimeoutMs: 30_000,
};

export const RESOURCE_HARD_CEILINGS = {
  maxContainersPerLab: 4,
  maxCpuCoresPerTarget: 2.0,
  maxTotalCpuCoresPerLab: 2.0,
  maxMemoryMbPerTarget: 2048,
  maxTotalMemoryMbPerLab: 4096,
  maxPidsPerTarget: 512,
  maxTotalPidsPerLab: 1024,
  maxOperationTimeoutMs: 120_000,
} as const;

export const ResourceEnforcementReportSchema = z
  .object({
    cpu: CapabilityEnforcementStateSchema,
    memory: CapabilityEnforcementStateSchema,
    pids: CapabilityEnforcementStateSchema,
    storage: CapabilityEnforcementStateSchema,
  })
  .strict();
export type ResourceEnforcementReport = z.infer<typeof ResourceEnforcementReportSchema>;

/* -------------------------------------------------------------------------- */
/*  Ownership Metadata                                                        */
/* -------------------------------------------------------------------------- */

export const KYJI_OWNERSHIP_LABELS = {
  managed: 'kyji.cyberlab.managed',
  app: 'kyji.cyberlab.app',
  labId: 'kyji.cyberlab.lab-id',
  targetId: 'kyji.cyberlab.target-id',
  resourceType: 'kyji.cyberlab.resource-type',
  configRevision: 'kyji.cyberlab.config-revision',
  createdAt: 'kyji.cyberlab.created-at',
} as const;

export const KYJI_APP_LABEL_VALUE = 'kyji-cyberlab' as const;

export const ManagedResourceTypeSchema = z.enum(['network', 'container', 'volume']);
export type ManagedResourceType = z.infer<typeof ManagedResourceTypeSchema>;

export const ManagedResourceRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    targetId: z.string().max(128).nullable(),
    providerId: z.string().min(1).max(64),
    providerResourceId: z.string().min(1).max(256),
    resourceType: ManagedResourceTypeSchema,
    resourceName: z.string().min(1).max(256),
    configRevision: z.number().int().min(1),
    ownershipVerified: z.boolean(),
    providerState: z.string().min(1).max(64),
    cleanupStatus: z.enum(['active', 'pending', 'verified', 'failed', 'unknown']),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type ManagedResourceRecord = z.infer<typeof ManagedResourceRecordSchema>;

/* -------------------------------------------------------------------------- */
/*  Health & Reconciliation                                                   */
/* -------------------------------------------------------------------------- */

export const TargetHealthMetricsSchema = z
  .object({
    targetId: z.string().min(1).max(128),
    providerState: z.string().min(1).max(64),
    healthStatus: z.enum(['healthy', 'unhealthy', 'starting', 'stopped', 'missing', 'unknown']),
    cpuPercent: z.number().min(0).nullable(),
    memoryUsageMb: z.number().min(0).nullable(),
    memoryLimitMb: z.number().min(0).nullable(),
    pidsCurrent: z.number().int().min(0).nullable(),
    inspectedAt: z.string().min(1),
    isStale: z.boolean(),
    warnings: z.array(z.string().max(300)).max(8),
  })
  .strict();
export type TargetHealthMetrics = z.infer<typeof TargetHealthMetricsSchema>;

export const ReconciliationIssueKindSchema = z.enum([
  'orphan-managed-resource',
  'missing-provider-resource',
  'state-mismatch',
  'interrupted-operation',
  'ownership-unverified',
  'cleanup-failed',
]);
export type ReconciliationIssueKind = z.infer<typeof ReconciliationIssueKindSchema>;

export const ReconciliationIssueSchema = z
  .object({
    id: z.string().min(1).max(128),
    kind: ReconciliationIssueKindSchema,
    severity: z.enum(['info', 'warning', 'error']),
    labId: z.string().max(128).nullable(),
    resourceId: z.string().max(256).nullable(),
    resourceType: ManagedResourceTypeSchema.nullable(),
    resourceName: z.string().max(256).nullable(),
    ownershipVerified: z.boolean(),
    summary: z.string().min(1).max(500),
    recommendedAction: z.string().min(1).max(300),
    detectedAt: z.string().min(1),
    resolvedAt: z.string().nullable(),
  })
  .strict();
export type ReconciliationIssue = z.infer<typeof ReconciliationIssueSchema>;

/* -------------------------------------------------------------------------- */
/*  Lab Configuration & Views                                                 */
/* -------------------------------------------------------------------------- */

export const VerificationStatusSchema = z.enum([
  'verified',
  'stale',
  'mismatch',
  'unknown',
  'unverified',
]);
export type VerificationStatus = z.infer<typeof VerificationStatusSchema>;

export const LabCleanupStatusSchema = z.enum([
  'not-needed',
  'pending',
  'verified',
  'failed',
]);
export type LabCleanupStatus = z.infer<typeof LabCleanupStatusSchema>;

export const ManagedTargetInputSchema = z
  .object({
    name: z.string().min(2).max(100),
    targetType: TargetTypeSchema,
    imageReference: z.string().min(1).max(256),
    imagePurpose: z.string().min(2).max(300).optional(),
    ipAddress: z.string().min(7).max(64),
    hostname: z.string().min(2).max(253).optional(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(16).optional(),
    resourceLimits: TargetResourceLimitsSchema.optional(),
    hardening: ContainerHardeningSpecSchema.optional(),
  })
  .strict();
export type ManagedTargetInput = z.infer<typeof ManagedTargetInputSchema>;

export const CreateManagedLabInputSchema = z
  .object({
    name: z.string().min(2).max(120),
    description: z.string().max(500).optional(),
    providerId: z.literal('docker').optional(),
    subnetCidr: z.string().min(7).max(64),
    labLimits: LabResourceLimitsSchema.optional(),
    targets: z.array(ManagedTargetInputSchema).min(1).max(4),
    allowInternet: z.boolean().optional(),
    hostNetwork: z.boolean().optional(),
    publishedPorts: z.array(PublishedPortSpecSchema).max(8).optional(),
  })
  .strict();
export type CreateManagedLabInput = z.infer<typeof CreateManagedLabInputSchema>;

export const ManagedLabSummarySchema = z
  .object({
    id: z.string().min(1).max(128),
    name: z.string().min(1).max(120),
    description: z.string(),
    providerId: z.string().min(1).max(64),
    owner: z.string().min(1).max(128),
    configRevision: z.number().int().min(1),
    topologyRevision: z.number().int().min(1),
    lifecycleState: LabLifecycleStateSchema,
    requestedState: z.string().max(64).nullable(),
    providerState: z.string().min(1).max(64),
    lastKnownState: z.string().min(1).max(64),
    verificationStatus: VerificationStatusSchema,
    cleanupStatus: LabCleanupStatusSchema,
    cleanupDetail: z.string().nullable(),
    lastError: z.string().nullable(),
    lastInspectedAt: z.string().nullable(),
    network: LabNetworkRecordSchema.nullable(),
    labLimits: LabResourceLimitsSchema,
    resourceEnforcement: ResourceEnforcementReportSchema,
    targetCount: z.number().int().nonnegative(),
    openIssueCount: z.number().int().nonnegative(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type ManagedLabSummary = z.infer<typeof ManagedLabSummarySchema>;

export const ManagedTargetDetailSchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    name: z.string().min(1).max(200),
    targetType: TargetTypeSchema,
    lifecycleState: z.string().min(1).max(64),
    ipAddress: z.string().nullable(),
    hostname: z.string().nullable(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)),
    identityRevision: z.number().int().min(1),
    providerRef: z.string().nullable(),
    image: LabImageRecordSchema.nullable(),
    resourceLimits: TargetResourceLimitsSchema,
    hardening: ContainerHardeningSpecSchema,
    health: TargetHealthMetricsSchema.nullable(),
  })
  .strict();
export type ManagedTargetDetail = z.infer<typeof ManagedTargetDetailSchema>;

export const ManagedLabDetailSchema = ManagedLabSummarySchema.extend({
  targets: z.array(ManagedTargetDetailSchema),
  resources: z.array(ManagedResourceRecordSchema),
  issues: z.array(ReconciliationIssueSchema),
}).strict();
export type ManagedLabDetail = z.infer<typeof ManagedLabDetailSchema>;

/* -------------------------------------------------------------------------- */
/*  Approval-Gated Lifecycle Action Contracts                                 */
/* -------------------------------------------------------------------------- */

export const LabLifecycleActionSchema = z.enum([
  'provision',
  'start',
  'stop',
  'restart',
  'remove',
]);
export type LabLifecycleAction = z.infer<typeof LabLifecycleActionSchema>;

export const RequestLabActionInputSchema = z
  .object({
    labId: z.string().min(1).max(128),
    action: LabLifecycleActionSchema,
  })
  .strict();
export type RequestLabActionInput = z.infer<typeof RequestLabActionInputSchema>;

export const LabActionApprovalTicketSchema = z
  .object({
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    labName: z.string().min(1).max(120),
    action: LabLifecycleActionSchema,
    configRevision: z.number().int().min(1),
    topologyRevision: z.number().int().min(1),
    riskLevel: RiskLevelSchema,
    expectedEffect: z.string().min(1).max(500),
    resourceSummary: z.string().min(1).max(500),
    expiresAt: z.string().min(1),
  })
  .strict();
export type LabActionApprovalTicket = z.infer<typeof LabActionApprovalTicketSchema>;

export const ConfirmLabActionInputSchema = z
  .object({
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type ConfirmLabActionInput = z.infer<typeof ConfirmLabActionInputSchema>;

export const LabActionOutcomeSchema = z
  .object({
    lab: ManagedLabSummarySchema.nullable(),
    jobId: z.string().min(1).max(128),
    jobState: z.string().min(1).max(64),
    action: LabLifecycleActionSchema,
    decision: z.enum(['granted', 'denied']),
    message: z.string().min(1).max(500),
  })
  .strict();
export type LabActionOutcome = z.infer<typeof LabActionOutcomeSchema>;

export const LabIdInputSchema = z
  .object({
    labId: z.string().min(1).max(128),
  })
  .strict();
export type LabIdInput = z.infer<typeof LabIdInputSchema>;

export const RemoveOrphanInputSchema = z
  .object({
    issueId: z.string().min(1).max(128),
    confirmOwnership: z.literal(true),
  })
  .strict();
export type RemoveOrphanInput = z.infer<typeof RemoveOrphanInputSchema>;

export const ReconciliationReportSchema = z
  .object({
    providerAvailability: ProviderAvailabilityStateSchema,
    inspectedLabs: z.number().int().nonnegative(),
    inspectedResources: z.number().int().nonnegative(),
    issuesFound: z.number().int().nonnegative(),
    issues: z.array(ReconciliationIssueSchema),
    checkedAt: z.string().min(1),
    message: z.string().min(1).max(500),
  })
  .strict();
export type ReconciliationReport = z.infer<typeof ReconciliationReportSchema>;

/* -------------------------------------------------------------------------- */
/*  Explicit Lab Lifecycle State Machine                                      */
/* -------------------------------------------------------------------------- */

export const ALLOWED_LAB_TRANSITIONS: Readonly<
  Record<LabLifecycleState, readonly LabLifecycleState[]>
> = {
  draft: ['provisioning', 'error', 'destroyed'],
  provisioning: ['ready', 'running', 'error'],
  ready: ['running', 'stopping', 'stopped', 'resetting', 'error', 'destroyed'],
  running: ['stopping', 'stopped', 'resetting', 'error'],
  stopping: ['stopped', 'error'],
  stopped: ['provisioning', 'running', 'resetting', 'error', 'destroyed'],
  resetting: ['ready', 'stopped', 'error'],
  error: ['provisioning', 'stopping', 'stopped', 'resetting', 'destroyed'],
  destroyed: [],
};

export function canTransitionLab(from: LabLifecycleState, to: LabLifecycleState): boolean {
  return ALLOWED_LAB_TRANSITIONS[from].includes(to);
}
