import { z } from 'zod';
import { RiskLevelSchema, TargetTypeSchema } from './execution';
import {
  ContainerHardeningSpecSchema,
  ProviderAvailabilityStateSchema,
  TargetResourceLimitsSchema,
  CapabilityEnforcementStateSchema,
} from './range';

/* -------------------------------------------------------------------------- */
/*  Advanced Environment Models (Phase 7)                                     */
/*                                                                            */
/*  Domain distinctions preserved:                                            */
/*  - Lab: Managed collection of resources (labs table, ExecutionBroker scope)*/
/*  - Target: Individual machine/service inside a lab                         */
/*  - Network Segment: Isolated internal communication segment                */
/*  - Environment: Coordinated multi-target configuration spanning 1..N       */
/*    isolated network segments, roles, attachments, and lifecycle tracking   */
/* -------------------------------------------------------------------------- */

export const ENVIRONMENT_HARD_CEILINGS = {
  maxEnvironments: 10,
  maxTargetsPerEnvironment: 6,
  maxNetworksPerEnvironment: 4,
  maxNetworksPerMultiHomedTarget: 2,
  maxTotalCpuCores: 3.0,
  maxTotalMemoryMb: 4096,
  maxTotalPids: 1536,
  maxCommRulesPerEnvironment: 16,
  modestHardwareWarnMemoryMb: 2048,
  modestHardwareWarnTargets: 4,
} as const;

export const EnvironmentStateSchema = z.enum([
  'planned',
  'provisioning',
  'partially-provisioned',
  'ready',
  'degraded',
  'stopping',
  'stopped',
  'failed',
  'cleanup-required',
  'recovery-required',
]);
export type EnvironmentState = z.infer<typeof EnvironmentStateSchema>;

export const EnvironmentTargetRoleSchema = z.enum([
  'web-server',
  'app-server',
  'database',
  'dns-server',
  'client',
  'attacker-workstation',
  'vulnerable-target',
  'monitoring',
  'gateway',
  'generic-linux',
]);
export type EnvironmentTargetRole = z.infer<typeof EnvironmentTargetRoleSchema>;

export const EnvironmentProviderKindSchema = z.enum(['docker', 'hyper-v', 'virtualbox']);
export type EnvironmentProviderKind = z.infer<typeof EnvironmentProviderKindSchema>;

export const NetworkSegmentPurposeSchema = z.enum([
  'dmz',
  'internal-app',
  'data-tier',
  'dns-services',
  'monitoring',
  'lab-workstation',
  'segmented-general',
]);
export type NetworkSegmentPurpose = z.infer<typeof NetworkSegmentPurposeSchema>;

export const CommRuleEnforcementModeSchema = z.enum([
  'docker-segment-isolation',
  'policy-only-unverified',
  'unavailable',
]);
export type CommRuleEnforcementMode = z.infer<typeof CommRuleEnforcementModeSchema>;

export const EnvironmentResourceLimitsSchema = z
  .object({
    maxTargets: z.number().int().min(1).max(ENVIRONMENT_HARD_CEILINGS.maxTargetsPerEnvironment),
    maxNetworks: z.number().int().min(1).max(ENVIRONMENT_HARD_CEILINGS.maxNetworksPerEnvironment),
    maxTotalCpuCores: z.number().min(0.25).max(ENVIRONMENT_HARD_CEILINGS.maxTotalCpuCores),
    maxTotalMemoryMb: z.number().int().min(128).max(ENVIRONMENT_HARD_CEILINGS.maxTotalMemoryMb),
    maxTotalPids: z.number().int().min(32).max(ENVIRONMENT_HARD_CEILINGS.maxTotalPids),
    operationTimeoutMs: z.number().int().min(2000).max(120_000),
  })
  .strict();
export type EnvironmentResourceLimits = z.infer<typeof EnvironmentResourceLimitsSchema>;

export const DEFAULT_ENVIRONMENT_LIMITS: EnvironmentResourceLimits = {
  maxTargets: 4,
  maxNetworks: 3,
  maxTotalCpuCores: 2.0,
  maxTotalMemoryMb: 2048,
  maxTotalPids: 512,
  operationTimeoutMs: 45_000,
};

export const EnvironmentResourceEstimateSchema = z
  .object({
    targetCount: z.number().int().nonnegative(),
    networkCount: z.number().int().nonnegative(),
    totalCpuCores: z.number().nonnegative(),
    totalMemoryMb: z.number().int().nonnegative(),
    totalPids: z.number().int().nonnegative(),
    withinCeilings: z.boolean(),
    warnings: z.array(z.string().max(300)).max(12),
  })
  .strict();
export type EnvironmentResourceEstimate = z.infer<typeof EnvironmentResourceEstimateSchema>;

/* -------------------------------------------------------------------------- */
/*  Networks, Roles, Attachments, and Communication Rules                     */
/* -------------------------------------------------------------------------- */

export const EnvironmentNetworkRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    environmentId: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    segmentKey: z.string().min(1).max(64),
    name: z.string().min(1).max(120),
    dockerNetworkName: z.string().min(1).max(128),
    providerNetworkId: z.string().max(128).nullable(),
    subnetCidr: z.string().min(7).max(64),
    gatewayIp: z.string().max(64).nullable(),
    purpose: NetworkSegmentPurposeSchema,
    isolationMode: z.literal('isolated-internal'),
    allowInternet: z.literal(false),
    allowHostNetwork: z.literal(false),
    allowCrossLab: z.literal(false),
    state: z.enum(['planned', 'active', 'missing', 'cleanup-required', 'removed', 'unknown']),
    enforcementStatus: CapabilityEnforcementStateSchema,
    ownershipVerified: z.boolean(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type EnvironmentNetworkRecord = z.infer<typeof EnvironmentNetworkRecordSchema>;

export const EnvironmentNetworkAttachmentSchema = z
  .object({
    id: z.string().min(1).max(128),
    environmentId: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    networkId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    ipAddress: z.string().min(7).max(64),
    isPrimary: z.boolean(),
    state: z.enum(['planned', 'attached', 'detached', 'mismatch', 'missing']),
    ownershipVerified: z.boolean(),
    attachedAt: z.string().min(1),
    detachedAt: z.string().nullable(),
  })
  .strict();
export type EnvironmentNetworkAttachment = z.infer<typeof EnvironmentNetworkAttachmentSchema>;

export const EnvironmentTargetSummarySchema = z
  .object({
    targetId: z.string().min(1).max(128),
    name: z.string().min(1).max(120),
    targetType: TargetTypeSchema,
    role: EnvironmentTargetRoleSchema,
    lifecycleState: z.string().min(1).max(64),
    providerRef: z.string().max(256).nullable(),
    identityRevision: z.number().int().min(1),
    imageReference: z.string().min(1).max(256),
    imagePresentLocally: z.boolean().nullable(),
    multiHomedAuthorized: z.boolean(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(16),
    resourceLimits: TargetResourceLimitsSchema,
    hardening: ContainerHardeningSpecSchema,
    healthStatus: z.enum(['healthy', 'unhealthy', 'starting', 'stopped', 'paused', 'missing', 'unknown']),
    attachedNetworkIds: z.array(z.string().min(1).max(128)),
    lastCheckedAt: z.string().nullable(),
  })
  .strict();
export type EnvironmentTargetSummary = z.infer<typeof EnvironmentTargetSummarySchema>;

export const EnvironmentCommRuleSchema = z
  .object({
    id: z.string().min(1).max(128),
    environmentId: z.string().min(1).max(128),
    fromNetworkId: z.string().min(1).max(128),
    toNetworkId: z.string().min(1).max(128),
    protocol: z.enum(['tcp', 'udp', 'icmp', 'any']),
    ports: z.array(z.number().int().min(1).max(65535)).max(16),
    direction: z.enum(['allow-intent', 'deny-segment']),
    enforcementMode: CommRuleEnforcementModeSchema,
    description: z.string().min(1).max(300),
    createdAt: z.string().min(1),
  })
  .strict();
export type EnvironmentCommRule = z.infer<typeof EnvironmentCommRuleSchema>;

export const EnvironmentRevisionSchema = z
  .object({
    id: z.string().min(1).max(128),
    environmentId: z.string().min(1).max(128),
    revision: z.number().int().min(1),
    changeKind: z.enum([
      'created',
      'network-added',
      'attachment-added',
      'attachment-removed',
      'rule-updated',
      'lifecycle-changed',
      'topology-verified',
    ]),
    summary: z.string().min(1).max(500),
    actor: z.string().min(1).max(128),
    createdAt: z.string().min(1),
  })
  .strict();
export type EnvironmentRevision = z.infer<typeof EnvironmentRevisionSchema>;

export const EnvironmentProvisioningRunSchema = z
  .object({
    id: z.string().min(1).max(128),
    environmentId: z.string().min(1).max(128),
    jobId: z.string().max(128).nullable(),
    action: z.enum([
      'provision',
      'start',
      'stop',
      'pause',
      'resume',
      'restart-target',
      'remove',
    ]),
    status: z.enum(['running', 'completed', 'partial', 'failed', 'rolled-back', 'cleanup-required']),
    totalSteps: z.number().int().nonnegative(),
    completedSteps: z.number().int().nonnegative(),
    failedStep: z.string().max(300).nullable(),
    rollbackStatus: z.enum(['not-needed', 'verified', 'failed', 'partial']),
    detail: z.string().max(1000).nullable(),
    startedAt: z.string().min(1),
    completedAt: z.string().nullable(),
  })
  .strict();
export type EnvironmentProvisioningRun = z.infer<typeof EnvironmentProvisioningRunSchema>;

/* -------------------------------------------------------------------------- */
/*  Topology View Model (grounded solely in validated/inspected state)        */
/* -------------------------------------------------------------------------- */

export const TopologyVerificationStatusSchema = z.enum([
  'verified',
  'unverified',
  'mismatch',
  'degraded',
  'unavailable',
]);
export type TopologyVerificationStatus = z.infer<typeof TopologyVerificationStatusSchema>;

export const TopologyReportSchema = z
  .object({
    environmentId: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    topologyRevision: z.number().int().min(1),
    verificationStatus: TopologyVerificationStatusSchema,
    networks: z.array(EnvironmentNetworkRecordSchema),
    targets: z.array(EnvironmentTargetSummarySchema),
    attachments: z.array(EnvironmentNetworkAttachmentSchema),
    commRules: z.array(EnvironmentCommRuleSchema),
    findings: z.array(z.string().max(400)).max(32),
    checkedAt: z.string().min(1),
    honestyNote: z.string().min(1).max(500),
  })
  .strict();
export type TopologyReport = z.infer<typeof TopologyReportSchema>;

/* -------------------------------------------------------------------------- */
/*  Environment Summary & Detail Views                                        */
/* -------------------------------------------------------------------------- */

export const EnvironmentSummarySchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    name: z.string().min(1).max(120),
    description: z.string().max(500),
    templateId: z.string().max(128).nullable(),
    templateVersion: z.string().max(32).nullable(),
    providerId: z.string().min(1).max(64),
    state: EnvironmentStateSchema,
    topologyRevision: z.number().int().min(1),
    configRevision: z.number().int().min(1),
    networkCount: z.number().int().nonnegative(),
    targetCount: z.number().int().nonnegative(),
    limits: EnvironmentResourceLimitsSchema,
    resourceEstimate: EnvironmentResourceEstimateSchema,
    verificationStatus: TopologyVerificationStatusSchema,
    lastError: z.string().max(500).nullable(),
    lastVerifiedAt: z.string().nullable(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type EnvironmentSummary = z.infer<typeof EnvironmentSummarySchema>;

export const EnvironmentDetailSchema = EnvironmentSummarySchema.extend({
  networks: z.array(EnvironmentNetworkRecordSchema),
  targets: z.array(EnvironmentTargetSummarySchema),
  attachments: z.array(EnvironmentNetworkAttachmentSchema),
  commRules: z.array(EnvironmentCommRuleSchema),
  revisions: z.array(EnvironmentRevisionSchema),
  provisioningRuns: z.array(EnvironmentProvisioningRunSchema),
  topologyFindings: z.array(z.string().max(400)),
}).strict();
export type EnvironmentDetail = z.infer<typeof EnvironmentDetailSchema>;

/* -------------------------------------------------------------------------- */
/*  Environment Templates (validated, non-executable, zero auto-pull)         */
/* -------------------------------------------------------------------------- */

export const TemplateNetworkDefSchema = z
  .object({
    segmentKey: z.string().min(2).max(48).regex(/^[a-z0-9-]+$/),
    displayName: z.string().min(2).max(80),
    subnetCidr: z.string().min(7).max(64),
    purpose: NetworkSegmentPurposeSchema,
    description: z.string().min(4).max(300),
  })
  .strict();
export type TemplateNetworkDef = z.infer<typeof TemplateNetworkDefSchema>;

export const TemplateTargetDefSchema = z
  .object({
    targetKey: z.string().min(2).max(48).regex(/^[a-z0-9-]+$/),
    displayName: z.string().min(2).max(80),
    targetType: TargetTypeSchema,
    role: EnvironmentTargetRoleSchema,
    imageReference: z.string().min(3).max(256),
    primarySegmentKey: z.string().min(2).max(48),
    primaryIp: z.string().min(7).max(64),
    secondarySegmentKey: z.string().min(2).max(48).optional(),
    secondaryIp: z.string().min(7).max(64).optional(),
    multiHomedAuthorized: z.boolean().optional(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(16),
    resourceLimits: TargetResourceLimitsSchema,
    readOnlyRootFs: z.boolean(),
  })
  .strict();
export type TemplateTargetDef = z.infer<typeof TemplateTargetDefSchema>;

export const TemplateCommRuleDefSchema = z
  .object({
    fromSegmentKey: z.string().min(2).max(48),
    toSegmentKey: z.string().min(2).max(48),
    protocol: z.enum(['tcp', 'udp', 'icmp', 'any']),
    ports: z.array(z.number().int().min(1).max(65535)).max(16),
    direction: z.enum(['allow-intent', 'deny-segment']),
    description: z.string().min(4).max(300),
  })
  .strict();
export type TemplateCommRuleDef = z.infer<typeof TemplateCommRuleDefSchema>;

export const EnvironmentTemplateSchema = z
  .object({
    id: z.string().min(3).max(128).regex(/^[a-z0-9-]+$/),
    version: z.string().min(5).max(32),
    name: z.string().min(3).max(120),
    description: z.string().min(10).max(600),
    category: z.enum(['web', 'enterprise', 'dns', 'defensive', 'authentication']),
    providerKind: z.literal('docker'),
    networks: z.array(TemplateNetworkDefSchema).min(1).max(ENVIRONMENT_HARD_CEILINGS.maxNetworksPerEnvironment),
    targets: z.array(TemplateTargetDefSchema).min(1).max(ENVIRONMENT_HARD_CEILINGS.maxTargetsPerEnvironment),
    commRules: z.array(TemplateCommRuleDefSchema).max(ENVIRONMENT_HARD_CEILINGS.maxCommRulesPerEnvironment),
    limits: EnvironmentResourceLimitsSchema,
    isolationNotes: z.string().min(10).max(500),
    contentSha256: z.string().length(64),
  })
  .strict();
export type EnvironmentTemplate = z.infer<typeof EnvironmentTemplateSchema>;

export const TemplateReadinessItemSchema = z
  .object({
    targetKey: z.string().min(1).max(64),
    imageReference: z.string().min(1).max(256),
    presentLocally: z.boolean().nullable(),
    detail: z.string().max(300),
  })
  .strict();
export type TemplateReadinessItem = z.infer<typeof TemplateReadinessItemSchema>;

export const TemplateReadinessReportSchema = z
  .object({
    templateId: z.string().min(1).max(128),
    providerAvailability: ProviderAvailabilityStateSchema,
    readyToProvision: z.boolean(),
    resourceEstimate: EnvironmentResourceEstimateSchema,
    missingImages: z.array(z.string().max(256)),
    imageChecks: z.array(TemplateReadinessItemSchema),
    blockers: z.array(z.string().max(400)),
    checkedAt: z.string().min(1),
  })
  .strict();
export type TemplateReadinessReport = z.infer<typeof TemplateReadinessReportSchema>;

/* -------------------------------------------------------------------------- */
/*  Optional Virtual Machine Provider Contracts (Hyper-V & VirtualBox)        */
/* -------------------------------------------------------------------------- */

export const VmProviderCapabilitiesSchema = z
  .object({
    providerDetection: CapabilityEnforcementStateSchema,
    versionInspection: CapabilityEnforcementStateSchema,
    vmListing: CapabilityEnforcementStateSchema,
    networkInspection: CapabilityEnforcementStateSchema,
    lifecycleControl: CapabilityEnforcementStateSchema,
    ownershipVerification: CapabilityEnforcementStateSchema,
    nestedVirtualization: CapabilityEnforcementStateSchema,
    autoInstall: z.literal(false),
    autoDownloadImages: z.literal(false),
  })
  .strict();
export type VmProviderCapabilities = z.infer<typeof VmProviderCapabilitiesSchema>;

export const VmProviderStatusSchema = z
  .object({
    providerId: z.string().min(1).max(64),
    providerKind: EnvironmentProviderKindSchema,
    displayName: z.string().min(1).max(120),
    optional: z.boolean(),
    availability: ProviderAvailabilityStateSchema,
    version: z.string().max(120).nullable(),
    platformSupported: z.boolean(),
    capabilities: VmProviderCapabilitiesSchema,
    registeredVmCount: z.number().int().nonnegative(),
    message: z.string().min(1).max(500),
    guidance: z.string().max(500).nullable(),
    checkedAt: z.string().min(1),
  })
  .strict();
export type VmProviderStatus = z.infer<typeof VmProviderStatusSchema>;

export const VmResourceSummarySchema = z
  .object({
    id: z.string().min(1).max(128),
    providerId: z.string().min(1).max(64),
    vmId: z.string().min(1).max(256),
    vmName: z.string().min(1).max(200),
    state: z.string().min(1).max(64),
    ownershipVerified: z.boolean(),
    networkMode: z.string().max(128).nullable(),
    isolated: z.boolean(),
    memoryMb: z.number().int().nonnegative().nullable(),
    cpuCount: z.number().int().nonnegative().nullable(),
    lastInspectedAt: z.string().min(1),
  })
  .strict();
export type VmResourceSummary = z.infer<typeof VmResourceSummarySchema>;

/* -------------------------------------------------------------------------- */
/*  Mutation & Query Input Schemas (strict Zod validation at IPC boundary)    */
/* -------------------------------------------------------------------------- */

export const EnvironmentIdInputSchema = z
  .object({
    environmentId: z.string().min(1).max(128),
  })
  .strict();
export type EnvironmentIdInput = z.infer<typeof EnvironmentIdInputSchema>;

export const TemplateIdInputSchema = z
  .object({
    templateId: z.string().min(1).max(128),
  })
  .strict();
export type TemplateIdInput = z.infer<typeof TemplateIdInputSchema>;

export const CreateEnvironmentNetworkInputSchema = z
  .object({
    segmentKey: z.string().min(2).max(48).regex(/^[a-z0-9-]+$/),
    name: z.string().min(2).max(120),
    subnetCidr: z.string().min(7).max(64),
    purpose: NetworkSegmentPurposeSchema,
  })
  .strict();
export type CreateEnvironmentNetworkInput = z.infer<typeof CreateEnvironmentNetworkInputSchema>;

export const CreateEnvironmentTargetInputSchema = z
  .object({
    name: z.string().min(2).max(100),
    targetType: TargetTypeSchema,
    role: EnvironmentTargetRoleSchema,
    imageReference: z.string().min(3).max(256),
    primarySegmentKey: z.string().min(2).max(48),
    primaryIp: z.string().min(7).max(64),
    secondarySegmentKey: z.string().min(2).max(48).optional(),
    secondaryIp: z.string().min(7).max(64).optional(),
    multiHomedAuthorized: z.boolean().optional(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(16).optional(),
    resourceLimits: TargetResourceLimitsSchema.optional(),
    hardening: ContainerHardeningSpecSchema.optional(),
  })
  .strict();
export type CreateEnvironmentTargetInput = z.infer<typeof CreateEnvironmentTargetInputSchema>;

export const CreateEnvironmentInputSchema = z
  .object({
    name: z.string().min(2).max(120),
    description: z.string().max(500).optional(),
    networks: z.array(CreateEnvironmentNetworkInputSchema).min(1).max(ENVIRONMENT_HARD_CEILINGS.maxNetworksPerEnvironment),
    targets: z.array(CreateEnvironmentTargetInputSchema).min(1).max(ENVIRONMENT_HARD_CEILINGS.maxTargetsPerEnvironment),
    commRules: z.array(TemplateCommRuleDefSchema).max(ENVIRONMENT_HARD_CEILINGS.maxCommRulesPerEnvironment).optional(),
    limits: EnvironmentResourceLimitsSchema.optional(),
  })
  .strict();
export type CreateEnvironmentInput = z.infer<typeof CreateEnvironmentInputSchema>;

export const CreateEnvironmentFromTemplateInputSchema = z
  .object({
    templateId: z.string().min(3).max(128),
    name: z.string().min(2).max(120).optional(),
    description: z.string().max(500).optional(),
  })
  .strict();
export type CreateEnvironmentFromTemplateInput = z.infer<typeof CreateEnvironmentFromTemplateInputSchema>;

export const AddEnvironmentNetworkInputSchema = z
  .object({
    environmentId: z.string().min(1).max(128),
    segmentKey: z.string().min(2).max(48).regex(/^[a-z0-9-]+$/),
    name: z.string().min(2).max(120),
    subnetCidr: z.string().min(7).max(64),
    purpose: NetworkSegmentPurposeSchema,
  })
  .strict();
export type AddEnvironmentNetworkInput = z.infer<typeof AddEnvironmentNetworkInputSchema>;

export const AttachTargetNetworkInputSchema = z
  .object({
    environmentId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    networkId: z.string().min(1).max(128),
    ipAddress: z.string().min(7).max(64),
    authorizeMultiHoming: z.boolean().optional(),
  })
  .strict();
export type AttachTargetNetworkInput = z.infer<typeof AttachTargetNetworkInputSchema>;

export const DetachTargetNetworkInputSchema = z
  .object({
    environmentId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    networkId: z.string().min(1).max(128),
  })
  .strict();
export type DetachTargetNetworkInput = z.infer<typeof DetachTargetNetworkInputSchema>;

export const EnvironmentLifecycleActionSchema = z.enum([
  'provision',
  'start',
  'stop',
  'pause',
  'resume',
  'restart-target',
  'remove',
]);
export type EnvironmentLifecycleAction = z.infer<typeof EnvironmentLifecycleActionSchema>;

export const RequestEnvironmentActionInputSchema = z
  .object({
    environmentId: z.string().min(1).max(128),
    action: EnvironmentLifecycleActionSchema,
    targetId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type RequestEnvironmentActionInput = z.infer<typeof RequestEnvironmentActionInputSchema>;

export const EnvironmentActionTicketSchema = z
  .object({
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    environmentId: z.string().min(1).max(128),
    environmentName: z.string().min(1).max(120),
    action: EnvironmentLifecycleActionSchema,
    targetId: z.string().max(128).nullable(),
    topologyRevision: z.number().int().min(1),
    riskLevel: RiskLevelSchema,
    expectedEffect: z.string().min(1).max(500),
    resourceSummary: z.string().min(1).max(500),
    expiresAt: z.string().min(1),
  })
  .strict();
export type EnvironmentActionTicket = z.infer<typeof EnvironmentActionTicketSchema>;

export const ConfirmEnvironmentActionInputSchema = z
  .object({
    environmentId: z.string().min(1).max(128),
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type ConfirmEnvironmentActionInput = z.infer<typeof ConfirmEnvironmentActionInputSchema>;

export const EnvironmentActionOutcomeSchema = z
  .object({
    environment: EnvironmentSummarySchema.nullable(),
    jobId: z.string().min(1).max(128),
    jobState: z.string().min(1).max(64),
    action: EnvironmentLifecycleActionSchema,
    decision: z.enum(['granted', 'denied']),
    message: z.string().min(1).max(500),
  })
  .strict();
export type EnvironmentActionOutcome = z.infer<typeof EnvironmentActionOutcomeSchema>;

export const ALLOWED_ENVIRONMENT_TRANSITIONS: Readonly<
  Record<EnvironmentState, readonly EnvironmentState[]>
> = {
  planned: ['provisioning', 'failed', 'cleanup-required'],
  provisioning: ['ready', 'stopped', 'partially-provisioned', 'failed', 'cleanup-required', 'recovery-required'],
  'partially-provisioned': ['provisioning', 'ready', 'degraded', 'stopping', 'stopped', 'failed', 'cleanup-required', 'recovery-required'],
  ready: ['ready', 'degraded', 'stopping', 'stopped', 'failed', 'cleanup-required', 'recovery-required'],
  degraded: ['ready', 'stopping', 'stopped', 'failed', 'cleanup-required', 'recovery-required'],
  stopping: ['stopped', 'degraded', 'failed', 'cleanup-required', 'recovery-required'],
  stopped: ['provisioning', 'ready', 'degraded', 'failed', 'cleanup-required'],
  failed: ['provisioning', 'stopping', 'stopped', 'cleanup-required', 'recovery-required'],
  'cleanup-required': ['stopped', 'failed', 'recovery-required'],
  'recovery-required': ['degraded', 'stopped', 'failed', 'cleanup-required', 'ready'],
};

export function canTransitionEnvironment(from: EnvironmentState, to: EnvironmentState): boolean {
  return ALLOWED_ENVIRONMENT_TRANSITIONS[from].includes(to);
}
