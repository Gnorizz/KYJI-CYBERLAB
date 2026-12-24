import { z } from 'zod';
import { OperationCategorySchema, RiskLevelSchema } from './execution';

/* -------------------------------------------------------------------------- */
/*  Operational Tool Registry Contracts (Phase 5)                             */
/* -------------------------------------------------------------------------- */

export const ToolIdSchema = z.enum([
  'network-discovery',
  'service-enumeration',
  'http-inspection',
  'dns-inspection',
  'web-security-check',
]);
export type ToolId = z.infer<typeof ToolIdSchema>;

export const ToolCategorySchema = z.enum([
  'discovery',
  'enumeration',
  'http',
  'dns',
  'web-security',
]);
export type ToolCategory = z.infer<typeof ToolCategorySchema>;

export const ToolAvailabilityStateSchema = z.enum([
  'available',
  'unknown',
  'dependency-missing',
  'provider-unsupported',
  'lab-stopped',
  'target-stopped',
  'policy-blocked',
  'isolation-unverified',
  'target-capability-missing',
  'unavailable',
]);
export type ToolAvailabilityState = z.infer<typeof ToolAvailabilityStateSchema>;

export const ProbeOutcomeSchema = z.enum([
  'icmp-response-received',
  'no-icmp-response',
  'probe-timed-out',
  'probe-dependency-missing',
  'probe-execution-failed',
]);
export type ProbeOutcome = z.infer<typeof ProbeOutcomeSchema>;

export const TlsStatusSchema = z.enum([
  'not-applicable-http',
  'protocol-identified',
  'unavailable',
  'negotiation-failed',
  'inconclusive',
]);
export type TlsStatus = z.infer<typeof TlsStatusSchema>;

export const FindingConfidenceSchema = z.enum([
  'confirmed',
  'potential',
  'inconclusive',
  'unavailable',
]);
export type FindingConfidence = z.infer<typeof FindingConfidenceSchema>;

export const OperationStatusSchema = z.enum([
  'ready',
  'queued',
  'running',
  'completed',
  'failed',
  'cancelled',
  'timed-out',
  'blocked',
  'unavailable',
  'inconclusive',
]);
export type OperationStatus = z.infer<typeof OperationStatusSchema>;

export const OperationEvidenceTrustClassSchema = z.enum([
  'tool-observation',
  'provider-fact',
  'user-submission',
]);
export type OperationEvidenceTrustClass = z.infer<typeof OperationEvidenceTrustClassSchema>;

/* -------------------------------------------------------------------------- */
/*  Typed Input Parameter Schemas for the Five Bounded Operational Tools      */
/* -------------------------------------------------------------------------- */

export const NetworkDiscoveryParamsSchema = z
  .object({
    subnetCidr: z.string().min(7).max(64).optional(),
    maxHosts: z.number().int().min(1).max(32).default(16),
    probeTimeoutMs: z.number().int().min(200).max(5000).default(1000),
  })
  .strict();
export type NetworkDiscoveryParams = z.infer<typeof NetworkDiscoveryParamsSchema>;

export const ServiceEnumerationParamsSchema = z
  .object({
    ports: z.array(z.number().int().min(1).max(65535)).min(1).max(16),
    connectTimeoutMs: z.number().int().min(200).max(5000).default(1200),
    grabBanner: z.boolean().default(true),
  })
  .strict();
export type ServiceEnumerationParams = z.infer<typeof ServiceEnumerationParamsSchema>;

export const HttpInspectionParamsSchema = z
  .object({
    port: z.number().int().min(1).max(65535).default(80),
    scheme: z.enum(['http', 'https']).default('http'),
    path: z
      .string()
      .min(1)
      .max(256)
      .regex(/^\/[^\r\n\0]*$/, 'HTTP path must start with "/" and contain no control characters.')
      .default('/'),
    method: z.enum(['GET', 'HEAD']).default('HEAD'),
    followRedirects: z.boolean().default(false),
    maxResponseBytes: z.number().int().min(512).max(32_768).default(8192),
  })
  .strict();
export type HttpInspectionParams = z.infer<typeof HttpInspectionParamsSchema>;

export const DnsInspectionParamsSchema = z
  .object({
    queryName: z
      .string()
      .min(1)
      .max(253)
      .regex(
        /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,251}[a-zA-Z0-9]$/,
        'DNS query name must be a valid hostname without spaces or wildcards.',
      ),
    recordType: z.enum(['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS']).default('A'),
    resolverPort: z.number().int().min(1).max(65535).default(53),
  })
  .strict();
export type DnsInspectionParams = z.infer<typeof DnsInspectionParamsSchema>;

export const WebSecurityCheckParamsSchema = z
  .object({
    port: z.number().int().min(1).max(65535).default(80),
    scheme: z.enum(['http', 'https']).default('http'),
    path: z
      .string()
      .min(1)
      .max(256)
      .regex(/^\/[^\r\n\0]*$/, 'Path must start with "/" and contain no control characters.')
      .default('/'),
    checkHeaders: z.boolean().default(true),
    checkCookies: z.boolean().default(true),
    checkTlsMetadata: z.boolean().default(true),
  })
  .strict();
export type WebSecurityCheckParams = z.infer<typeof WebSecurityCheckParamsSchema>;

export const ToolParametersByIdSchema = z.discriminatedUnion('toolId', [
  z.object({ toolId: z.literal('network-discovery'), params: NetworkDiscoveryParamsSchema }).strict(),
  z.object({ toolId: z.literal('service-enumeration'), params: ServiceEnumerationParamsSchema }).strict(),
  z.object({ toolId: z.literal('http-inspection'), params: HttpInspectionParamsSchema }).strict(),
  z.object({ toolId: z.literal('dns-inspection'), params: DnsInspectionParamsSchema }).strict(),
  z.object({ toolId: z.literal('web-security-check'), params: WebSecurityCheckParamsSchema }).strict(),
]);
export type ToolParametersById = z.infer<typeof ToolParametersByIdSchema>;

/* -------------------------------------------------------------------------- */
/*  Public Tool Definition & Capability Report                                */
/* -------------------------------------------------------------------------- */

export const ToolDefinitionPublicSchema = z
  .object({
    id: ToolIdSchema,
    displayName: z.string().min(1).max(120),
    category: ToolCategorySchema,
    operationCategory: OperationCategorySchema,
    description: z.string().min(1).max(500),
    targetTypes: z.array(z.string().min(1).max(64)).min(1),
    requiredPermissions: z.array(z.string().min(1).max(64)),
    requiredCapabilities: z.array(z.string().min(1).max(64)),
    requiresApproval: z.boolean(),
    supportsCancellation: z.boolean(),
    defaultRiskLevel: RiskLevelSchema,
    maxTimeoutMs: z.number().int().positive(),
    maxOutputBytes: z.number().int().positive(),
    requiredRuntimeTools: z.array(z.string().min(1).max(64)).optional(),
    binaryRequirementMode: z.enum(['all', 'any']).optional(),
    safetyNotes: z.array(z.string().min(1).max(240)),
  })
  .strict();
export type ToolDefinitionPublic = z.infer<typeof ToolDefinitionPublicSchema>;

export const ToolCapabilityReportSchema = z
  .object({
    toolId: ToolIdSchema,
    availability: ToolAvailabilityStateSchema,
    reason: z.string().min(1).max(500),
    missingDependency: z.string().max(120).nullable(),
    manualGuidance: z.string().max(500).nullable(),
    checkedAt: z.string().min(1),
    labId: z.string().nullable(),
    targetId: z.string().nullable(),
  })
  .strict();
export type ToolCapabilityReport = z.infer<typeof ToolCapabilityReportSchema>;

export const CheckCapabilitiesInputSchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    targetId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type CheckCapabilitiesInput = z.infer<typeof CheckCapabilitiesInputSchema>;

/* -------------------------------------------------------------------------- */
/*  Structured Result Schemas per Operational Tool                            */
/* -------------------------------------------------------------------------- */

export const DiscoveredHostEntrySchema = z
  .object({
    ipAddress: z.string().min(1).max(64),
    hostname: z.string().max(253).nullable(),
    reachable: z.boolean(),
    probeOutcome: ProbeOutcomeSchema,
    latencyMs: z.number().nonnegative().nullable(),
    method: z.string().min(1).max(64),
  })
  .strict();

export const ObservedServiceEntrySchema = z
  .object({
    ipAddress: z.string().min(1).max(64),
    port: z.number().int().min(1).max(65535),
    protocol: z.enum(['tcp', 'udp']),
    state: z.enum(['open', 'closed', 'filtered', 'unknown']),
    serviceName: z.string().max(64).nullable(),
    banner: z.string().max(512).nullable(),
  })
  .strict();

export const HttpHeaderEntrySchema = z
  .object({
    name: z.string().min(1).max(128),
    value: z.string().max(1024),
  })
  .strict();

export const WebSecurityFindingSchema = z
  .object({
    id: z.string().min(1).max(64),
    title: z.string().min(1).max(160),
    severity: z.enum(['info', 'low', 'medium', 'high']),
    confidence: FindingConfidenceSchema,
    evidence: z.string().min(1).max(500),
    remediation: z.string().min(1).max(400),
  })
  .strict();
export type WebSecurityFinding = z.infer<typeof WebSecurityFindingSchema>;

export const DnsAnswerEntrySchema = z
  .object({
    name: z.string().min(1).max(253),
    type: z.string().min(1).max(16),
    value: z.string().min(1).max(512),
    ttl: z.number().int().nonnegative().nullable(),
  })
  .strict();

export const StructuredToolResultSchema = z.discriminatedUnion('kind', [
  z
    .object({
      kind: z.literal('network-discovery'),
      subnetCidr: z.string().min(1).max(64),
      hostsProbed: z.number().int().nonnegative(),
      hosts: z.array(DiscoveredHostEntrySchema),
      summary: z.string().max(500),
    })
    .strict(),
  z
    .object({
      kind: z.literal('service-enumeration'),
      targetIp: z.string().min(1).max(64),
      portsChecked: z.number().int().nonnegative(),
      services: z.array(ObservedServiceEntrySchema),
      summary: z.string().max(500),
    })
    .strict(),
  z
    .object({
      kind: z.literal('http-inspection'),
      url: z.string().min(1).max(512),
      method: z.enum(['GET', 'HEAD']),
      statusCode: z.number().int().nullable(),
      statusText: z.string().max(120).nullable(),
      tlsStatus: TlsStatusSchema,
      tlsProtocol: z.string().max(64).nullable(),
      headers: z.array(HttpHeaderEntrySchema),
      securityHeadersPresent: z.array(z.string()),
      securityHeadersMissing: z.array(z.string()),
      redirectTarget: z.string().max(512).nullable(),
      redirectBlockedOutOfScope: z.boolean(),
      bodySnippet: z.string().max(4096).nullable(),
      responseBytes: z.number().int().nonnegative(),
      summary: z.string().max(500),
    })
    .strict(),
  z
    .object({
      kind: z.literal('dns-inspection'),
      resolver: z.string().min(1).max(128),
      queryName: z.string().min(1).max(253),
      recordType: z.string().min(1).max(16),
      status: z.enum(['resolved', 'nxdomain', 'no-answer', 'timeout', 'unavailable', 'error']),
      answers: z.array(DnsAnswerEntrySchema),
      summary: z.string().max(500),
    })
    .strict(),
  z
    .object({
      kind: z.literal('web-security-check'),
      url: z.string().min(1).max(512),
      scheme: z.enum(['http', 'https']),
      tlsAvailable: z.boolean().nullable(),
      tlsStatus: TlsStatusSchema,
      tlsProtocol: z.string().max(64).nullable(),
      findings: z.array(WebSecurityFindingSchema),
      summary: z.string().max(500),
    })
    .strict(),
]);
export type StructuredToolResult = z.infer<typeof StructuredToolResultSchema>;

/* -------------------------------------------------------------------------- */
/*  Persisted Operational Runs, Evidence, Discoveries                         */
/* -------------------------------------------------------------------------- */

export const OperationalRunSummarySchema = z
  .object({
    id: z.string().min(1),
    jobId: z.string().nullable(),
    approvalId: z.string().nullable(),
    labId: z.string().min(1),
    targetId: z.string().min(1),
    toolId: ToolIdSchema,
    operationCategory: OperationCategorySchema,
    status: OperationStatusSchema,
    confidence: FindingConfidenceSchema,
    executionTruth: z.enum(['not-executed', 'real', 'simulated']),
    topologyRevision: z.number().int().min(1),
    targetIdentityRevision: z.number().int().min(1),
    outputTruncated: z.boolean(),
    summary: z.string().nullable(),
    errorMessage: z.string().nullable(),
    evidenceCount: z.number().int().nonnegative(),
    startedAt: z.string().nullable(),
    completedAt: z.string().nullable(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type OperationalRunSummary = z.infer<typeof OperationalRunSummarySchema>;

export const OperationEvidenceRecordSchema = z
  .object({
    id: z.string().min(1),
    runId: z.string().min(1),
    labId: z.string().min(1),
    targetId: z.string().min(1),
    toolId: ToolIdSchema,
    evidenceType: z.enum([
      'network-discovery-result',
      'service-enumeration-result',
      'http-inspection-result',
      'dns-inspection-result',
      'web-security-result',
      'raw-output-excerpt',
    ]),
    trustClass: OperationEvidenceTrustClassSchema,
    confidence: FindingConfidenceSchema,
    contentHash: z.string().length(64),
    sizeBytes: z.number().int().nonnegative(),
    truncated: z.boolean(),
    redacted: z.boolean(),
    summary: z.string().min(1).max(400),
    payloadJson: z.string(),
    createdAt: z.string().min(1),
  })
  .strict();
export type OperationEvidenceRecord = z.infer<typeof OperationEvidenceRecordSchema>;

export const OperationalRunDetailSchema = OperationalRunSummarySchema.extend({
  parametersJson: z.string(),
  structuredResult: StructuredToolResultSchema.nullable(),
  rawOutput: z.string(),
  evidence: z.array(OperationEvidenceRecordSchema),
}).strict();
export type OperationalRunDetail = z.infer<typeof OperationalRunDetailSchema>;

export const DiscoveredHostRecordSchema = z
  .object({
    id: z.string().min(1),
    labId: z.string().min(1),
    runId: z.string().min(1),
    ipAddress: z.string().min(1),
    hostname: z.string().nullable(),
    reachable: z.boolean(),
    probeOutcome: ProbeOutcomeSchema,
    latencyMs: z.number().nonnegative().nullable(),
    method: z.string().min(1),
    observedAt: z.string().min(1),
  })
  .strict();
export type DiscoveredHostRecord = z.infer<typeof DiscoveredHostRecordSchema>;

export const ObservedServiceRecordSchema = z
  .object({
    id: z.string().min(1),
    labId: z.string().min(1),
    targetId: z.string().nullable(),
    runId: z.string().min(1),
    ipAddress: z.string().min(1),
    port: z.number().int().min(1).max(65535),
    protocol: z.enum(['tcp', 'udp']),
    state: z.enum(['open', 'closed', 'filtered', 'unknown']),
    serviceName: z.string().nullable(),
    banner: z.string().nullable(),
    observedAt: z.string().min(1),
  })
  .strict();
export type ObservedServiceRecord = z.infer<typeof ObservedServiceRecordSchema>;

export const LabDiscoveriesReportSchema = z
  .object({
    labId: z.string().nullable(),
    hosts: z.array(DiscoveredHostRecordSchema),
    services: z.array(ObservedServiceRecordSchema),
    note: z.string().max(400),
  })
  .strict();
export type LabDiscoveriesReport = z.infer<typeof LabDiscoveriesReportSchema>;

/* -------------------------------------------------------------------------- */
/*  Approval-Gated Operational Request / Confirmation Schemas                 */
/* -------------------------------------------------------------------------- */

export const RequestOperationInputSchema = z
  .object({
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    toolId: ToolIdSchema,
    params: z.record(z.string(), z.unknown()),
  })
  .strict();
export type RequestOperationInput = z.infer<typeof RequestOperationInputSchema>;

export const OperationApprovalTicketSchema = z
  .object({
    runId: z.string().min(1),
    jobId: z.string().min(1),
    approvalId: z.string().min(1),
    labId: z.string().min(1),
    labName: z.string().min(1),
    targetId: z.string().min(1),
    targetName: z.string().min(1),
    toolId: ToolIdSchema,
    toolDisplayName: z.string().min(1),
    topologyRevision: z.number().int().min(1),
    targetIdentityRevision: z.number().int().min(1),
    riskLevel: RiskLevelSchema,
    expectedEffect: z.string().min(1).max(500),
    scopeSummary: z.string().min(1).max(500),
    expiresAt: z.string().min(1),
  })
  .strict();
export type OperationApprovalTicket = z.infer<typeof OperationApprovalTicketSchema>;

export const ConfirmOperationInputSchema = z
  .object({
    runId: z.string().min(1).max(128),
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type ConfirmOperationInput = z.infer<typeof ConfirmOperationInputSchema>;

export const CancelOperationInputSchema = z
  .object({
    runId: z.string().min(1).max(128),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type CancelOperationInput = z.infer<typeof CancelOperationInputSchema>;

export const OperationIdInputSchema = z
  .object({
    runId: z.string().min(1).max(128),
  })
  .strict();
export type OperationIdInput = z.infer<typeof OperationIdInputSchema>;

export const OperationsQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    toolId: ToolIdSchema.optional(),
    status: OperationStatusSchema.optional(),
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type OperationsQuery = z.infer<typeof OperationsQuerySchema>;

export const OperationEvidenceQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    runId: z.string().min(1).max(128).optional(),
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type OperationEvidenceQuery = z.infer<typeof OperationEvidenceQuerySchema>;

export const DiscoveriesQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type DiscoveriesQuery = z.infer<typeof DiscoveriesQuerySchema>;

/* -------------------------------------------------------------------------- */
/*  Isolated Lab Diagnostic Session Contracts (Non-Host, Container-Bound)     */
/* -------------------------------------------------------------------------- */

export const LabSessionStateSchema = z.enum([
  'active',
  'closed',
  'expired',
  'invalidated',
  'unavailable',
]);
export type LabSessionState = z.infer<typeof LabSessionStateSchema>;

export const LabSessionEventSchema = z
  .object({
    id: z.string().min(1),
    sessionId: z.string().min(1),
    eventKind: z.enum(['opened', 'command', 'output', 'rejected', 'closed', 'invalidated']),
    commandText: z.string().max(256).nullable(),
    outputText: z.string().max(8192).nullable(),
    exitCode: z.number().int().nullable(),
    truncated: z.boolean(),
    createdAt: z.string().min(1),
  })
  .strict();
export type LabSessionEvent = z.infer<typeof LabSessionEventSchema>;

export const LabSessionSummarySchema = z
  .object({
    id: z.string().min(1),
    labId: z.string().min(1),
    targetId: z.string().min(1),
    targetName: z.string().min(1),
    containerRef: z.string().min(1),
    providerId: z.string().min(1),
    state: LabSessionStateSchema,
    topologyRevision: z.number().int().min(1),
    outputBytesUsed: z.number().int().nonnegative(),
    maxOutputBytes: z.number().int().positive(),
    expiresAt: z.string().min(1),
    closeReason: z.string().max(300).nullable(),
    createdAt: z.string().min(1),
    closedAt: z.string().nullable(),
    allowedCommands: z.array(z.string()),
  })
  .strict();
export type LabSessionSummary = z.infer<typeof LabSessionSummarySchema>;

export const RequestSessionOpenInputSchema = z
  .object({
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
  })
  .strict();
export type RequestSessionOpenInput = z.infer<typeof RequestSessionOpenInputSchema>;

export const SessionOpenApprovalTicketSchema = z
  .object({
    jobId: z.string().min(1),
    approvalId: z.string().min(1),
    labId: z.string().min(1),
    labName: z.string().min(1),
    targetId: z.string().min(1),
    targetName: z.string().min(1),
    topologyRevision: z.number().int().min(1),
    targetIdentityRevision: z.number().int().min(1),
    riskLevel: RiskLevelSchema,
    expectedEffect: z.string().min(1).max(500),
    scopeSummary: z.string().min(1).max(500),
    expiresAt: z.string().min(1),
  })
  .strict();
export type SessionOpenApprovalTicket = z.infer<typeof SessionOpenApprovalTicketSchema>;

export const ConfirmSessionOpenInputSchema = z
  .object({
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type ConfirmSessionOpenInput = z.infer<typeof ConfirmSessionOpenInputSchema>;

export const ConfirmSessionOpenResultSchema = z
  .object({
    decision: z.enum(['granted', 'denied']),
    session: LabSessionSummarySchema.nullable(),
    message: z.string().min(1).max(400),
  })
  .strict();
export type ConfirmSessionOpenResult = z.infer<typeof ConfirmSessionOpenResultSchema>;

export const RequestSessionCommandInputSchema = z
  .object({
    sessionId: z.string().min(1).max(128),
    command: z.string().min(1).max(200),
  })
  .strict();
export type RequestSessionCommandInput = z.infer<typeof RequestSessionCommandInputSchema>;

export const SessionCommandApprovalTicketSchema = z
  .object({
    sessionId: z.string().min(1),
    command: z.string().min(1).max(200),
    jobId: z.string().min(1),
    approvalId: z.string().min(1),
    labId: z.string().min(1),
    targetId: z.string().min(1),
    targetName: z.string().min(1),
    topologyRevision: z.number().int().min(1),
    targetIdentityRevision: z.number().int().min(1),
    riskLevel: RiskLevelSchema,
    expectedEffect: z.string().min(1).max(500),
    scopeSummary: z.string().min(1).max(500),
    expiresAt: z.string().min(1),
  })
  .strict();
export type SessionCommandApprovalTicket = z.infer<typeof SessionCommandApprovalTicketSchema>;

export const RequestSessionCommandResultSchema = z
  .object({
    status: z.enum(['awaiting_approval', 'rejected']),
    session: LabSessionSummarySchema,
    ticket: SessionCommandApprovalTicketSchema.nullable(),
    event: LabSessionEventSchema.nullable(),
  })
  .strict();
export type RequestSessionCommandResult = z.infer<typeof RequestSessionCommandResultSchema>;

export const ConfirmSessionCommandInputSchema = z
  .object({
    sessionId: z.string().min(1).max(128),
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type ConfirmSessionCommandInput = z.infer<typeof ConfirmSessionCommandInputSchema>;

export const ConfirmSessionCommandResultSchema = z
  .object({
    decision: z.enum(['granted', 'denied']),
    session: LabSessionSummarySchema,
    event: LabSessionEventSchema.nullable(),
  })
  .strict();
export type ConfirmSessionCommandResult = z.infer<typeof ConfirmSessionCommandResultSchema>;

export const CloseLabSessionInputSchema = z
  .object({
    sessionId: z.string().min(1).max(128),
    reason: z.string().min(1).max(240).optional(),
  })
  .strict();
export type CloseLabSessionInput = z.infer<typeof CloseLabSessionInputSchema>;

export const ListLabSessionsQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    includeClosed: z.boolean().optional(),
  })
  .strict();
export type ListLabSessionsQuery = z.infer<typeof ListLabSessionsQuerySchema>;
