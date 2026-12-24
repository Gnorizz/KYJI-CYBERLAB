import { z } from 'zod';
import { ExecutionTruthSchema, RiskLevelSchema } from './execution';

/* -------------------------------------------------------------------------- */
/*  Telemetry Sources & Capability Discovery                                  */
/* -------------------------------------------------------------------------- */

export const DefensiveSourceTypeSchema = z.enum([
  'linux-auth-log',
  'linux-syslog',
  'ssh-auth-events',
  'process-snapshot',
  'network-connections',
  'dns-activity',
  'http-access-log',
  'webapp-security-log',
  'service-logs',
  'kyji-operational-telemetry',
  'windows-event-log',
]);
export type DefensiveSourceType = z.infer<typeof DefensiveSourceTypeSchema>;

export const DefensiveSourceAvailabilitySchema = z.enum([
  'available',
  'unavailable',
  'unsupported',
  'lab-stopped',
  'target-stopped',
  'policy-blocked',
  'isolation-unverified',
  'unknown',
]);
export type DefensiveSourceAvailability = z.infer<typeof DefensiveSourceAvailabilitySchema>;

export const DefensiveSourceDefinitionSchema = z
  .object({
    sourceType: DefensiveSourceTypeSchema,
    displayName: z.string().min(1).max(120),
    description: z.string().min(1).max(400),
    scopeKind: z.enum(['container-target', 'kyji-local-sqlite', 'unsupported-os']),
    supportedInPhase6: z.boolean(),
    requiresRunningTarget: z.boolean(),
    producedCategories: z.array(z.string().min(1).max(64)).min(1),
  })
  .strict();
export type DefensiveSourceDefinition = z.infer<typeof DefensiveSourceDefinitionSchema>;

export const DefensiveSourceStatusSchema = z
  .object({
    sourceType: DefensiveSourceTypeSchema,
    displayName: z.string().min(1).max(120),
    availability: DefensiveSourceAvailabilitySchema,
    supportedInPhase6: z.boolean(),
    reason: z.string().min(1).max(500),
    missingDependency: z.string().max(120).nullable(),
    manualGuidance: z.string().max(500).nullable(),
    lastCollectedAt: z.string().nullable(),
    collectedEventCount: z.number().int().nonnegative(),
    labId: z.string().max(128).nullable(),
    targetId: z.string().max(128).nullable(),
    checkedAt: z.string().min(1),
  })
  .strict();
export type DefensiveSourceStatus = z.infer<typeof DefensiveSourceStatusSchema>;

export const CheckSourcesInputSchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    targetId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type CheckSourcesInput = z.infer<typeof CheckSourcesInputSchema>;

export const CollectTelemetryInputSchema = z
  .object({
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    sourceType: DefensiveSourceTypeSchema,
    maxLines: z.number().int().min(10).max(200).optional(),
  })
  .strict();
export type CollectTelemetryInput = z.infer<typeof CollectTelemetryInputSchema>;

export const FixturePackIdSchema = z.enum([
  'auth-bruteforce-compromise',
  'web-attack-access-logs',
  'suspicious-service-and-dns',
]);
export type FixturePackId = z.infer<typeof FixturePackIdSchema>;

export const LoadFixturePackInputSchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    packId: FixturePackIdSchema,
  })
  .strict();
export type LoadFixturePackInput = z.infer<typeof LoadFixturePackInputSchema>;

export const FixturePackSummarySchema = z
  .object({
    packId: FixturePackIdSchema,
    title: z.string().min(1).max(160),
    description: z.string().min(1).max(500),
    disclaimer: z.string().min(1).max(400),
    lineCount: z.number().int().positive(),
  })
  .strict();
export type FixturePackSummary = z.infer<typeof FixturePackSummarySchema>;

export const CollectionRunSummarySchema = z
  .object({
    id: z.string().min(1).max(128),
    jobId: z.string().max(128).nullable(),
    labId: z.string().min(1).max(128).nullable(),
    targetId: z.string().max(128).nullable(),
    sourceType: DefensiveSourceTypeSchema,
    status: z.enum([
      'completed',
      'partial',
      'failed',
      'blocked',
      'unavailable',
      'unsupported',
    ]),
    executionTruth: ExecutionTruthSchema,
    rawCount: z.number().int().nonnegative(),
    normalizedCount: z.number().int().nonnegative(),
    deduplicatedCount: z.number().int().nonnegative(),
    redactedCount: z.number().int().nonnegative(),
    truncated: z.boolean(),
    failureReason: z.string().max(500).nullable(),
    startedAt: z.string().min(1),
    completedAt: z.string().nullable(),
  })
  .strict();
export type CollectionRunSummary = z.infer<typeof CollectionRunSummarySchema>;

/* -------------------------------------------------------------------------- */
/*  Normalized Security Events & Search                                       */
/* -------------------------------------------------------------------------- */

export const EventSeveritySchema = z.enum(['info', 'low', 'medium', 'high', 'critical']);
export type EventSeverity = z.infer<typeof EventSeveritySchema>;

export const EventCategorySchema = z.enum([
  'authentication',
  'privilege-escalation',
  'network-connection',
  'dns-query',
  'http-request',
  'web-attack-indicator',
  'process-activity',
  'service-state',
  'operational-telemetry',
  'audit-event',
  'other',
]);
export type EventCategory = z.infer<typeof EventCategorySchema>;

export const EventTrustClassificationSchema = z.enum([
  'real-lab-telemetry',
  'kyji-tool-observation',
  'kyji-audit-record',
  'controlled-fixture',
]);
export type EventTrustClassification = z.infer<typeof EventTrustClassificationSchema>;

export const SecurityEventSchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128).nullable(),
    targetId: z.string().max(128).nullable(),
    collectionRunId: z.string().max(128).nullable(),
    sourceType: DefensiveSourceTypeSchema,
    sourceRef: z.string().min(1).max(256),
    eventTimestamp: z.string().min(1),
    timestampValid: z.boolean(),
    ingestedAt: z.string().min(1),
    severity: EventSeveritySchema,
    category: EventCategorySchema,
    actorUser: z.string().max(128).nullable(),
    sourceIp: z.string().max(64).nullable(),
    destinationIp: z.string().max(64).nullable(),
    destinationPort: z.number().int().min(1).max(65535).nullable(),
    protocol: z.string().max(24).nullable(),
    processName: z.string().max(128).nullable(),
    httpMethod: z.string().max(16).nullable(),
    httpPath: z.string().max(512).nullable(),
    httpStatus: z.number().int().min(100).max(599).nullable(),
    dnsQuery: z.string().max(256).nullable(),
    actionOutcome: z.string().max(64).nullable(),
    message: z.string().min(1).max(1000),
    rawExcerpt: z.string().max(2048),
    normalizedAttributes: z.record(z.string(), z.unknown()),
    trustClassification: EventTrustClassificationSchema,
    contentHash: z.string().length(64),
    fingerprint: z.string().length(64),
    redacted: z.boolean(),
    pinnedForInvestigation: z.boolean(),
  })
  .strict();
export type SecurityEvent = z.infer<typeof SecurityEventSchema>;

export const SecurityEventQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    targetId: z.string().min(1).max(128).optional(),
    sourceType: DefensiveSourceTypeSchema.optional(),
    category: EventCategorySchema.optional(),
    severity: EventSeveritySchema.optional(),
    trustClassification: EventTrustClassificationSchema.optional(),
    search: z.string().max(128).optional(),
    fromTimestamp: z.string().max(64).optional(),
    toTimestamp: z.string().max(64).optional(),
    pinnedOnly: z.boolean().optional(),
    limit: z.number().int().min(1).max(200).optional(),
    offset: z.number().int().min(0).max(10_000).optional(),
  })
  .strict();
export type SecurityEventQuery = z.infer<typeof SecurityEventQuerySchema>;

export const SecurityEventPageSchema = z
  .object({
    items: z.array(SecurityEventSchema),
    totalCount: z.number().int().nonnegative(),
    limit: z.number().int().positive(),
    offset: z.number().int().nonnegative(),
    hasMore: z.boolean(),
  })
  .strict();
export type SecurityEventPage = z.infer<typeof SecurityEventPageSchema>;

export const PinEventInputSchema = z
  .object({
    eventId: z.string().min(1).max(128),
    pinned: z.boolean(),
  })
  .strict();
export type PinEventInput = z.infer<typeof PinEventInputSchema>;

/* -------------------------------------------------------------------------- */
/*  Deterministic Schema-Validated Detection Rules                            */
/* -------------------------------------------------------------------------- */

export const DetectionRuleKindSchema = z.enum([
  'field-match',
  'threshold-window',
  'sequence',
  'entity-correlation',
]);
export type DetectionRuleKind = z.infer<typeof DetectionRuleKindSchema>;

export const DetectionPredicateOpSchema = z.enum([
  'eq',
  'neq',
  'contains',
  'starts-with',
  'in',
  'gte',
  'lte',
  'contains-any-indicator',
]);
export type DetectionPredicateOp = z.infer<typeof DetectionPredicateOpSchema>;

export const DetectionPredicateSchema = z
  .object({
    field: z.enum([
      'category',
      'severity',
      'sourceType',
      'actionOutcome',
      'actorUser',
      'sourceIp',
      'destinationIp',
      'destinationPort',
      'protocol',
      'processName',
      'httpMethod',
      'httpPath',
      'httpStatus',
      'dnsQuery',
      'message',
      'rawExcerpt',
    ]),
    op: DetectionPredicateOpSchema,
    value: z.union([
      z.string().max(256),
      z.number(),
      z.array(z.union([z.string().max(128), z.number()])).max(32),
    ]),
    caseSensitive: z.boolean().optional(),
  })
  .strict();
export type DetectionPredicate = z.infer<typeof DetectionPredicateSchema>;

export const DetectionRuleDefinitionSchema = z
  .object({
    id: z.string().min(1).max(128),
    version: z.string().regex(/^\d+\.\d+\.\d+$/),
    name: z.string().min(3).max(160),
    description: z.string().min(10).max(600),
    severity: EventSeveritySchema,
    category: EventCategorySchema,
    kind: DetectionRuleKindSchema,
    provenance: z.enum(['kyji-bundled', 'user-configured']),
    enabled: z.boolean(),
    requiredSources: z.array(DefensiveSourceTypeSchema).min(1).max(8),
    requiredCategories: z.array(EventCategorySchema).min(1).max(6),
    windowSeconds: z.number().int().min(1).max(86_400),
    thresholdCount: z.number().int().min(1).max(500),
    groupByField: z
      .enum(['labId', 'targetId', 'sourceIp', 'actorUser', 'destinationIp', 'httpPath', 'dnsQuery'])
      .nullable(),
    predicates: z.array(DetectionPredicateSchema).min(1).max(12),
    followUpPredicates: z.array(DetectionPredicateSchema).max(8).optional(),
    explanationTemplate: z.string().min(10).max(500),
    remediationGuidance: z.string().min(10).max(500),
    falsePositiveNotes: z.string().min(5).max(400),
    updatedAt: z.string().min(1),
  })
  .strict();
export type DetectionRuleDefinition = z.infer<typeof DetectionRuleDefinitionSchema>;

export const SetDetectionRuleEnabledInputSchema = z
  .object({
    ruleId: z.string().min(1).max(128),
    enabled: z.boolean(),
  })
  .strict();
export type SetDetectionRuleEnabledInput = z.infer<typeof SetDetectionRuleEnabledInputSchema>;

export const RunDetectionsInputSchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    ruleIds: z.array(z.string().min(1).max(128)).max(50).optional(),
  })
  .strict();
export type RunDetectionsInput = z.infer<typeof RunDetectionsInputSchema>;

export const DetectionRuleOutcomeSchema = z
  .object({
    ruleId: z.string().min(1).max(128),
    ruleName: z.string().min(1).max(160),
    status: z.enum([
      'evaluated-matched',
      'evaluated-no-match',
      'skipped-missing-telemetry',
      'skipped-disabled',
      'error-bounded',
    ]),
    evaluatedEventsCount: z.number().int().nonnegative(),
    matchGroupsCount: z.number().int().nonnegative(),
    missingRequiredSources: z.array(DefensiveSourceTypeSchema),
    reason: z.string().min(1).max(500),
  })
  .strict();
export type DetectionRuleOutcome = z.infer<typeof DetectionRuleOutcomeSchema>;

export const DetectionRunResultSchema = z
  .object({
    runId: z.string().min(1).max(128),
    labId: z.string().max(128).nullable(),
    evaluatedAt: z.string().min(1),
    rulesEvaluated: z.number().int().nonnegative(),
    rulesMatched: z.number().int().nonnegative(),
    rulesSkippedMissingTelemetry: z.number().int().nonnegative(),
    alertsCreated: z.number().int().nonnegative(),
    alertsUpdated: z.number().int().nonnegative(),
    honestyNote: z.string().min(1).max(300),
    outcomes: z.array(DetectionRuleOutcomeSchema),
  })
  .strict();
export type DetectionRunResult = z.infer<typeof DetectionRunResultSchema>;

/* -------------------------------------------------------------------------- */
/*  Alerts & Validated Lifecycle                                              */
/* -------------------------------------------------------------------------- */

export const AlertStatusSchema = z.enum([
  'new',
  'acknowledged',
  'investigating',
  'resolved',
  'false-positive',
  'reopened',
]);
export type AlertStatus = z.infer<typeof AlertStatusSchema>;

export const ALLOWED_ALERT_TRANSITIONS: Readonly<Record<AlertStatus, readonly AlertStatus[]>> = {
  new: ['acknowledged', 'investigating', 'resolved', 'false-positive'],
  acknowledged: ['investigating', 'resolved', 'false-positive'],
  investigating: ['acknowledged', 'resolved', 'false-positive'],
  resolved: ['reopened'],
  'false-positive': ['reopened'],
  reopened: ['acknowledged', 'investigating', 'resolved', 'false-positive'],
};

export function canTransitionAlert(from: AlertStatus, to: AlertStatus): boolean {
  return ALLOWED_ALERT_TRANSITIONS[from].includes(to);
}

export const DefensiveAlertSchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128).nullable(),
    targetId: z.string().max(128).nullable(),
    ruleId: z.string().min(1).max(128),
    ruleName: z.string().min(1).max(160),
    ruleVersion: z.string().min(1).max(32),
    severity: EventSeveritySchema,
    category: EventCategorySchema,
    status: AlertStatusSchema,
    fingerprint: z.string().length(64),
    title: z.string().min(1).max(200),
    explanation: z.string().min(1).max(1000),
    evidenceSummary: z.string().min(1).max(1000),
    hitCount: z.number().int().positive(),
    firstSeenAt: z.string().min(1),
    lastSeenAt: z.string().min(1),
    eventIds: z.array(z.string().min(1).max(128)),
    investigationId: z.string().max(128).nullable(),
    analystNotes: z.string().max(2000),
    resolutionSummary: z.string().max(1000).nullable(),
    trustClassification: EventTrustClassificationSchema,
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type DefensiveAlert = z.infer<typeof DefensiveAlertSchema>;

export const AlertsQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    status: AlertStatusSchema.optional(),
    severity: EventSeveritySchema.optional(),
    ruleId: z.string().min(1).max(128).optional(),
    limit: z.number().int().min(1).max(200).optional(),
  })
  .strict();
export type AlertsQuery = z.infer<typeof AlertsQuerySchema>;

export const TransitionAlertInputSchema = z
  .object({
    alertId: z.string().min(1).max(128),
    targetStatus: AlertStatusSchema,
    analystNote: z.string().max(1000).optional(),
    resolutionSummary: z.string().max(500).optional(),
  })
  .strict();
export type TransitionAlertInput = z.infer<typeof TransitionAlertInputSchema>;

/* -------------------------------------------------------------------------- */
/*  Investigations, Correlation & Incident Timeline                           */
/* -------------------------------------------------------------------------- */

export const InvestigationStatusSchema = z.enum(['open', 'active', 'contained', 'closed']);
export type InvestigationStatus = z.infer<typeof InvestigationStatusSchema>;

export const FindingKindSchema = z.enum([
  'observed-fact',
  'inferred-correlation',
  'analyst-conclusion',
]);
export type FindingKind = z.infer<typeof FindingKindSchema>;

export const CorrelationBasisSchema = z.enum([
  'shared-target',
  'shared-source-identity',
  'related-network-endpoint',
  'related-auth-identity',
  'detection-rule-chain',
]);
export type CorrelationBasis = z.infer<typeof CorrelationBasisSchema>;

export const InvestigationFindingSchema = z
  .object({
    id: z.string().min(1).max(128),
    investigationId: z.string().min(1).max(128),
    kind: FindingKindSchema,
    title: z.string().min(1).max(200),
    summary: z.string().min(1).max(2000),
    linkedEventIds: z.array(z.string().min(1).max(128)),
    linkedAlertIds: z.array(z.string().min(1).max(128)),
    author: z.string().min(1).max(128),
    createdAt: z.string().min(1),
  })
  .strict();
export type InvestigationFinding = z.infer<typeof InvestigationFindingSchema>;

export const EventCorrelationLinkSchema = z
  .object({
    id: z.string().min(1).max(128),
    fromEventId: z.string().min(1).max(128),
    toEventId: z.string().min(1).max(128),
    basis: CorrelationBasisSchema,
    sharedValue: z.string().min(1).max(256),
    explanation: z.string().min(1).max(500),
  })
  .strict();
export type EventCorrelationLink = z.infer<typeof EventCorrelationLinkSchema>;

export const IncidentTimelineEntrySchema = z
  .object({
    id: z.string().min(1).max(128),
    investigationId: z.string().min(1).max(128),
    timestamp: z.string().min(1),
    entryKind: z.enum([
      'security-event',
      'detection-alert',
      'analyst-finding',
      'response-action',
      'status-change',
    ]),
    epistemicKind: FindingKindSchema,
    title: z.string().min(1).max(200),
    detail: z.string().min(1).max(1000),
    sourceRefId: z.string().max(128).nullable(),
    trustClassification: EventTrustClassificationSchema.nullable(),
  })
  .strict();
export type IncidentTimelineEntry = z.infer<typeof IncidentTimelineEntrySchema>;

export const InvestigationSummarySchema = z
  .object({
    id: z.string().min(1).max(128),
    labId: z.string().min(1).max(128).nullable(),
    title: z.string().min(1).max(200),
    summary: z.string().max(2000),
    severity: EventSeveritySchema,
    status: InvestigationStatusSchema,
    linkedAlertCount: z.number().int().nonnegative(),
    linkedEventCount: z.number().int().nonnegative(),
    findingCount: z.number().int().nonnegative(),
    resolutionSummary: z.string().max(1000).nullable(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
    closedAt: z.string().nullable(),
  })
  .strict();
export type InvestigationSummary = z.infer<typeof InvestigationSummarySchema>;

export const InvestigationDetailSchema = InvestigationSummarySchema.extend({
  alerts: z.array(DefensiveAlertSchema),
  events: z.array(SecurityEventSchema),
  findings: z.array(InvestigationFindingSchema),
  correlations: z.array(EventCorrelationLinkSchema),
  timeline: z.array(IncidentTimelineEntrySchema),
}).strict();
export type InvestigationDetail = z.infer<typeof InvestigationDetailSchema>;

export const CreateInvestigationInputSchema = z
  .object({
    labId: z.string().min(1).max(128).nullable().optional(),
    title: z.string().min(3).max(200),
    summary: z.string().max(2000).optional(),
    severity: EventSeveritySchema.optional(),
    initialAlertId: z.string().min(1).max(128).optional(),
    initialEventIds: z.array(z.string().min(1).max(128)).max(50).optional(),
  })
  .strict();
export type CreateInvestigationInput = z.infer<typeof CreateInvestigationInputSchema>;

export const InvestigationIdInputSchema = z
  .object({
    investigationId: z.string().min(1).max(128),
  })
  .strict();
export type InvestigationIdInput = z.infer<typeof InvestigationIdInputSchema>;

export const LinkInvestigationItemInputSchema = z
  .object({
    investigationId: z.string().min(1).max(128),
    alertId: z.string().min(1).max(128).optional(),
    eventId: z.string().min(1).max(128).optional(),
  })
  .strict()
  .refine((v) => Boolean(v.alertId || v.eventId), {
    message: 'Specify alertId or eventId to link.',
  });
export type LinkInvestigationItemInput = z.infer<typeof LinkInvestigationItemInputSchema>;

export const AddInvestigationFindingInputSchema = z
  .object({
    investigationId: z.string().min(1).max(128),
    kind: FindingKindSchema,
    title: z.string().min(2).max(200),
    summary: z.string().min(3).max(2000),
    linkedEventIds: z.array(z.string().min(1).max(128)).max(50).optional(),
    linkedAlertIds: z.array(z.string().min(1).max(128)).max(50).optional(),
  })
  .strict();
export type AddInvestigationFindingInput = z.infer<typeof AddInvestigationFindingInputSchema>;

export const UpdateInvestigationStatusInputSchema = z
  .object({
    investigationId: z.string().min(1).max(128),
    status: InvestigationStatusSchema,
    resolutionSummary: z.string().max(1000).optional(),
  })
  .strict();
export type UpdateInvestigationStatusInput = z.infer<typeof UpdateInvestigationStatusInputSchema>;

export const InvestigationsQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    status: InvestigationStatusSchema.optional(),
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type InvestigationsQuery = z.infer<typeof InvestigationsQuerySchema>;

/* -------------------------------------------------------------------------- */
/*  Bounded Approval-Gated Response Workflows                                 */
/* -------------------------------------------------------------------------- */

export const ResponseActionTypeSchema = z.enum([
  'inspect-target-state',
  'recheck-service',
  'collect-targeted-logs',
  'isolate-lab-target',
  'stop-lab-target',
  'record-containment-decision',
]);
export type ResponseActionType = z.infer<typeof ResponseActionTypeSchema>;

export const ResponseActionCapabilitySchema = z
  .object({
    action: ResponseActionTypeSchema,
    displayName: z.string().min(1).max(120),
    description: z.string().min(1).max(400),
    riskLevel: RiskLevelSchema,
    availability: z.enum(['available', 'unavailable']),
    reason: z.string().min(1).max(400),
  })
  .strict();
export type ResponseActionCapability = z.infer<typeof ResponseActionCapabilitySchema>;

export const RequestResponseActionInputSchema = z
  .object({
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    action: ResponseActionTypeSchema,
    rationale: z.string().min(4).max(500),
    investigationId: z.string().min(1).max(128).optional(),
    alertId: z.string().min(1).max(128).optional(),
    servicePort: z.number().int().min(1).max(65535).optional(),
    sourceType: DefensiveSourceTypeSchema.optional(),
  })
  .strict();
export type RequestResponseActionInput = z.infer<typeof RequestResponseActionInputSchema>;

export const ResponseActionTicketSchema = z
  .object({
    actionRecordId: z.string().min(1).max(128),
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    labName: z.string().min(1).max(120),
    targetId: z.string().min(1).max(128),
    targetName: z.string().min(1).max(120),
    action: ResponseActionTypeSchema,
    riskLevel: RiskLevelSchema,
    topologyRevision: z.number().int().min(1),
    targetIdentityRevision: z.number().int().min(1),
    expectedEffect: z.string().min(1).max(500),
    expiresAt: z.string().min(1),
  })
  .strict();
export type ResponseActionTicket = z.infer<typeof ResponseActionTicketSchema>;

export const ConfirmResponseActionInputSchema = z
  .object({
    actionRecordId: z.string().min(1).max(128),
    jobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().max(300).optional(),
  })
  .strict();
export type ConfirmResponseActionInput = z.infer<typeof ConfirmResponseActionInputSchema>;

export const ResponseActionRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    jobId: z.string().max(128).nullable(),
    approvalId: z.string().max(128).nullable(),
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    investigationId: z.string().max(128).nullable(),
    alertId: z.string().max(128).nullable(),
    action: ResponseActionTypeSchema,
    status: z.enum([
      'awaiting-approval',
      'completed',
      'denied',
      'failed',
      'blocked',
      'unavailable',
    ]),
    executionTruth: ExecutionTruthSchema,
    rationale: z.string().min(1).max(500),
    expectedEffect: z.string().min(1).max(500),
    resultingStateVerified: z.boolean(),
    verificationDetail: z.string().max(1000).nullable(),
    errorMessage: z.string().max(500).nullable(),
    createdAt: z.string().min(1),
    completedAt: z.string().nullable(),
  })
  .strict();
export type ResponseActionRecord = z.infer<typeof ResponseActionRecordSchema>;

export const ResponseActionsQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
    investigationId: z.string().min(1).max(128).optional(),
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type ResponseActionsQuery = z.infer<typeof ResponseActionsQuerySchema>;

/* -------------------------------------------------------------------------- */
/*  Overview & Collection Runs Query                                          */
/* -------------------------------------------------------------------------- */

export const DefensiveOverviewQuerySchema = z
  .object({
    labId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type DefensiveOverviewQuery = z.infer<typeof DefensiveOverviewQuerySchema>;

export const DefensiveOverviewSchema = z
  .object({
    totalEvents: z.number().int().nonnegative(),
    pinnedEvents: z.number().int().nonnegative(),
    eventRetentionCeiling: z.number().int().positive(),
    realLabEventsCount: z.number().int().nonnegative(),
    kyjiTelemetryEventsCount: z.number().int().nonnegative(),
    fixtureEventsCount: z.number().int().nonnegative(),
    totalRulesCount: z.number().int().nonnegative(),
    enabledRulesCount: z.number().int().nonnegative(),
    totalAlertsCount: z.number().int().nonnegative(),
    openAlertsCount: z.number().int().nonnegative(),
    highCriticalAlertsCount: z.number().int().nonnegative(),
    openInvestigationsCount: z.number().int().nonnegative(),
    closedInvestigationsCount: z.number().int().nonnegative(),
    responseActionsCount: z.number().int().nonnegative(),
    recentCollections: z.array(CollectionRunSummarySchema),
  })
  .strict();
export type DefensiveOverview = z.infer<typeof DefensiveOverviewSchema>;
