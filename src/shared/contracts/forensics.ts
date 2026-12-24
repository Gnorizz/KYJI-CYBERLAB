import { z } from 'zod';

/* -------------------------------------------------------------------------- */
/*  Hard Security & Resource Limits                                           */
/* -------------------------------------------------------------------------- */

export const FORENSIC_LIMITS = {
  maxEvidenceBytes: 2 * 1024 * 1024, // 2 MB per preserved artefact
  maxPcapBytes: 4 * 1024 * 1024, // 4 MB per PCAP / PCAPNG capture
  maxPcapPackets: 5000, // Hard cap on parsed packets per capture
  maxArchiveEntries: 200, // Hard cap on ZIP/TAR metadata entries listed
  maxTextPreviewBytes: 64 * 1024, // 64 KB safe text preview
  maxLiveCaptureDurationSec: 30, // Hard cap on live container capture duration
  maxLiveCapturePackets: 500, // Hard cap on live container packet count
  maxLiveCaptureOutputBytes: 512 * 1024, // 512 KB bounded live capture read
  maxEvidencePerCase: 500, // Retention cap per investigation case
  maxIocsPerCase: 1000,
  maxTimelineEventsPerCase: 2500,
  maxFindingsPerCase: 200,
  acquisitionTimeoutMs: 35_000,
  externalFeedsEnabled: false,
} as const;

/* -------------------------------------------------------------------------- */
/*  Epistemic & Provenance Taxonomies                                         */
/* -------------------------------------------------------------------------- */

export const EpistemicClassSchema = z.enum([
  'observed-fact',
  'parsed-fact',
  'derived-finding',
  'analyst-interpretation',
  'unverified-hypothesis',
  'unavailable-incomplete',
]);
export type EpistemicClass = z.infer<typeof EpistemicClassSchema>;

export const EvidenceOriginClassSchema = z.enum([
  'live-lab-acquisition',
  'parsed-derivative',
  'analyst-annotation',
  'imported-artefact',
  'reference-pack',
  'kyji-telemetry',
  'unavailable',
]);
export type EvidenceOriginClass = z.infer<typeof EvidenceOriginClassSchema>;

export const ForensicAcquisitionKindSchema = z.enum([
  'system-logs',
  'auth-records',
  'process-observations',
  'network-connections',
  'dns-activity',
  'http-metadata',
  'selected-file',
  'bounded-pcap',
  'phase5-evidence-ref',
  'phase6-telemetry-ref',
]);
export type ForensicAcquisitionKind = z.infer<typeof ForensicAcquisitionKindSchema>;

export const ForensicCaseStatusSchema = z.enum([
  'open',
  'active',
  'contained',
  'review',
  'closed',
  'archived',
]);
export type ForensicCaseStatus = z.infer<typeof ForensicCaseStatusSchema>;

export const IntegrityStatusSchema = z.enum([
  'verified',
  'mismatch',
  'unchecked',
  'unavailable',
]);
export type IntegrityStatus = z.infer<typeof IntegrityStatusSchema>;

export const ParsingStatusSchema = z.enum([
  'unparsed',
  'parsed',
  'partial',
  'unsupported',
  'malformed',
  'oversized',
  'failed',
]);
export type ParsingStatus = z.infer<typeof ParsingStatusSchema>;

export const IocTypeSchema = z.enum([
  'ipv4',
  'ipv6',
  'domain',
  'url',
  'sha256',
  'sha1',
  'md5',
  'filename',
  'email',
  'process',
  'hostname',
  'event-pattern',
]);
export type IocType = z.infer<typeof IocTypeSchema>;

export const IocClassificationSchema = z.enum([
  'unclassified',
  'suspicious',
  'benign-baseline',
  'infrastructure',
  'account-indicator',
  'file-indicator',
  'confirmed-related',
]);
export type IocClassification = z.infer<typeof IocClassificationSchema>;

export const ConfidenceLevelSchema = z.enum(['low', 'medium', 'high']);
export type ConfidenceLevel = z.infer<typeof ConfidenceLevelSchema>;

/* -------------------------------------------------------------------------- */
/*  Core Domain Models                                                        */
/* -------------------------------------------------------------------------- */

export const ForensicCaseSummarySchema = z
  .object({
    id: z.string().min(1),
    caseNumber: z.string().min(1),
    title: z.string().min(1),
    organisation: z.string().min(1),
    description: z.string(),
    status: ForensicCaseStatusSchema,
    severity: z.enum(['low', 'medium', 'high', 'critical']),
    labId: z.string().nullable(),
    environmentId: z.string().nullable(),
    evidenceCount: z.number().int().nonnegative(),
    captureCount: z.number().int().nonnegative(),
    iocCount: z.number().int().nonnegative(),
    timelineCount: z.number().int().nonnegative(),
    findingCount: z.number().int().nonnegative(),
    integrityMismatchCount: z.number().int().nonnegative(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type ForensicCaseSummary = z.infer<typeof ForensicCaseSummarySchema>;

export const ForensicEvidenceRecordSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    sourceLabId: z.string().nullable(),
    sourceTargetId: z.string().nullable(),
    acquisitionJobId: z.string().nullable(),
    approvalId: z.string().nullable(),
    acquisitionMethod: z.string().min(1),
    sourceIdentifier: z.string().min(1),
    originalFilename: z.string().nullable(),
    mimeType: z.string().min(1),
    recognizedType: z.string().min(1),
    sizeBytes: z.number().int().nonnegative(),
    sha256: z.string().length(64),
    originClass: EvidenceOriginClassSchema,
    epistemicClass: EpistemicClassSchema,
    parsingStatus: ParsingStatusSchema,
    integrityStatus: IntegrityStatusSchema,
    limitations: z.string(),
    collectorActor: z.string().min(1),
    sourceTimestamp: z.string().nullable(),
    collectedAt: z.string().min(1),
    lastVerifiedAt: z.string().nullable(),
    textPreview: z.string().nullable(),
    externalRefType: z.string().nullable(),
    externalRefId: z.string().nullable(),
    duplicateOfEvidenceId: z.string().nullable(),
    metadata: z.record(z.string(), z.unknown()),
  })
  .strict();
export type ForensicEvidenceRecord = z.infer<typeof ForensicEvidenceRecordSchema>;

export const ForensicEvidenceLinkSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    fromEvidenceId: z.string().min(1),
    toEvidenceId: z.string().min(1),
    relationType: z.enum([
      'derived-from',
      'duplicate-of',
      'references',
      'corroborates',
      'contradicts',
      'sequenced-after',
    ]),
    note: z.string(),
    createdAt: z.string().min(1),
  })
  .strict();
export type ForensicEvidenceLink = z.infer<typeof ForensicEvidenceLinkSchema>;

export const ForensicAcquisitionJobSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    labId: z.string().nullable(),
    targetId: z.string().nullable(),
    kind: ForensicAcquisitionKindSchema,
    brokerJobId: z.string().nullable(),
    approvalId: z.string().nullable(),
    topologyRevision: z.number().int().nullable(),
    targetIdentityRevision: z.number().int().nullable(),
    requestedPath: z.string().nullable(),
    status: z.enum([
      'pending-approval',
      'running',
      'completed',
      'unavailable',
      'denied',
      'failed',
      'cancelled',
      'recovery-required',
    ]),
    evidenceId: z.string().nullable(),
    limitations: z.string(),
    errorDetail: z.string().nullable(),
    createdAt: z.string().min(1),
    completedAt: z.string().nullable(),
  })
  .strict();
export type ForensicAcquisitionJob = z.infer<typeof ForensicAcquisitionJobSchema>;

export const ArchiveEntryMetaSchema = z
  .object({
    path: z.string(),
    uncompressedBytes: z.number().int().nonnegative(),
    compressedBytes: z.number().int().nonnegative(),
    method: z.string(),
    encrypted: z.boolean(),
    suspiciousPath: z.boolean(),
  })
  .strict();
export type ArchiveEntryMeta = z.infer<typeof ArchiveEntryMetaSchema>;

export const FileAnalysisResultSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    evidenceId: z.string().min(1),
    detectedFormat: z.string(),
    mimeType: z.string(),
    magicHex: z.string(),
    sha256: z.string().length(64),
    sizeBytes: z.number().int().nonnegative(),
    entropyBitsPerByte: z.number().nonnegative(),
    parsingStatus: ParsingStatusSchema,
    pathFlags: z.array(z.string()),
    suspiciousCharacteristics: z.array(z.string()),
    documentMetadata: z.record(z.string(), z.string()),
    archiveEntries: z.array(ArchiveEntryMetaSchema),
    logEntryCount: z.number().int().nonnegative(),
    extractedTimestamps: z.array(z.string()),
    extractedIocCandidates: z.array(
      z
        .object({
          iocType: IocTypeSchema,
          value: z.string(),
          context: z.string(),
        })
        .strict(),
    ),
    textExcerpt: z.string(),
    limitations: z.string(),
    analyzedAt: z.string().min(1),
  })
  .strict();
export type FileAnalysisResult = z.infer<typeof FileAnalysisResultSchema>;

export const NetworkSessionRecordSchema = z
  .object({
    id: z.string().min(1),
    captureId: z.string().min(1),
    caseId: z.string().min(1),
    protocol: z.string(),
    srcIp: z.string(),
    srcPort: z.number().int().nonnegative().nullable(),
    dstIp: z.string(),
    dstPort: z.number().int().nonnegative().nullable(),
    packetCount: z.number().int().nonnegative(),
    byteCount: z.number().int().nonnegative(),
    firstSeen: z.string().nullable(),
    lastSeen: z.string().nullable(),
    tcpFlags: z.array(z.string()),
    dnsQueries: z.array(z.string()),
    dnsAnswers: z.array(z.string()),
    httpSummaries: z.array(z.string()),
    tlsSni: z.array(z.string()),
    tlsVersions: z.array(z.string()),
    observations: z.array(z.string()),
    epistemicClass: EpistemicClassSchema,
  })
  .strict();
export type NetworkSessionRecord = z.infer<typeof NetworkSessionRecordSchema>;

export const NetworkCaptureRecordSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    evidenceId: z.string().min(1),
    format: z.enum(['pcap', 'pcapng', 'unsupported']),
    linkType: z.number().int().nullable(),
    linkTypeLabel: z.string(),
    totalPackets: z.number().int().nonnegative(),
    parsedPackets: z.number().int().nonnegative(),
    truncated: z.boolean(),
    totalBytes: z.number().int().nonnegative(),
    firstPacketAt: z.string().nullable(),
    lastPacketAt: z.string().nullable(),
    protocolCounts: z.record(z.string(), z.number().int().nonnegative()),
    observedHosts: z.array(z.string()),
    sessionCount: z.number().int().nonnegative(),
    unsupportedCount: z.number().int().nonnegative(),
    parsingStatus: ParsingStatusSchema,
    limitations: z.string(),
    createdAt: z.string().min(1),
  })
  .strict();
export type NetworkCaptureRecord = z.infer<typeof NetworkCaptureRecordSchema>;

export const IocRecordSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    iocType: IocTypeSchema,
    value: z.string().min(1),
    normalizedValue: z.string().min(1),
    classification: IocClassificationSchema,
    confidence: ConfidenceLevelSchema,
    provenance: z.string().min(1),
    epistemicClass: EpistemicClassSchema,
    sourceEvidenceId: z.string().nullable(),
    notes: z.string(),
    matchCount: z.number().int().nonnegative(),
    createdAt: z.string().min(1),
  })
  .strict();
export type IocRecord = z.infer<typeof IocRecordSchema>;

export const IocMatchRecordSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    iocId: z.string().min(1),
    iocType: IocTypeSchema,
    iocValue: z.string(),
    evidenceId: z.string().min(1),
    evidenceLabel: z.string(),
    matchField: z.string(),
    snippet: z.string(),
    explanation: z.string(),
    createdAt: z.string().min(1),
  })
  .strict();
export type IocMatchRecord = z.infer<typeof IocMatchRecordSchema>;

export const TimelineEventRecordSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    evidenceId: z.string().nullable(),
    sourceType: z.enum([
      'acquisition',
      'file-metadata',
      'auth-log',
      'system-log',
      'network-capture',
      'dns-activity',
      'http-activity',
      'defensive-telemetry',
      'operational-observation',
      'mission-evidence',
      'analyst-note',
    ]),
    targetHost: z.string().nullable(),
    category: z.string(),
    summary: z.string(),
    originalTimestamp: z.string().nullable(),
    normalizedTimestamp: z.string().nullable(),
    timestampConfidence: z.enum(['exact-utc', 'converted-offset', 'local-assumed', 'ambiguous', 'missing']),
    clockNote: z.string().nullable(),
    epistemicClass: EpistemicClassSchema,
    confidence: ConfidenceLevelSchema,
    groupKey: z.string().nullable(),
    analystNote: z.string(),
    createdAt: z.string().min(1),
  })
  .strict();
export type TimelineEventRecord = z.infer<typeof TimelineEventRecordSchema>;

export const ForensicCorrelationRecordSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    correlationType: z.enum([
      'shared-ip',
      'shared-domain',
      'shared-account',
      'shared-hash',
      'temporal-proximity',
      'cross-host-flow',
      'evidence-chain',
    ]),
    entityValue: z.string(),
    fromRefType: z.string(),
    fromRefId: z.string(),
    toRefType: z.string(),
    toRefId: z.string(),
    explanation: z.string(),
    confidence: ConfidenceLevelSchema,
    epistemicClass: EpistemicClassSchema,
    createdAt: z.string().min(1),
  })
  .strict();
export type ForensicCorrelationRecord = z.infer<typeof ForensicCorrelationRecordSchema>;

export const ForensicFindingRecordSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    title: z.string().min(1),
    category: z.string().min(1),
    severity: z.enum(['info', 'low', 'medium', 'high', 'critical']),
    confidence: ConfidenceLevelSchema,
    epistemicClass: EpistemicClassSchema,
    statement: z.string().min(1),
    limitations: z.string(),
    supportingEvidenceIds: z.array(z.string()),
    authorActor: z.string().min(1),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
  })
  .strict();
export type ForensicFindingRecord = z.infer<typeof ForensicFindingRecordSchema>;

export const ForensicReportSummarySchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    caseNumber: z.string(),
    title: z.string(),
    formatVersion: z.string(),
    sha256: z.string().length(64),
    evidenceCount: z.number().int().nonnegative(),
    findingCount: z.number().int().nonnegative(),
    iocCount: z.number().int().nonnegative(),
    timelineCount: z.number().int().nonnegative(),
    generatedBy: z.string(),
    createdAt: z.string().min(1),
  })
  .strict();
export type ForensicReportSummary = z.infer<typeof ForensicReportSummarySchema>;

export const ForensicReportDetailSchema = ForensicReportSummarySchema.extend({
  payloadJson: z.string(),
}).strict();
export type ForensicReportDetail = z.infer<typeof ForensicReportDetailSchema>;

export const ForensicCasePackSummarySchema = z
  .object({
    id: z.string().min(1),
    caseNumber: z.string(),
    title: z.string(),
    organisation: z.string(),
    severity: z.enum(['low', 'medium', 'high', 'critical']),
    summary: z.string(),
    artefactCount: z.number().int().nonnegative(),
    includesPcap: z.boolean(),
    classificationNote: z.string(),
  })
  .strict();
export type ForensicCasePackSummary = z.infer<typeof ForensicCasePackSummarySchema>;

export const ForensicCaseDetailSchema = z
  .object({
    summary: ForensicCaseSummarySchema,
    evidence: z.array(ForensicEvidenceRecordSchema),
    evidenceLinks: z.array(ForensicEvidenceLinkSchema),
    acquisitions: z.array(ForensicAcquisitionJobSchema),
    analyses: z.array(FileAnalysisResultSchema),
    captures: z.array(NetworkCaptureRecordSchema),
    sessions: z.array(NetworkSessionRecordSchema),
    iocs: z.array(IocRecordSchema),
    iocMatches: z.array(IocMatchRecordSchema),
    timeline: z.array(TimelineEventRecordSchema),
    correlations: z.array(ForensicCorrelationRecordSchema),
    findings: z.array(ForensicFindingRecordSchema),
    reports: z.array(ForensicReportSummarySchema),
  })
  .strict();
export type ForensicCaseDetail = z.infer<typeof ForensicCaseDetailSchema>;

export const AcquisitionTicketSchema = z
  .object({
    acquisitionJobId: z.string(),
    brokerJobId: z.string(),
    approvalId: z.string(),
    caseId: z.string(),
    labId: z.string(),
    targetId: z.string(),
    kind: ForensicAcquisitionKindSchema,
    riskLevel: z.enum(['low', 'medium', 'high', 'critical']),
    expectedEffect: z.string(),
    expiresAt: z.string(),
  })
  .strict();
export type AcquisitionTicket = z.infer<typeof AcquisitionTicketSchema>;

export const AcquisitionOutcomeSchema = z
  .object({
    acquisitionJob: ForensicAcquisitionJobSchema,
    evidence: ForensicEvidenceRecordSchema.nullable(),
    decision: z.enum(['granted', 'denied']),
    message: z.string(),
  })
  .strict();
export type AcquisitionOutcome = z.infer<typeof AcquisitionOutcomeSchema>;

export const ReportExportResultSchema = z
  .object({
    reportId: z.string(),
    fileName: z.string(),
    mimeType: z.string(),
    contentBase64: z.string(),
    sha256: z.string().length(64),
    sizeBytes: z.number().int().nonnegative(),
  })
  .strict();
export type ReportExportResult = z.infer<typeof ReportExportResultSchema>;

/* -------------------------------------------------------------------------- */
/*  Strict IPC Request Input Schemas                                          */
/* -------------------------------------------------------------------------- */

export const CreateForensicCaseInputSchema = z
  .object({
    title: z.string().trim().min(3).max(160),
    organisation: z.string().trim().min(2).max(120),
    description: z.string().trim().max(2000).optional(),
    severity: z.enum(['low', 'medium', 'high', 'critical']).default('medium'),
    labId: z.string().min(1).max(128).nullable().optional(),
    environmentId: z.string().min(1).max(128).nullable().optional(),
  })
  .strict();
export type CreateForensicCaseInput = z.infer<typeof CreateForensicCaseInputSchema>;

export const LoadCasePackInputSchema = z
  .object({
    packId: z.string().min(1).max(128),
  })
  .strict();
export type LoadCasePackInput = z.infer<typeof LoadCasePackInputSchema>;

export const ForensicCaseIdInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
  })
  .strict();
export type ForensicCaseIdInput = z.infer<typeof ForensicCaseIdInputSchema>;

export const RequestAcquisitionInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    labId: z.string().min(1).max(128),
    targetId: z.string().min(1).max(128),
    kind: z.enum([
      'system-logs',
      'auth-records',
      'process-observations',
      'network-connections',
      'dns-activity',
      'http-metadata',
      'selected-file',
      'bounded-pcap',
    ]),
    requestedPath: z.string().trim().min(1).max(256).optional(),
    captureDurationSec: z.number().int().min(1).max(FORENSIC_LIMITS.maxLiveCaptureDurationSec).optional(),
    captureMaxPackets: z.number().int().min(1).max(FORENSIC_LIMITS.maxLiveCapturePackets).optional(),
  })
  .strict();
export type RequestAcquisitionInput = z.infer<typeof RequestAcquisitionInputSchema>;

export const ConfirmAcquisitionInputSchema = z
  .object({
    acquisitionJobId: z.string().min(1).max(128),
    approvalId: z.string().min(1).max(128),
    decision: z.enum(['grant', 'deny']),
    reason: z.string().trim().max(400).optional(),
  })
  .strict();
export type ConfirmAcquisitionInput = z.infer<typeof ConfirmAcquisitionInputSchema>;

export const ImportEvidenceInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    filename: z.string().trim().min(1).max(200),
    contentBase64: z.string().min(1).max(Math.ceil((FORENSIC_LIMITS.maxPcapBytes * 4) / 3) + 64),
    sourceIdentifier: z.string().trim().min(1).max(240).optional(),
    sourceTimestamp: z.string().trim().max(64).nullable().optional(),
    limitations: z.string().trim().max(600).optional(),
  })
  .strict();
export type ImportEvidenceInput = z.infer<typeof ImportEvidenceInputSchema>;

export const ImportPlatformReferenceInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    sourceKind: z.enum(['phase5-operations', 'phase6-defensive']),
    labId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type ImportPlatformReferenceInput = z.infer<typeof ImportPlatformReferenceInputSchema>;

export const EvidenceIdInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    evidenceId: z.string().min(1).max(128),
  })
  .strict();
export type EvidenceIdInput = z.infer<typeof EvidenceIdInputSchema>;

export const CreateIocInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    iocType: IocTypeSchema,
    value: z.string().trim().min(1).max(512),
    classification: IocClassificationSchema.default('unclassified'),
    confidence: ConfidenceLevelSchema.default('medium'),
    provenance: z.string().trim().min(2).max(240).default('Analyst entry'),
    sourceEvidenceId: z.string().min(1).max(128).nullable().optional(),
    notes: z.string().trim().max(1000).optional(),
  })
  .strict();
export type CreateIocInput = z.infer<typeof CreateIocInputSchema>;

export const AddTimelineNoteInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    summary: z.string().trim().min(3).max(600),
    targetHost: z.string().trim().max(128).nullable().optional(),
    originalTimestamp: z.string().trim().max(64).nullable().optional(),
    evidenceId: z.string().min(1).max(128).nullable().optional(),
    analystNote: z.string().trim().max(1000).optional(),
  })
  .strict();
export type AddTimelineNoteInput = z.infer<typeof AddTimelineNoteInputSchema>;

export const AddFindingInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    title: z.string().trim().min(3).max(180),
    category: z.string().trim().min(2).max(80).default('investigation'),
    severity: z.enum(['info', 'low', 'medium', 'high', 'critical']).default('medium'),
    confidence: ConfidenceLevelSchema.default('medium'),
    epistemicClass: EpistemicClassSchema.default('derived-finding'),
    statement: z.string().trim().min(5).max(2000),
    limitations: z.string().trim().max(1000).optional(),
    supportingEvidenceIds: z.array(z.string().min(1).max(128)).max(50).default([]),
  })
  .strict();
export type AddFindingInput = z.infer<typeof AddFindingInputSchema>;

export const GenerateReportInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    title: z.string().trim().min(3).max(180).optional(),
  })
  .strict();
export type GenerateReportInput = z.infer<typeof GenerateReportInputSchema>;

export const ExportReportInputSchema = z
  .object({
    reportId: z.string().min(1).max(128),
    format: z.enum(['json', 'pdf']),
  })
  .strict();
export type ExportReportInput = z.infer<typeof ExportReportInputSchema>;

export const UpdateCaseStatusInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    status: ForensicCaseStatusSchema,
  })
  .strict();
export type UpdateCaseStatusInput = z.infer<typeof UpdateCaseStatusInputSchema>;
