import { z } from 'zod';

/* -------------------------------------------------------------------------- */
/*  AI Provider, Configuration & Capability Contracts                         */
/* -------------------------------------------------------------------------- */

export const AiProviderIdSchema = z.enum(['gemini', 'ollama']);
export type AiProviderId = z.infer<typeof AiProviderIdSchema>;

export const AiThinkingLevelSchema = z.enum(['minimal', 'low', 'medium', 'high']);
export type AiThinkingLevel = z.infer<typeof AiThinkingLevelSchema>;

export const AiCredentialSourceSchema = z.enum(['os-vault', 'env', 'none']);
export type AiCredentialSource = z.infer<typeof AiCredentialSourceSchema>;

export const AiProviderStatusSchema = z.enum(['ready', 'unconfigured', 'unavailable']);
export type AiProviderStatus = z.infer<typeof AiProviderStatusSchema>;

export const AiContextScopeTypeSchema = z.enum([
  'general',
  'operation-run',
  'mission-instance',
  'defensive-investigation',
  'network-lab',
  'forensic-case',
]);
export type AiContextScopeType = z.infer<typeof AiContextScopeTypeSchema>;

export const AiProposalToolIdSchema = z.enum([
  'network-discovery',
  'service-enumeration',
  'http-inspection',
  'dns-inspection',
  'web-security-check',
  'forensic-collect-artifact',
]);
export type AiProposalToolId = z.infer<typeof AiProposalToolIdSchema>;

export const AI_LIMITS = {
  maxQuestionChars: 2000,
  maxContextChars: 24_000,
  requestTimeoutMs: 45_000,
  ollamaProbeTimeoutMs: 2_500,
} as const;

export const AiProviderCapabilitiesSchema = z
  .object({
    providerId: AiProviderIdSchema,
    displayName: z.string().min(1),
    kind: z.enum(['cloud', 'local']),
    isActive: z.boolean(),
    enabled: z.boolean(),
    status: AiProviderStatusSchema,
    selectedModel: z.string().min(1),
    availableModels: z.array(z.string().min(1)),
    endpointUrl: z.string().nullable(),
    thinkingLevel: AiThinkingLevelSchema,
    credentialSource: AiCredentialSourceSchema,
    osEncryptionAvailable: z.boolean(),
    supportsCancellation: z.literal(true),
    supportsStructuredOutput: z.literal(true),
    detail: z.string().min(1),
    checkedAt: z.string().min(1),
  })
  .strict();
export type AiProviderCapabilities = z.infer<typeof AiProviderCapabilitiesSchema>;

export const AiObservedFactRefSchema = z
  .object({
    statement: z.string().min(1).max(600),
    sourceRef: z.string().min(1).max(200),
  })
  .strict();
export type AiObservedFactRef = z.infer<typeof AiObservedFactRefSchema>;

export const AiInterpretationItemSchema = z
  .object({
    statement: z.string().min(1).max(800),
    confidence: z.enum(['low', 'medium', 'high']),
    basis: z.string().min(1).max(400),
  })
  .strict();
export type AiInterpretationItem = z.infer<typeof AiInterpretationItemSchema>;

export const AiRecommendationItemSchema = z
  .object({
    action: z.string().min(1).max(400),
    rationale: z.string().min(1).max(500),
    riskLevel: z.enum(['low', 'medium', 'high']),
  })
  .strict();
export type AiRecommendationItem = z.infer<typeof AiRecommendationItemSchema>;

export const AiStructuredResponseSchema = z
  .object({
    summary: z.string().min(1).max(3000),
    observedFacts: z.array(AiObservedFactRefSchema).max(25),
    interpretations: z.array(AiInterpretationItemSchema).max(20),
    uncertainties: z.array(z.string().min(1).max(400)).max(15),
    recommendations: z.array(AiRecommendationItemSchema).max(15),
  })
  .strict();
export type AiStructuredResponse = z.infer<typeof AiStructuredResponseSchema>;

export const AiActionProposalSchema = z
  .object({
    id: z.string().min(1),
    interactionId: z.string().min(1),
    labId: z.string().min(1),
    targetId: z.string().min(1),
    proposalKind: z.enum(['tool-operation', 'forensic-acquisition']),
    toolId: AiProposalToolIdSchema,
    operationCategory: z.string().min(1),
    parametersJson: z.string(),
    riskLevel: z.enum(['low', 'medium', 'high']),
    rationale: z.string().min(1),
    expectedEffect: z.string().min(1),
    status: z.enum(['proposed', 'submitted-for-approval', 'rejected', 'expired']),
    linkedApprovalId: z.string().nullable(),
    linkedJobId: z.string().nullable(),
    linkedRunId: z.string().nullable(),
    createdAt: z.string().min(1),
    decidedAt: z.string().nullable(),
  })
  .strict();
export type AiActionProposal = z.infer<typeof AiActionProposalSchema>;

export const AiInteractionRecordSchema = z
  .object({
    id: z.string().min(1),
    providerId: AiProviderIdSchema,
    modelName: z.string().min(1),
    mode: z.enum(['assistant', 'report-draft']),
    scopeType: AiContextScopeTypeSchema,
    scopeRefId: z.string().nullable(),
    userPromptRedacted: z.string().min(1),
    redactedContextSummary: z.string().min(1),
    response: AiStructuredResponseSchema.nullable(),
    proposals: z.array(AiActionProposalSchema),
    epistemicLabel: z.enum(['ai-interpretation', 'ai-assisted-draft']),
    status: z.enum(['running', 'completed', 'cancelled', 'failed']),
    errorCode: z.string().nullable(),
    errorMessage: z.string().nullable(),
    createdAt: z.string().min(1),
    completedAt: z.string().nullable(),
  })
  .strict();
export type AiInteractionRecord = z.infer<typeof AiInteractionRecordSchema>;

export const AiReportDraftSchema = z
  .object({
    id: z.string().min(1),
    caseId: z.string().min(1),
    interactionId: z.string().min(1),
    providerId: AiProviderIdSchema,
    modelName: z.string().min(1),
    title: z.string().min(1),
    executiveSummary: z.string().min(1),
    observedFactsRefs: z.array(AiObservedFactRefSchema),
    interpretations: z.array(AiInterpretationItemSchema),
    recommendations: z.array(AiRecommendationItemSchema),
    uncertaintyNotes: z.string().min(1),
    sourceEvidenceIds: z.array(z.string().min(1)),
    epistemicLabel: z.literal('ai-assisted-draft'),
    redacted: z.literal(true),
    createdAt: z.string().min(1),
  })
  .strict();
export type AiReportDraft = z.infer<typeof AiReportDraftSchema>;

/* -------------------------------------------------------------------------- */
/*  IPC Request Contracts (strict; zero raw secret fields permitted)          */
/* -------------------------------------------------------------------------- */

export const ConfigureAiProviderInputSchema = z
  .object({
    providerId: AiProviderIdSchema,
    setActive: z.boolean().optional(),
    enabled: z.boolean().optional(),
    modelName: z.string().min(2).max(120).optional(),
    endpointUrl: z.string().url().max(200).optional(),
    thinkingLevel: AiThinkingLevelSchema.optional(),
  })
  .strict();
export type ConfigureAiProviderInput = z.infer<typeof ConfigureAiProviderInputSchema>;

export const ValidateAiProviderInputSchema = z
  .object({
    providerId: AiProviderIdSchema,
  })
  .strict();
export type ValidateAiProviderInput = z.infer<typeof ValidateAiProviderInputSchema>;

export const AskAiAssistantInputSchema = z
  .object({
    requestId: z.string().min(4).max(128).optional(),
    providerId: AiProviderIdSchema.optional(),
    scopeType: AiContextScopeTypeSchema,
    scopeRefId: z.string().min(1).max(128).optional(),
    question: z.string().min(3).max(AI_LIMITS.maxQuestionChars),
    modelOverride: z.string().min(2).max(120).optional(),
  })
  .strict();
export type AskAiAssistantInput = z.infer<typeof AskAiAssistantInputSchema>;

export const CancelAiRequestInputSchema = z
  .object({
    requestId: z.string().min(4).max(128),
  })
  .strict();
export type CancelAiRequestInput = z.infer<typeof CancelAiRequestInputSchema>;

export const SubmitAiProposalDecisionInputSchema = z
  .object({
    proposalId: z.string().min(1).max(128),
    decision: z.enum(['prepare-approval', 'reject']),
  })
  .strict();
export type SubmitAiProposalDecisionInput = z.infer<typeof SubmitAiProposalDecisionInputSchema>;

export const SubmitAiProposalResultSchema = z
  .object({
    proposal: AiActionProposalSchema,
    preparedTicketKind: z.enum(['tool-operation', 'forensic-acquisition']).nullable(),
    approvalId: z.string().nullable(),
    jobId: z.string().nullable(),
    runId: z.string().nullable(),
    note: z.string().min(1),
  })
  .strict();
export type SubmitAiProposalResult = z.infer<typeof SubmitAiProposalResultSchema>;

export const GenerateAiReportDraftInputSchema = z
  .object({
    caseId: z.string().min(1).max(128),
    providerId: AiProviderIdSchema.optional(),
    focusPrompt: z.string().min(3).max(1000).optional(),
    modelOverride: z.string().min(2).max(120).optional(),
  })
  .strict();
export type GenerateAiReportDraftInput = z.infer<typeof GenerateAiReportDraftInputSchema>;

export const ListAiReportDraftsQuerySchema = z
  .object({
    caseId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type ListAiReportDraftsQuery = z.infer<typeof ListAiReportDraftsQuerySchema>;

export const ListAiInteractionsQuerySchema = z
  .object({
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type ListAiInteractionsQuery = z.infer<typeof ListAiInteractionsQuerySchema>;
