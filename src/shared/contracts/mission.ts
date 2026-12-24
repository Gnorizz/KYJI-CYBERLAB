import { z } from 'zod';
import { PublishedPortSpecSchema, TargetResourceLimitsSchema } from './range';
import { TargetTypeSchema } from './execution';

/* -------------------------------------------------------------------------- */
/*  Mission Metadata & Taxonomy                                               */
/* -------------------------------------------------------------------------- */

export const MissionCategorySchema = z.enum([
  'reconnaissance',
  'network-security',
  'web-security',
  'system-security',
  'linux-security',
  'windows-security',
  'identity-access',
  'active-directory',
  'offensive-security',
  'digital-forensics',
  'defensive-investigation',
  'incident-response',
  'threat-intelligence',
  'cloud-security',
  'enterprise-security',
  'security-architecture',
  'security-fundamentals',
]);
export type MissionCategory = z.infer<typeof MissionCategorySchema>;

export const MISSION_CATEGORY_LABELS: Readonly<Record<MissionCategory, string>> = {
  reconnaissance: 'Reconnaissance',
  'network-security': 'Network Security',
  'web-security': 'Web Security',
  'system-security': 'System Security',
  'linux-security': 'Linux Security',
  'windows-security': 'Windows Security',
  'identity-access': 'Identity & Access',
  'active-directory': 'Active Directory',
  'offensive-security': 'Offensive Security',
  'digital-forensics': 'Digital Forensics',
  'defensive-investigation': 'Defensive Investigation',
  'incident-response': 'Incident Response',
  'threat-intelligence': 'Threat Intelligence',
  'cloud-security': 'Cloud Security',
  'enterprise-security': 'Enterprise Security',
  'security-architecture': 'Security Architecture',
  'security-fundamentals': 'Security Fundamentals',
};

export const MissionDifficultySchema = z.enum([
  'introductory',
  'intermediate',
  'advanced',
  'expert',
]);
export type MissionDifficulty = z.infer<typeof MissionDifficultySchema>;

export const MISSION_DIFFICULTY_LABELS: Readonly<Record<MissionDifficulty, string>> = {
  introductory: 'Beginner',
  intermediate: 'Intermediate',
  advanced: 'Advanced',
  expert: 'Expert',
};

export const MissionPerspectiveSchema = z.enum([
  'adversary',
  'defender',
  'purple',
  'architect',
]);
export type MissionPerspective = z.infer<typeof MissionPerspectiveSchema>;

export const MissionAvailabilitySchema = z.enum([
  'available',
  'locked',
  'prerequisites-incomplete',
  'provider-unavailable',
  'unsupported-environment',
  'in-progress',
  'completed',
  'failed',
  'retired',
]);
export type MissionAvailability = z.infer<typeof MissionAvailabilitySchema>;

export const MissionEnvironmentModeSchema = z.enum([
  'fixture-only',
  'docker-lab',
]);
export type MissionEnvironmentMode = z.infer<typeof MissionEnvironmentModeSchema>;

export const MissionResetPolicySchema = z.enum([
  'preserve-history-clean-lab',
  'preserve-history-only',
]);
export type MissionResetPolicy = z.infer<typeof MissionResetPolicySchema>;

/* -------------------------------------------------------------------------- */
/*  Mission Lifecycle & Objective State Machines                              */
/* -------------------------------------------------------------------------- */

export const MissionInstanceStateSchema = z.enum([
  'not-started',
  'preparing',
  'provisioning',
  'ready',
  'running',
  'paused',
  'validating',
  'completed',
  'failed',
  'cancelled',
  'resetting',
  'recovery-required',
]);
export type MissionInstanceState = z.infer<typeof MissionInstanceStateSchema>;

export const ObjectiveKindSchema = z.enum(['primary', 'secondary', 'optional']);
export type ObjectiveKind = z.infer<typeof ObjectiveKindSchema>;

export const ObjectiveStateSchema = z.enum([
  'locked',
  'available',
  'in-progress',
  'validation-pending',
  'completed',
  'failed',
  'skipped',
]);
export type ObjectiveState = z.infer<typeof ObjectiveStateSchema>;

export const ValidationVerdictSchema = z.enum([
  'verified',
  'rejected',
  'inconclusive',
  'unavailable',
  'invalid-evidence',
]);
export type ValidationVerdict = z.infer<typeof ValidationVerdictSchema>;

export const EvidenceTrustClassSchema = z.enum([
  'controlled-fixture',
  'user-submission',
  'trusted-lab-metadata',
  'provider-fact',
  'tool-observation',
  'defensive-observation',
  'validation-record',
]);
export type EvidenceTrustClass = z.infer<typeof EvidenceTrustClassSchema>;

/* -------------------------------------------------------------------------- */
/*  Data-Only Challenge Interaction & Validation Schemas                      */
/* -------------------------------------------------------------------------- */

export const ChoiceOptionSchema = z
  .object({
    id: z.string().min(1).max(64),
    label: z.string().min(1).max(240),
  })
  .strict();
export type ChoiceOption = z.infer<typeof ChoiceOptionSchema>;

export const StructuredFieldSpecSchema = z
  .object({
    key: z.string().regex(/^[a-zA-Z0-9_]{1,48}$/),
    label: z.string().min(1).max(120),
    inputKind: z.enum(['text', 'number', 'select']),
    placeholder: z.string().max(120).optional(),
    maxLength: z.number().int().min(1).max(256).optional(),
    options: z.array(ChoiceOptionSchema).max(20).optional(),
  })
  .strict();
export type StructuredFieldSpec = z.infer<typeof StructuredFieldSpecSchema>;

export const ChallengeFixtureDataSchema = z
  .object({
    label: z.string().min(1).max(120),
    disclaimer: z.string().min(1).max(300),
    format: z.enum(['table', 'json-lines', 'config-text', 'topology']),
    content: z.string().min(1).max(16_384),
  })
  .strict();
export type ChallengeFixtureData = z.infer<typeof ChallengeFixtureDataSchema>;

export const ChallengeInteractionSpecSchema = z
  .object({
    interactionType: z.enum([
      'single-choice',
      'multi-choice',
      'structured-fields',
      'text-answer',
      'lab-state-check',
      'config-inspection',
      'topology-inspection',
      'target-metadata-inspection',
      'tool-operation-check',
      'defensive-triage-check',
      'forensic-case-check',
      'environment-topology-check',
    ]),
    prompt: z.string().min(5).max(800),
    options: z.array(ChoiceOptionSchema).max(24).optional(),
    fields: z.array(StructuredFieldSpecSchema).max(12).optional(),
    maxTextLength: z.number().int().min(1).max(512).optional(),
    fixture: ChallengeFixtureDataSchema.optional(),
  })
  .strict();
export type ChallengeInteractionSpec = z.infer<typeof ChallengeInteractionSpecSchema>;

export const ValidationConditionSchema = z.discriminatedUnion('kind', [
  z
    .object({
      kind: z.literal('exact-choice'),
      expectedOptionId: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      kind: z.literal('multi-choice-set'),
      expectedOptionIds: z.array(z.string().min(1).max(64)).min(1).max(24),
    })
    .strict(),
  z
    .object({
      kind: z.literal('structured-kv'),
      expected: z.record(
        z.string().min(1).max(48),
        z.object({
          match: z.enum(['exact', 'case-insensitive', 'number-exact', 'number-range']),
          value: z.union([z.string().max(256), z.number()]).optional(),
          min: z.number().optional(),
          max: z.number().optional(),
        }).strict(),
      ),
    })
    .strict(),
  z
    .object({
      kind: z.literal('text-token-match'),
      requiredTokens: z.array(z.string().min(1).max(80)).min(1).max(12),
      caseSensitive: z.boolean(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('trusted-lab-hardening-check'),
      requireInternalNetwork: z.boolean(),
      requireCapDropAll: z.boolean(),
      requireNoNewPrivileges: z.boolean(),
      requireReadOnlyRootFs: z.boolean(),
      requireLoopbackPortsOnly: z.boolean(),
      requireRunningState: z.boolean().optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('trusted-operation-evidence-check'),
      requiredToolId: z.enum([
        'network-discovery',
        'service-enumeration',
        'http-inspection',
        'dns-inspection',
        'web-security-check',
      ]),
      requireCompletedStatus: z.boolean().default(true),
      requireEvidenceRecord: z.boolean().default(true),
      minDiscoveredHosts: z.number().int().nonnegative().optional(),
      minObservedServices: z.number().int().nonnegative().optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('trusted-defensive-state-check'),
      requiredRuleId: z.string().min(1).max(128).optional(),
      requireAlertStatusIn: z
        .array(
          z.enum([
            'new',
            'acknowledged',
            'investigating',
            'resolved',
            'false-positive',
            'reopened',
          ]),
        )
        .min(1)
        .max(6)
        .optional(),
      requireMinEvents: z.number().int().nonnegative().optional(),
      requireInvestigationExists: z.boolean().optional(),
      requireMinInvestigationFindings: z.number().int().nonnegative().optional(),
      requireResponseActionCompleted: z.string().min(1).max(64).optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('trusted-forensic-case-check'),
      requireMinEvidence: z.number().int().nonnegative().optional(),
      requireVerifiedIntegrity: z.boolean().optional(),
      requireMinIocMatches: z.number().int().nonnegative().optional(),
      requireMinFindings: z.number().int().nonnegative().optional(),
      requireGeneratedReport: z.boolean().optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('trusted-environment-topology-check'),
      requireMinNetworks: z.number().int().nonnegative().optional(),
      requireMinRunningTargets: z.number().int().nonnegative().optional(),
      requireVerifiedTopology: z.boolean().optional(),
    })
    .strict(),
]);
export type ValidationCondition = z.infer<typeof ValidationConditionSchema>;

export const ObjectiveValidationRuleSchema = z
  .object({
    validatorType: z.enum([
      'choice-validator',
      'structured-data-validator',
      'text-response-validator',
      'lab-hardening-validator',
      'operation-evidence-validator',
      'defensive-state-validator',
      'forensic-case-validator',
      'environment-topology-validator',
      'composite-validator',
    ]),
    validatorVersion: z.string().regex(/^\d+\.\d+\.\d+$/),
    trustLevel: EvidenceTrustClassSchema,
    mode: z.enum(['all']),
    conditions: z.array(ValidationConditionSchema).min(1).max(6),
    failureBehaviour: z.enum(['reject-allow-retry', 'fail-after-max-attempts']),
    maxAttempts: z.number().int().min(1).max(25).optional(),
  })
  .strict();
export type ObjectiveValidationRule = z.infer<typeof ObjectiveValidationRuleSchema>;

/* -------------------------------------------------------------------------- */
/*  Mission Definition Schema (Data Only — Zero Executable Content)           */
/* -------------------------------------------------------------------------- */

export const MissionHintSpecSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9][a-z0-9_-]{1,63}$/),
    objectiveId: z.string().regex(/^[a-z0-9][a-z0-9_-]{1,63}$/),
    level: z.number().int().min(1).max(5),
    title: z.string().min(2).max(120),
    content: z.string().min(5).max(800),
    scorePenalty: z.number().int().min(0).max(500),
  })
  .strict();
export type MissionHintSpec = z.infer<typeof MissionHintSpecSchema>;

export const MissionEvidenceRequirementSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9][a-z0-9_-]{1,63}$/),
    evidenceType: z.enum([
      'challenge-submission',
      'lab-inspection',
      'structured-observation',
      'validation-result',
      'fixture-reference',
    ]),
    description: z.string().min(3).max(240),
    requiredTrustClass: EvidenceTrustClassSchema,
  })
  .strict();
export type MissionEvidenceRequirement = z.infer<typeof MissionEvidenceRequirementSchema>;

export const MissionObjectiveDefSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9][a-z0-9_-]{1,63}$/),
    title: z.string().min(2).max(140),
    description: z.string().min(5).max(600),
    kind: ObjectiveKindSchema,
    order: z.number().int().min(1).max(50),
    dependsOn: z.array(z.string().min(1).max(64)).max(10),
    points: z.number().int().min(0).max(1000),
    allowSkip: z.boolean(),
    interaction: ChallengeInteractionSpecSchema,
    validation: ObjectiveValidationRuleSchema,
    evidenceRequirements: z.array(MissionEvidenceRequirementSchema).max(6),
  })
  .strict();
export type MissionObjectiveDef = z.infer<typeof MissionObjectiveDefSchema>;

export const MissionRequiredTargetSpecSchema = z
  .object({
    role: z.string().min(2).max(64),
    name: z.string().min(2).max(100),
    targetType: TargetTypeSchema,
    imageReference: z.string().min(1).max(256),
    ipAddress: z.string().min(7).max(64),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(16),
    resourceLimits: TargetResourceLimitsSchema,
    readOnlyRootFs: z.boolean(),
  })
  .strict();
export type MissionRequiredTargetSpec = z.infer<typeof MissionRequiredTargetSpecSchema>;

export const MissionRequiredLabSpecSchema = z
  .object({
    providerId: z.literal('docker'),
    subnetCidr: z.string().min(7).max(64),
    allowInternet: z.literal(false),
    hostNetwork: z.literal(false),
    requireReadOnlyRootFs: z.boolean(),
    publishedPorts: z.array(PublishedPortSpecSchema).max(4).optional(),
    targets: z.array(MissionRequiredTargetSpecSchema).min(1).max(4),
    expectedEnvironmentState: z.enum(['ready', 'running']),
  })
  .strict();
export type MissionRequiredLabSpec = z.infer<typeof MissionRequiredLabSpecSchema>;

export const MissionScoringRulesSchema = z
  .object({
    maxScore: z.number().int().min(10).max(10_000),
    passingScore: z.number().int().min(0).max(10_000),
    minScoreFloor: z.number().int().min(0).max(1000),
    hintPenaltyCap: z.number().int().min(0).max(5000),
    evidenceQualityBonus: z.number().int().min(0).max(500),
    requireAllPrimaryObjectives: z.boolean(),
  })
  .strict();
export type MissionScoringRules = z.infer<typeof MissionScoringRulesSchema>;

export const MissionCompletionCriteriaSchema = z
  .object({
    requireAllPrimaryObjectives: z.boolean(),
    minSecondaryObjectives: z.number().int().min(0).max(20),
    requirePassingScore: z.boolean(),
    requireVerifiedLabState: z.boolean(),
  })
  .strict();
export type MissionCompletionCriteria = z.infer<typeof MissionCompletionCriteriaSchema>;

export const MissionIntelligencePackageSchema = z
  .object({
    organisation: z.string().min(2).max(160),
    department: z.string().min(2).max(160),
    targetSystems: z.array(z.string().min(2).max(160)).min(1).max(12),
    networkSegments: z.array(z.string().min(2).max(160)).min(1).max(8),
    operationalConstraints: z.array(z.string().min(3).max(240)).min(1).max(8),
    briefRef: z.string().min(2).max(64),
  })
  .strict();
export type MissionIntelligencePackage = z.infer<typeof MissionIntelligencePackageSchema>;

export const MissionSourceSchema = z.enum([
  'kyji-bundled',
  'user-authored',
  'ai-assisted-reviewed',
]);
export type MissionSource = z.infer<typeof MissionSourceSchema>;

export const MissionDefinitionSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9][a-z0-9-]{2,79}$/),
    version: z.string().regex(/^\d+\.\d+\.\d+$/),
    title: z.string().min(3).max(120),
    shortDescription: z.string().min(10).max(260),
    scenarioNarrative: z.string().min(20).max(4000),
    category: MissionCategorySchema,
    difficulty: MissionDifficultySchema,
    estimatedMinutes: z.number().int().min(1).max(240),
    learningObjectives: z.array(z.string().min(5).max(240)).min(1).max(10),
    environmentMode: MissionEnvironmentModeSchema,
    requiredCapabilities: z.array(z.string().min(1).max(64)).max(12),
    prerequisites: z.array(z.string().min(1).max(80)).max(10),
    requiredLab: MissionRequiredLabSpecSchema.nullable(),
    objectives: z.array(MissionObjectiveDefSchema).min(1).max(20),
    hints: z.array(MissionHintSpecSchema).max(40),
    scoringRules: MissionScoringRulesSchema,
    completionCriteria: MissionCompletionCriteriaSchema,
    resetPolicy: MissionResetPolicySchema,
    author: z.string().min(2).max(120),
    source: MissionSourceSchema,
    perspective: MissionPerspectiveSchema.optional(),
    campaignId: z.string().min(2).max(80).optional(),
    campaignStage: z.number().int().min(1).max(20).optional(),
    linkedFollowUpMissionId: z.string().min(2).max(80).optional(),
    organisationName: z.string().min(2).max(140).optional(),
    intelligencePackage: MissionIntelligencePackageSchema.optional(),
    environmentTemplateId: z.string().min(2).max(80).optional(),
    retired: z.boolean().optional(),
    contentSha256: z.string().regex(/^[a-f0-9]{64}$/),
  })
  .strict();
export type MissionDefinition = z.infer<typeof MissionDefinitionSchema>;

/* -------------------------------------------------------------------------- */
/*  Runtime Views (Catalogue, Active Instance, Evidence, Score, History)      */
/* -------------------------------------------------------------------------- */

export const MissionPublicHintSchema = z
  .object({
    id: z.string().min(1),
    objectiveId: z.string().min(1),
    level: z.number().int().min(1),
    title: z.string().min(1),
    scorePenalty: z.number().int().nonnegative(),
    revealed: z.boolean(),
    content: z.string().nullable(),
    revealedAt: z.string().nullable(),
  })
  .strict();
export type MissionPublicHint = z.infer<typeof MissionPublicHintSchema>;

export const MissionPublicObjectiveDefSchema = z
  .object({
    id: z.string().min(1),
    title: z.string().min(1),
    description: z.string().min(1),
    kind: ObjectiveKindSchema,
    order: z.number().int().min(1),
    dependsOn: z.array(z.string()),
    points: z.number().int().nonnegative(),
    allowSkip: z.boolean(),
    interaction: ChallengeInteractionSpecSchema,
    validatorType: z.string().min(1),
    validatorVersion: z.string().min(1),
    trustLevel: EvidenceTrustClassSchema,
    maxAttempts: z.number().int().nullable(),
    evidenceRequirements: z.array(MissionEvidenceRequirementSchema),
  })
  .strict();
export type MissionPublicObjectiveDef = z.infer<typeof MissionPublicObjectiveDefSchema>;

export const MissionCatalogueItemSchema = z
  .object({
    id: z.string().min(1),
    version: z.string().min(1),
    title: z.string().min(1),
    shortDescription: z.string().min(1),
    category: MissionCategorySchema,
    difficulty: MissionDifficultySchema,
    estimatedMinutes: z.number().int().positive(),
    environmentMode: MissionEnvironmentModeSchema,
    availability: MissionAvailabilitySchema,
    availabilityReason: z.string().min(1).max(300),
    prerequisites: z.array(z.string()),
    requiredCapabilities: z.array(z.string()),
    objectiveCount: z.number().int().positive(),
    maxScore: z.number().int().positive(),
    passingScore: z.number().int().nonnegative(),
    activeInstanceId: z.string().nullable(),
    completedCount: z.number().int().nonnegative(),
    bestScore: z.number().int().nullable(),
    source: MissionSourceSchema.optional(),
    perspective: MissionPerspectiveSchema.optional(),
    campaignId: z.string().nullable().optional(),
    campaignStage: z.number().int().nullable().optional(),
    linkedFollowUpMissionId: z.string().nullable().optional(),
    organisationName: z.string().nullable().optional(),
  })
  .strict();
export type MissionCatalogueItem = z.infer<typeof MissionCatalogueItemSchema>;

export const MissionDetailSchema = z
  .object({
    id: z.string().min(1),
    version: z.string().min(1),
    title: z.string().min(1),
    shortDescription: z.string().min(1),
    scenarioNarrative: z.string().min(1),
    category: MissionCategorySchema,
    difficulty: MissionDifficultySchema,
    estimatedMinutes: z.number().int().positive(),
    learningObjectives: z.array(z.string()),
    environmentMode: MissionEnvironmentModeSchema,
    requiredCapabilities: z.array(z.string()),
    prerequisites: z.array(z.string()),
    requiredLab: MissionRequiredLabSpecSchema.nullable(),
    objectives: z.array(MissionPublicObjectiveDefSchema),
    hintSummaries: z.array(
      z.object({
        id: z.string().min(1),
        objectiveId: z.string().min(1),
        level: z.number().int().min(1),
        title: z.string().min(1),
        scorePenalty: z.number().int().nonnegative(),
      }).strict(),
    ),
    scoringRules: MissionScoringRulesSchema,
    completionCriteria: MissionCompletionCriteriaSchema,
    resetPolicy: MissionResetPolicySchema,
    author: z.string().min(1),
    source: MissionSourceSchema,
    perspective: MissionPerspectiveSchema.nullable().optional(),
    campaignId: z.string().nullable().optional(),
    campaignStage: z.number().int().nullable().optional(),
    linkedFollowUpMissionId: z.string().nullable().optional(),
    organisationName: z.string().nullable().optional(),
    intelligencePackage: MissionIntelligencePackageSchema.nullable().optional(),
    environmentTemplateId: z.string().nullable().optional(),
    contentSha256: z.string().length(64),
    availability: MissionAvailabilitySchema,
    availabilityReason: z.string().min(1),
    activeInstanceId: z.string().nullable(),
    completedCount: z.number().int().nonnegative(),
    bestScore: z.number().int().nullable(),
  })
  .strict();
export type MissionDetail = z.infer<typeof MissionDetailSchema>;

export const ObjectiveScoreContributionSchema = z
  .object({
    objectiveId: z.string().min(1),
    title: z.string().min(1),
    kind: ObjectiveKindSchema,
    state: ObjectiveStateSchema,
    pointsEarned: z.number().int().nonnegative(),
    pointsAvailable: z.number().int().nonnegative(),
  })
  .strict();
export type ObjectiveScoreContribution = z.infer<typeof ObjectiveScoreContributionSchema>;

export const ScoreBreakdownSchema = z
  .object({
    pointsEarned: z.number().int().nonnegative(),
    pointsAvailable: z.number().int().positive(),
    hintDeductions: z.number().int().nonnegative(),
    evidenceBonus: z.number().int().nonnegative(),
    otherAdjustments: z.number().int(),
    finalScore: z.number().int().nonnegative(),
    passingScore: z.number().int().nonnegative(),
    passed: z.boolean(),
    objectiveContributions: z.array(ObjectiveScoreContributionSchema),
    calculatedAt: z.string().min(1),
  })
  .strict();
export type ScoreBreakdown = z.infer<typeof ScoreBreakdownSchema>;

export const EvidenceItemSchema = z
  .object({
    id: z.string().min(1),
    instanceId: z.string().min(1),
    objectiveId: z.string().nullable(),
    evidenceType: z.string().min(1),
    source: z.string().min(1),
    trustClass: EvidenceTrustClassSchema,
    validationStatus: ValidationVerdictSchema,
    contentHash: z.string().length(64),
    summary: z.string().min(1).max(400),
    createdAt: z.string().min(1),
  })
  .strict();
export type EvidenceItem = z.infer<typeof EvidenceItemSchema>;

export const ValidationRecordSchema = z
  .object({
    id: z.string().min(1),
    instanceId: z.string().min(1),
    objectiveId: z.string().min(1),
    validatorType: z.string().min(1),
    validatorVersion: z.string().min(1),
    trustLevel: EvidenceTrustClassSchema,
    verdict: ValidationVerdictSchema,
    scoreAwarded: z.number().int().nonnegative(),
    reason: z.string().min(1).max(500),
    evidenceRefs: z.array(z.string()),
    inputDigest: z.string().length(64),
    evaluatedAt: z.string().min(1),
  })
  .strict();
export type ValidationRecord = z.infer<typeof ValidationRecordSchema>;

export const ObjectiveProgressViewSchema = z
  .object({
    objectiveId: z.string().min(1),
    title: z.string().min(1),
    description: z.string().min(1),
    kind: ObjectiveKindSchema,
    order: z.number().int().min(1),
    dependsOn: z.array(z.string()),
    points: z.number().int().nonnegative(),
    allowSkip: z.boolean(),
    state: ObjectiveStateSchema,
    attempts: z.number().int().nonnegative(),
    maxAttempts: z.number().int().nullable(),
    completedAt: z.string().nullable(),
    failureReason: z.string().nullable(),
    interaction: ChallengeInteractionSpecSchema,
    lastValidation: ValidationRecordSchema.nullable(),
    hints: z.array(MissionPublicHintSchema),
  })
  .strict();
export type ObjectiveProgressView = z.infer<typeof ObjectiveProgressViewSchema>;

export const MissionInstanceSummarySchema = z
  .object({
    id: z.string().min(1),
    missionId: z.string().min(1),
    missionVersion: z.string().min(1),
    missionTitle: z.string().min(1),
    category: MissionCategorySchema,
    difficulty: MissionDifficultySchema,
    environmentMode: MissionEnvironmentModeSchema,
    state: MissionInstanceStateSchema,
    labId: z.string().nullable(),
    owner: z.string().min(1),
    startedAt: z.string().min(1),
    updatedAt: z.string().min(1),
    completedAt: z.string().nullable(),
    durationMs: z.number().int().nonnegative().nullable(),
    failureReason: z.string().nullable(),
    recoveryDetail: z.string().nullable(),
    score: ScoreBreakdownSchema.nullable(),
    completedObjectives: z.number().int().nonnegative(),
    totalObjectives: z.number().int().positive(),
    hintsUsed: z.number().int().nonnegative(),
  })
  .strict();
export type MissionInstanceSummary = z.infer<typeof MissionInstanceSummarySchema>;

export const MissionInstanceDetailSchema = MissionInstanceSummarySchema.extend({
  scenarioNarrative: z.string().min(1),
  learningObjectives: z.array(z.string()),
  requiredLab: MissionRequiredLabSpecSchema.nullable(),
  labStatusSummary: z
    .object({
      labId: z.string(),
      lifecycleState: z.string(),
      providerState: z.string(),
      verificationStatus: z.string(),
      subnetCidr: z.string().nullable(),
      openIssueCount: z.number().int().nonnegative(),
    })
    .nullable(),
  objectives: z.array(ObjectiveProgressViewSchema),
  evidence: z.array(EvidenceItemSchema),
  validations: z.array(ValidationRecordSchema),
}).strict();
export type MissionInstanceDetail = z.infer<typeof MissionInstanceDetailSchema>;

/* -------------------------------------------------------------------------- */
/*  Narrow IPC Input Schemas (Zero client-supplied scores/booleans/actors)    */
/* -------------------------------------------------------------------------- */

export const MissionCatalogueQuerySchema = z
  .object({
    search: z.string().max(120).optional(),
    category: MissionCategorySchema.optional(),
    difficulty: MissionDifficultySchema.optional(),
    availability: MissionAvailabilitySchema.optional(),
  })
  .strict();
export type MissionCatalogueQuery = z.infer<typeof MissionCatalogueQuerySchema>;

export const MissionIdInputSchema = z
  .object({
    missionId: z.string().min(1).max(80),
  })
  .strict();
export type MissionIdInput = z.infer<typeof MissionIdInputSchema>;

export const MissionInstanceIdInputSchema = z
  .object({
    instanceId: z.string().min(1).max(128),
  })
  .strict();
export type MissionInstanceIdInput = z.infer<typeof MissionInstanceIdInputSchema>;

export const StartMissionInputSchema = z
  .object({
    missionId: z.string().min(1).max(80),
    existingLabId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type StartMissionInput = z.infer<typeof StartMissionInputSchema>;

export const ChallengeSubmissionPayloadSchema = z.discriminatedUnion('interactionType', [
  z
    .object({
      interactionType: z.literal('single-choice'),
      selectedOptionId: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('multi-choice'),
      selectedOptionIds: z.array(z.string().min(1).max(64)).min(1).max(24),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('structured-fields'),
      values: z.record(
        z.string().regex(/^[a-zA-Z0-9_]{1,48}$/),
        z.union([z.string().max(256), z.number().finite()]),
      ),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('text-answer'),
      answer: z.string().min(1).max(512),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('lab-state-check'),
      note: z.string().max(240).optional(),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('config-inspection'),
      selectedOptionId: z.string().min(1).max(64).optional(),
      values: z
        .record(
          z.string().regex(/^[a-zA-Z0-9_]{1,48}$/),
          z.union([z.string().max(256), z.number().finite()]),
        )
        .optional(),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('topology-inspection'),
      selectedOptionId: z.string().min(1).max(64).optional(),
      selectedOptionIds: z.array(z.string().min(1).max(64)).max(24).optional(),
      values: z
        .record(
          z.string().regex(/^[a-zA-Z0-9_]{1,48}$/),
          z.union([z.string().max(256), z.number().finite()]),
        )
        .optional(),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('target-metadata-inspection'),
      note: z.string().max(240).optional(),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('tool-operation-check'),
      runId: z.string().min(1).max(128).optional(),
      note: z.string().max(240).optional(),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('defensive-triage-check'),
      investigationId: z.string().min(1).max(128).optional(),
      alertId: z.string().min(1).max(128).optional(),
      note: z.string().max(240).optional(),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('forensic-case-check'),
      caseId: z.string().min(1).max(128).optional(),
      note: z.string().max(240).optional(),
    })
    .strict(),
  z
    .object({
      interactionType: z.literal('environment-topology-check'),
      environmentId: z.string().min(1).max(128).optional(),
      note: z.string().max(240).optional(),
    })
    .strict(),
]);
export type ChallengeSubmissionPayload = z.infer<typeof ChallengeSubmissionPayloadSchema>;

export const SubmitChallengeInputSchema = z
  .object({
    instanceId: z.string().min(1).max(128),
    objectiveId: z.string().min(1).max(64),
    submission: ChallengeSubmissionPayloadSchema,
  })
  .strict();
export type SubmitChallengeInput = z.infer<typeof SubmitChallengeInputSchema>;

export const RevealHintInputSchema = z
  .object({
    instanceId: z.string().min(1).max(128),
    hintId: z.string().min(1).max(64),
  })
  .strict();
export type RevealHintInput = z.infer<typeof RevealHintInputSchema>;

export const CancelMissionInputSchema = z
  .object({
    instanceId: z.string().min(1).max(128),
    reason: z.string().min(1).max(300).optional(),
  })
  .strict();
export type CancelMissionInput = z.infer<typeof CancelMissionInputSchema>;

export const ResetMissionInputSchema = z
  .object({
    instanceId: z.string().min(1).max(128),
    confirmReset: z.literal(true),
  })
  .strict();
export type ResetMissionInput = z.infer<typeof ResetMissionInputSchema>;

export const SkipObjectiveInputSchema = z
  .object({
    instanceId: z.string().min(1).max(128),
    objectiveId: z.string().min(1).max(64),
  })
  .strict();
export type SkipObjectiveInput = z.infer<typeof SkipObjectiveInputSchema>;

export const SubmitChallengeOutcomeSchema = z
  .object({
    validation: ValidationRecordSchema,
    evidenceIds: z.array(z.string()),
    instance: MissionInstanceDetailSchema,
  })
  .strict();
export type SubmitChallengeOutcome = z.infer<typeof SubmitChallengeOutcomeSchema>;

export const RevealHintOutcomeSchema = z
  .object({
    hint: MissionPublicHintSchema,
    instance: MissionInstanceDetailSchema,
  })
  .strict();
export type RevealHintOutcome = z.infer<typeof RevealHintOutcomeSchema>;

export const MissionHistoryQuerySchema = z
  .object({
    missionId: z.string().min(1).max(80).optional(),
    limit: z.number().int().min(1).max(100).optional(),
  })
  .strict();
export type MissionHistoryQuery = z.infer<typeof MissionHistoryQuerySchema>;

/* -------------------------------------------------------------------------- */
/*  Explicit Legal Transition Maps                                            */
/* -------------------------------------------------------------------------- */

export const ALLOWED_MISSION_TRANSITIONS: Readonly<
  Record<MissionInstanceState, readonly MissionInstanceState[]>
> = {
  'not-started': ['preparing', 'ready', 'cancelled'],
  preparing: ['provisioning', 'ready', 'running', 'failed', 'cancelled', 'recovery-required'],
  provisioning: ['ready', 'running', 'failed', 'cancelled', 'recovery-required'],
  ready: ['running', 'validating', 'cancelled', 'resetting', 'recovery-required'],
  running: ['paused', 'validating', 'completed', 'failed', 'cancelled', 'resetting', 'recovery-required'],
  paused: ['running', 'cancelled', 'resetting', 'recovery-required'],
  validating: ['running', 'completed', 'failed', 'recovery-required'],
  completed: ['resetting'],
  failed: ['resetting', 'recovery-required'],
  cancelled: ['resetting'],
  resetting: ['not-started', 'cancelled', 'failed', 'recovery-required'],
  'recovery-required': ['ready', 'running', 'failed', 'cancelled', 'resetting'],
};

export const ALLOWED_OBJECTIVE_TRANSITIONS: Readonly<
  Record<ObjectiveState, readonly ObjectiveState[]>
> = {
  locked: ['available'],
  available: ['in-progress', 'validation-pending', 'completed', 'failed', 'skipped'],
  'in-progress': ['validation-pending', 'completed', 'failed', 'skipped'],
  'validation-pending': ['in-progress', 'completed', 'failed'],
  completed: [],
  failed: [],
  skipped: [],
};

export function canTransitionMission(
  from: MissionInstanceState,
  to: MissionInstanceState,
): boolean {
  return ALLOWED_MISSION_TRANSITIONS[from].includes(to);
}

export function canTransitionObjective(
  from: ObjectiveState,
  to: ObjectiveState,
): boolean {
  return ALLOWED_OBJECTIVE_TRANSITIONS[from].includes(to);
}
