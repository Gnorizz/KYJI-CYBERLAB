import { z } from 'zod';
import type { AiProviderId } from './ai';
import {
  MissionCategorySchema,
  MissionDifficultySchema,
  MissionEnvironmentModeSchema,
  MissionPerspectiveSchema,
  MissionSourceSchema,
} from './mission';

/* -------------------------------------------------------------------------- */
/*  Academy Learning Paths, Courses, Modules, Lessons & Assessments           */
/* -------------------------------------------------------------------------- */

export const AcademyDifficultySchema = z.enum([
  'introductory',
  'intermediate',
  'advanced',
  'expert',
]);
export type AcademyDifficulty = z.infer<typeof AcademyDifficultySchema>;

export const LessonBlockSchema = z.discriminatedUnion('kind', [
  z
    .object({
      kind: z.literal('explanation'),
      heading: z.string().min(2).max(160),
      paragraphs: z.array(z.string().min(5).max(1200)).min(1).max(8),
    })
    .strict(),
  z
    .object({
      kind: z.literal('diagram'),
      title: z.string().min(2).max(160),
      caption: z.string().min(2).max(300),
      asciiDiagram: z.string().min(10).max(2400),
    })
    .strict(),
  z
    .object({
      kind: z.literal('command-example'),
      title: z.string().min(2).max(160),
      language: z.string().min(1).max(32),
      command: z.string().min(1).max(600),
      annotation: z.string().min(2).max(400),
    })
    .strict(),
  z
    .object({
      kind: z.literal('terminal-output'),
      title: z.string().min(2).max(160),
      output: z.string().min(1).max(2400),
      takeaway: z.string().min(2).max(400),
    })
    .strict(),
  z
    .object({
      kind: z.literal('reference-table'),
      title: z.string().min(2).max(160),
      columns: z.array(z.string().min(1).max(64)).min(2).max(6),
      rows: z.array(z.array(z.string().max(240))).min(1).max(16),
    })
    .strict(),
  z
    .object({
      kind: z.literal('glossary-terms'),
      title: z.string().min(2).max(160),
      terms: z
        .array(
          z
            .object({
              term: z.string().min(1).max(80),
              definition: z.string().min(4).max(320),
            })
            .strict(),
        )
        .min(1)
        .max(12),
    })
    .strict(),
]);
export type LessonBlock = z.infer<typeof LessonBlockSchema>;

export const LessonKnowledgeCheckSchema = z
  .object({
    question: z.string().min(5).max(400),
    options: z
      .array(
        z
          .object({
            id: z.string().min(1).max(64),
            label: z.string().min(1).max(240),
          })
          .strict(),
      )
      .min(2)
      .max(6),
    expectedOptionId: z.string().min(1).max(64),
    explanation: z.string().min(5).max(500),
  })
  .strict();
export type LessonKnowledgeCheck = z.infer<typeof LessonKnowledgeCheckSchema>;

export const LessonPracticalRequirementSchema = z
  .object({
    kind: z.enum(['linked-mission-completion', 'structured-verification']),
    title: z.string().min(3).max(160),
    instructions: z.string().min(10).max(600),
    linkedMissionId: z.string().min(1).max(80).nullable(),
    expectedKey: z.string().max(64).nullable(),
    expectedValuePattern: z.string().max(128).nullable(),
  })
  .strict();
export type LessonPracticalRequirement = z.infer<typeof LessonPracticalRequirementSchema>;

export const LessonDefinitionSchema = z
  .object({
    id: z.string().min(2).max(80),
    moduleId: z.string().min(2).max(80),
    order: z.number().int().min(1).max(50),
    title: z.string().min(3).max(160),
    summary: z.string().min(10).max(320),
    estimatedMinutes: z.number().int().min(3).max(120),
    blocks: z.array(LessonBlockSchema).min(1).max(16),
    knowledgeCheck: LessonKnowledgeCheckSchema,
    practicalRequirement: LessonPracticalRequirementSchema.nullable(),
    relatedMissionIds: z.array(z.string().min(1).max(80)).max(6),
  })
  .strict();
export type LessonDefinition = z.infer<typeof LessonDefinitionSchema>;

export const CourseAssessmentQuestionSchema = z
  .object({
    id: z.string().min(2).max(64),
    prompt: z.string().min(5).max(400),
    options: z
      .array(
        z
          .object({
            id: z.string().min(1).max(64),
            label: z.string().min(1).max(240),
          })
          .strict(),
      )
      .min(2)
      .max(6),
    expectedOptionId: z.string().min(1).max(64),
    rationale: z.string().min(5).max(400),
  })
  .strict();
export type CourseAssessmentQuestion = z.infer<typeof CourseAssessmentQuestionSchema>;

export const CourseModuleSchema = z
  .object({
    id: z.string().min(2).max(80),
    order: z.number().int().min(1).max(20),
    title: z.string().min(3).max(140),
    summary: z.string().min(10).max(320),
    lessons: z.array(LessonDefinitionSchema).min(1).max(20),
  })
  .strict();
export type CourseModule = z.infer<typeof CourseModuleSchema>;

/* -------------------------------------------------------------------------- */
/*  Public Lightweight Summary & Lazy-Loaded Detail Views                     */
/* -------------------------------------------------------------------------- */

export const LearningPathSummarySchema = z
  .object({
    id: z.string().min(1),
    title: z.string().min(1),
    subtitle: z.string().min(1),
    description: z.string().min(1),
    difficulty: AcademyDifficultySchema,
    estimatedHours: z.number().positive(),
    courseIds: z.array(z.string()),
    completedCoursesCount: z.number().int().nonnegative(),
    totalCoursesCount: z.number().int().positive(),
    completionPercent: z.number().int().min(0).max(100),
    capabilityNote: z.string().nullable(),
  })
  .strict();
export type LearningPathSummary = z.infer<typeof LearningPathSummarySchema>;

export const CourseSummarySchema = z
  .object({
    id: z.string().min(1),
    pathId: z.string().min(1),
    title: z.string().min(1),
    description: z.string().min(1),
    difficulty: AcademyDifficultySchema,
    estimatedMinutes: z.number().int().positive(),
    prerequisites: z.array(z.string()),
    learningObjectives: z.array(z.string()),
    linkedMissionIds: z.array(z.string()),
    moduleCount: z.number().int().positive(),
    lessonCount: z.number().int().positive(),
    completedLessonsCount: z.number().int().nonnegative(),
    passingScorePercent: z.number().int().min(50).max(100),
    enrolmentStatus: z.enum(['not-enrolled', 'enrolled', 'in-progress', 'completed']),
    bestAssessmentScore: z.number().int().min(0).max(100).nullable(),
    assessmentPassed: z.boolean(),
    prerequisitesMet: z.boolean(),
    missingPrerequisiteTitles: z.array(z.string()),
  })
  .strict();
export type CourseSummary = z.infer<typeof CourseSummarySchema>;

export const LessonProgressSummarySchema = z
  .object({
    lessonId: z.string().min(1),
    moduleId: z.string().min(1),
    order: z.number().int().min(1),
    title: z.string().min(1),
    summary: z.string().min(1),
    estimatedMinutes: z.number().int().positive(),
    hasPracticalRequirement: z.boolean(),
    viewedAt: z.string().nullable(),
    knowledgeCheckPassed: z.boolean(),
    practicalVerified: z.boolean(),
    completed: z.boolean(),
    completedAt: z.string().nullable(),
  })
  .strict();
export type LessonProgressSummary = z.infer<typeof LessonProgressSummarySchema>;

export const CoursePublicAssessmentQuestionSchema = z
  .object({
    id: z.string().min(1),
    prompt: z.string().min(1),
    options: z.array(
      z
        .object({
          id: z.string().min(1),
          label: z.string().min(1),
        })
        .strict(),
    ),
  })
  .strict();
export type CoursePublicAssessmentQuestion = z.infer<typeof CoursePublicAssessmentQuestionSchema>;

export const AssessmentAttemptRecordSchema = z
  .object({
    id: z.string().min(1),
    courseId: z.string().min(1),
    totalQuestions: z.number().int().positive(),
    correctAnswers: z.number().int().nonnegative(),
    scorePercent: z.number().int().min(0).max(100),
    passed: z.boolean(),
    evaluatedAt: z.string().min(1),
  })
  .strict();
export type AssessmentAttemptRecord = z.infer<typeof AssessmentAttemptRecordSchema>;

export const CourseDetailViewSchema = z
  .object({
    summary: CourseSummarySchema,
    modules: z.array(
      z
        .object({
          id: z.string().min(1),
          order: z.number().int().min(1),
          title: z.string().min(1),
          summary: z.string().min(1),
          lessons: z.array(LessonProgressSummarySchema),
        })
        .strict(),
    ),
    assessmentQuestions: z.array(CoursePublicAssessmentQuestionSchema),
    assessmentAttempts: z.array(AssessmentAttemptRecordSchema),
    currentLessonId: z.string().nullable(),
  })
  .strict();
export type CourseDetailView = z.infer<typeof CourseDetailViewSchema>;

export const LessonDetailViewSchema = z
  .object({
    courseId: z.string().min(1),
    courseTitle: z.string().min(1),
    id: z.string().min(1),
    moduleId: z.string().min(1),
    order: z.number().int().min(1),
    title: z.string().min(1),
    summary: z.string().min(1),
    estimatedMinutes: z.number().int().positive(),
    blocks: z.array(LessonBlockSchema),
    knowledgeCheck: z
      .object({
        question: z.string().min(1),
        options: z.array(
          z
            .object({
              id: z.string().min(1),
              label: z.string().min(1),
            })
            .strict(),
        ),
      })
      .strict(),
    practicalRequirement: LessonPracticalRequirementSchema.nullable(),
    relatedMissionIds: z.array(z.string()),
    progress: LessonProgressSummarySchema,
  })
  .strict();
export type LessonDetailView = z.infer<typeof LessonDetailViewSchema>;

export const AcademyAchievementSchema = z
  .object({
    id: z.string().min(1),
    kind: z.enum(['course-completed', 'path-completed', 'mission-completed', 'campaign-completed']),
    refId: z.string().min(1),
    title: z.string().min(1),
    detail: z.string().min(1),
    earnedAt: z.string().min(1),
  })
  .strict();
export type AcademyAchievement = z.infer<typeof AcademyAchievementSchema>;

export const AcademyProgressReportSchema = z
  .object({
    enrolledCourses: z.number().int().nonnegative(),
    completedCourses: z.number().int().nonnegative(),
    totalCourses: z.number().int().nonnegative(),
    completedLessons: z.number().int().nonnegative(),
    totalLessons: z.number().int().nonnegative(),
    passedAssessments: z.number().int().nonnegative(),
    completedMissionsCount: z.number().int().nonnegative(),
    totalMissionsCount: z.number().int().nonnegative(),
    achievements: z.array(AcademyAchievementSchema),
    recentAssessments: z.array(AssessmentAttemptRecordSchema),
    learningPaths: z.array(LearningPathSummarySchema),
  })
  .strict();
export type AcademyProgressReport = z.infer<typeof AcademyProgressReportSchema>;

/* -------------------------------------------------------------------------- */
/*  Connected Adversary & Defender Campaigns                                  */
/* -------------------------------------------------------------------------- */

export const CampaignStageSummarySchema = z
  .object({
    stageOrder: z.number().int().min(1),
    missionId: z.string().min(1),
    missionTitle: z.string().min(1),
    perspective: MissionPerspectiveSchema,
    difficulty: MissionDifficultySchema,
    environmentMode: MissionEnvironmentModeSchema,
    completed: z.boolean(),
    bestScore: z.number().int().nullable(),
    latestInstanceId: z.string().nullable(),
    linkedLabId: z.string().nullable(),
    linkedCaseId: z.string().nullable(),
    linkedInvestigationId: z.string().nullable(),
    evidenceSourceMode: z.enum(['real-persisted-lab', 'controlled-dataset']),
  })
  .strict();
export type CampaignStageSummary = z.infer<typeof CampaignStageSummarySchema>;

export const CampaignSummarySchema = z
  .object({
    id: z.string().min(1),
    codename: z.string().min(1),
    organisation: z.string().min(1),
    summary: z.string().min(1),
    recommendedTemplateId: z.string().nullable(),
    stages: z.array(CampaignStageSummarySchema),
    completedStages: z.number().int().nonnegative(),
    totalStages: z.number().int().positive(),
    realPersistedEvidenceAvailable: z.boolean(),
    persistedEventCount: z.number().int().nonnegative(),
  })
  .strict();
export type CampaignSummary = z.infer<typeof CampaignSummarySchema>;

/* -------------------------------------------------------------------------- */
/*  Mission Authoring, Validation, Versioning & Review Workflow               */
/* -------------------------------------------------------------------------- */

export const AuthoringDraftStatusSchema = z.enum([
  'draft',
  'validation-failed',
  'ready-for-review',
  'approved',
  'published',
  'archived',
]);
export type AuthoringDraftStatus = z.infer<typeof AuthoringDraftStatusSchema>;

export const AuthoringValidationIssueSchema = z
  .object({
    path: z.string().min(1).max(200),
    message: z.string().min(1).max(500),
  })
  .strict();
export type AuthoringValidationIssue = z.infer<typeof AuthoringValidationIssueSchema>;

export const MissionAuthoringDraftRecordSchema = z
  .object({
    id: z.string().min(1),
    missionId: z.string().min(1),
    version: z.string().min(1),
    title: z.string().min(1),
    status: AuthoringDraftStatusSchema,
    definitionJson: z.string().min(2),
    validationErrors: z.array(AuthoringValidationIssueSchema),
    aiGenerated: z.boolean(),
    aiInteractionId: z.string().nullable(),
    authorNotes: z.string(),
    reviewerNotes: z.string(),
    createdBy: z.string().min(1),
    approvedBy: z.string().nullable(),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
    approvedAt: z.string().nullable(),
    publishedAt: z.string().nullable(),
  })
  .strict();
export type MissionAuthoringDraftRecord = z.infer<typeof MissionAuthoringDraftRecordSchema>;

export const MissionAuthoringReviewRecordSchema = z
  .object({
    id: z.string().min(1),
    draftId: z.string().min(1),
    reviewer: z.string().min(1),
    action: z.enum([
      'validate',
      'submit-for-review',
      'request-changes',
      'approve',
      'reject',
      'publish',
      'archive',
    ]),
    validationPassed: z.boolean(),
    notes: z.string(),
    createdAt: z.string().min(1),
  })
  .strict();
export type MissionAuthoringReviewRecord = z.infer<typeof MissionAuthoringReviewRecordSchema>;

export const AuthoredMissionVersionSummarySchema = z
  .object({
    missionId: z.string().min(1),
    version: z.string().min(1),
    draftId: z.string().min(1),
    contentSha256: z.string().length(64),
    sourceClass: z.enum(['user-authored', 'ai-assisted-reviewed']),
    approvedBy: z.string().min(1),
    retired: z.boolean(),
    publishedAt: z.string().min(1),
  })
  .strict();
export type AuthoredMissionVersionSummary = z.infer<typeof AuthoredMissionVersionSummarySchema>;

/* -------------------------------------------------------------------------- */
/*  Narrow IPC Input Schemas                                                  */
/* -------------------------------------------------------------------------- */

export const CourseIdInputSchema = z
  .object({
    courseId: z.string().min(1).max(80),
  })
  .strict();
export type CourseIdInput = z.infer<typeof CourseIdInputSchema>;

export const LessonIdInputSchema = z
  .object({
    courseId: z.string().min(1).max(80),
    lessonId: z.string().min(1).max(80),
  })
  .strict();
export type LessonIdInput = z.infer<typeof LessonIdInputSchema>;

export const SubmitKnowledgeCheckInputSchema = z
  .object({
    courseId: z.string().min(1).max(80),
    lessonId: z.string().min(1).max(80),
    selectedOptionId: z.string().min(1).max(64),
  })
  .strict();
export type SubmitKnowledgeCheckInput = z.infer<typeof SubmitKnowledgeCheckInputSchema>;

export const VerifyLessonPracticalInputSchema = z
  .object({
    courseId: z.string().min(1).max(80),
    lessonId: z.string().min(1).max(80),
    values: z
      .record(z.string().min(1).max(64), z.string().max(256))
      .optional(),
  })
  .strict();
export type VerifyLessonPracticalInput = z.infer<typeof VerifyLessonPracticalInputSchema>;

export const SubmitCourseAssessmentInputSchema = z
  .object({
    courseId: z.string().min(1).max(80),
    answers: z.record(z.string().min(1).max(64), z.string().min(1).max(64)),
  })
  .strict();
export type SubmitCourseAssessmentInput = z.infer<typeof SubmitCourseAssessmentInputSchema>;

export const KnowledgeCheckOutcomeSchema = z
  .object({
    passed: z.boolean(),
    explanation: z.string().min(1),
    lesson: LessonDetailViewSchema,
  })
  .strict();
export type KnowledgeCheckOutcome = z.infer<typeof KnowledgeCheckOutcomeSchema>;

export const AssessmentOutcomeSchema = z
  .object({
    attempt: AssessmentAttemptRecordSchema,
    courseCompleted: z.boolean(),
    feedback: z.array(
      z
        .object({
          questionId: z.string().min(1),
          correct: z.boolean(),
          rationale: z.string().min(1),
        })
        .strict(),
    ),
  })
  .strict();
export type AssessmentOutcome = z.infer<typeof AssessmentOutcomeSchema>;

export const SaveAuthoringDraftInputSchema = z
  .object({
    draftId: z.string().min(1).max(128).optional(),
    missionId: z.string().regex(/^[a-z0-9][a-z0-9-]{2,79}$/),
    version: z.string().regex(/^\d+\.\d+\.\d+$/),
    title: z.string().trim().min(3).max(120),
    definitionJson: z.string().min(2).max(120_000),
    authorNotes: z.string().max(1000).optional(),
  })
  .strict();
export type SaveAuthoringDraftInput = z.infer<typeof SaveAuthoringDraftInputSchema>;

export const AuthoringDraftIdInputSchema = z
  .object({
    draftId: z.string().min(1).max(128),
  })
  .strict();
export type AuthoringDraftIdInput = z.infer<typeof AuthoringDraftIdInputSchema>;

export const ReviewAuthoringDraftInputSchema = z
  .object({
    draftId: z.string().min(1).max(128),
    decision: z.enum(['submit-for-review', 'request-changes', 'approve', 'reject', 'publish', 'archive']),
    notes: z.string().trim().max(1000).optional(),
  })
  .strict();
export type ReviewAuthoringDraftInput = z.infer<typeof ReviewAuthoringDraftInputSchema>;

export const ArchivePublishedVersionInputSchema = z
  .object({
    missionId: z.string().min(1).max(80),
    version: z.string().regex(/^\d+\.\d+\.\d+$/),
  })
  .strict();
export type ArchivePublishedVersionInput = z.infer<typeof ArchivePublishedVersionInputSchema>;

export const GenerateScenarioDraftInputSchema = z
  .object({
    providerId: z.enum(['gemini', 'ollama']).optional(),
    topic: z.string().trim().min(5).max(400),
    category: MissionCategorySchema,
    difficulty: MissionDifficultySchema,
    perspective: MissionPerspectiveSchema,
    environmentMode: MissionEnvironmentModeSchema,
    organisationName: z.string().trim().min(2).max(120).optional(),
  })
  .strict();
export type GenerateScenarioDraftInput = z.infer<typeof GenerateScenarioDraftInputSchema>;

export const GenerateScenarioDraftResultSchema = z
  .object({
    draft: MissionAuthoringDraftRecordSchema,
    aiInteractionId: z.string().min(1),
    providerId: z.enum(['gemini', 'ollama']) as z.ZodType<AiProviderId>,
    modelName: z.string().min(1),
    sourceBadge: z.literal('ai-generated-unreviewed'),
    validationPassed: z.boolean(),
  })
  .strict();
export type GenerateScenarioDraftResult = z.infer<typeof GenerateScenarioDraftResultSchema>;

export type AcademyCurriculumExportSource = z.infer<typeof MissionSourceSchema>;
