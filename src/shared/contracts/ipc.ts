import { z } from 'zod';
import {
  AppInfoSchema,
  BackupRecordSchema,
  LogEntrySchema,
  LogsQuerySchema,
  SystemReadinessSchema,
  type AppInfo,
  type BackupRecord,
  type LogEntry,
  type LogsQuery,
  type SystemReadiness,
} from './app';
import { type IpcResult } from './errors';
import {
  AppSettingsPatchSchema,
  AppSettingsSchema,
  type AppSettings,
  type AppSettingsPatch,
} from './settings';

import {
  ApprovalDecisionInputSchema,
  ApprovalRecordSchema,
  ApprovalsQuerySchema,
  AuditEventSchema,
  AuditQuerySchema,
  CancelJobInputSchema,
  ExecutionJobSchema,
  ExecutionSystemStatusSchema,
  JobsQuerySchema,
  type ApprovalDecisionInput,
  type ApprovalRecord,
  type ApprovalsQuery,
  type AuditEvent,
  type AuditQuery,
  type CancelJobInput,
  type ExecutionJob,
  type ExecutionSystemStatus,
  type JobsQuery,
} from './execution';
import {
  ConfirmLabActionInputSchema,
  CreateManagedLabInputSchema,
  LabActionApprovalTicketSchema,
  LabActionOutcomeSchema,
  LabIdInputSchema,
  ManagedLabDetailSchema,
  ManagedLabSummarySchema,
  ProviderStatusSchema,
  ReconciliationReportSchema,
  RemoveOrphanInputSchema,
  RequestLabActionInputSchema,
  type ConfirmLabActionInput,
  type CreateManagedLabInput,
  type LabActionApprovalTicket,
  type LabActionOutcome,
  type LabIdInput,
  type ManagedLabDetail,
  type ManagedLabSummary,
  type ProviderStatus,
  type ReconciliationReport,
  type RemoveOrphanInput,
  type RequestLabActionInput,
} from './range';
import {
  CancelMissionInputSchema,
  MissionCatalogueItemSchema,
  MissionCatalogueQuerySchema,
  MissionDetailSchema,
  MissionHistoryQuerySchema,
  MissionIdInputSchema,
  MissionInstanceDetailSchema,
  MissionInstanceIdInputSchema,
  MissionInstanceSummarySchema,
  ResetMissionInputSchema,
  RevealHintInputSchema,
  RevealHintOutcomeSchema,
  SkipObjectiveInputSchema,
  StartMissionInputSchema,
  SubmitChallengeInputSchema,
  SubmitChallengeOutcomeSchema,
  type CancelMissionInput,
  type MissionCatalogueItem,
  type MissionCatalogueQuery,
  type MissionDetail,
  type MissionHistoryQuery,
  type MissionIdInput,
  type MissionInstanceDetail,
  type MissionInstanceIdInput,
  type MissionInstanceSummary,
  type ResetMissionInput,
  type RevealHintInput,
  type RevealHintOutcome,
  type SkipObjectiveInput,
  type StartMissionInput,
  type SubmitChallengeInput,
  type SubmitChallengeOutcome,
} from './mission';
import {
  CancelOperationInputSchema,
  CheckCapabilitiesInputSchema,
  CloseLabSessionInputSchema,
  ConfirmOperationInputSchema,
  ConfirmSessionCommandInputSchema,
  ConfirmSessionCommandResultSchema,
  ConfirmSessionOpenInputSchema,
  ConfirmSessionOpenResultSchema,
  DiscoveriesQuerySchema,
  LabDiscoveriesReportSchema,
  LabSessionSummarySchema,
  ListLabSessionsQuerySchema,
  OperationApprovalTicketSchema,
  OperationEvidenceQuerySchema,
  OperationEvidenceRecordSchema,
  OperationIdInputSchema,
  OperationalRunDetailSchema,
  OperationalRunSummarySchema,
  OperationsQuerySchema,
  RequestOperationInputSchema,
  RequestSessionCommandInputSchema,
  RequestSessionCommandResultSchema,
  RequestSessionOpenInputSchema,
  SessionOpenApprovalTicketSchema,
  ToolCapabilityReportSchema,
  ToolDefinitionPublicSchema,
  type CancelOperationInput,
  type CheckCapabilitiesInput,
  type CloseLabSessionInput,
  type ConfirmOperationInput,
  type ConfirmSessionCommandInput,
  type ConfirmSessionCommandResult,
  type ConfirmSessionOpenInput,
  type ConfirmSessionOpenResult,
  type DiscoveriesQuery,
  type LabDiscoveriesReport,
  type LabSessionSummary,
  type ListLabSessionsQuery,
  type OperationApprovalTicket,
  type OperationEvidenceQuery,
  type OperationEvidenceRecord,
  type OperationIdInput,
  type OperationalRunDetail,
  type OperationalRunSummary,
  type OperationsQuery,
  type RequestOperationInput,
  type RequestSessionCommandInput,
  type RequestSessionCommandResult,
  type RequestSessionOpenInput,
  type SessionOpenApprovalTicket,
  type ToolCapabilityReport,
  type ToolDefinitionPublic,
} from './operations';
import {
  AddInvestigationFindingInputSchema,
  AlertsQuerySchema,
  CheckSourcesInputSchema,
  CollectTelemetryInputSchema,
  CollectionRunSummarySchema,
  ConfirmResponseActionInputSchema,
  CreateInvestigationInputSchema,
  DefensiveAlertSchema,
  DefensiveOverviewQuerySchema,
  DefensiveOverviewSchema,
  DefensiveSourceDefinitionSchema,
  DefensiveSourceStatusSchema,
  DetectionRuleDefinitionSchema,
  DetectionRunResultSchema,
  FixturePackSummarySchema,
  InvestigationDetailSchema,
  InvestigationIdInputSchema,
  InvestigationSummarySchema,
  InvestigationsQuerySchema,
  LinkInvestigationItemInputSchema,
  LoadFixturePackInputSchema,
  PinEventInputSchema,
  RequestResponseActionInputSchema,
  ResponseActionCapabilitySchema,
  ResponseActionRecordSchema,
  ResponseActionTicketSchema,
  ResponseActionsQuerySchema,
  RunDetectionsInputSchema,
  SecurityEventPageSchema,
  SecurityEventQuerySchema,
  SecurityEventSchema,
  SetDetectionRuleEnabledInputSchema,
  TransitionAlertInputSchema,
  UpdateInvestigationStatusInputSchema,
  type AddInvestigationFindingInput,
  type AlertsQuery,
  type CheckSourcesInput,
  type CollectTelemetryInput,
  type CollectionRunSummary,
  type ConfirmResponseActionInput,
  type CreateInvestigationInput,
  type DefensiveAlert,
  type DefensiveOverview,
  type DefensiveOverviewQuery,
  type DefensiveSourceDefinition,
  type DefensiveSourceStatus,
  type DetectionRuleDefinition,
  type DetectionRunResult,
  type FixturePackSummary,
  type InvestigationDetail,
  type InvestigationIdInput,
  type InvestigationSummary,
  type InvestigationsQuery,
  type LinkInvestigationItemInput,
  type LoadFixturePackInput,
  type PinEventInput,
  type RequestResponseActionInput,
  type ResponseActionCapability,
  type ResponseActionRecord,
  type ResponseActionTicket,
  type ResponseActionsQuery,
  type RunDetectionsInput,
  type SecurityEvent,
  type SecurityEventPage,
  type SecurityEventQuery,
  type SetDetectionRuleEnabledInput,
  type TransitionAlertInput,
  type UpdateInvestigationStatusInput,
} from './defensive';
import {
  AddEnvironmentNetworkInputSchema,
  AttachTargetNetworkInputSchema,
  ConfirmEnvironmentActionInputSchema,
  CreateEnvironmentFromTemplateInputSchema,
  CreateEnvironmentInputSchema,
  DetachTargetNetworkInputSchema,
  EnvironmentActionOutcomeSchema,
  EnvironmentActionTicketSchema,
  EnvironmentDetailSchema,
  EnvironmentIdInputSchema,
  EnvironmentNetworkAttachmentSchema,
  EnvironmentNetworkRecordSchema,
  EnvironmentSummarySchema,
  EnvironmentTemplateSchema,
  RequestEnvironmentActionInputSchema,
  TemplateIdInputSchema,
  TemplateReadinessReportSchema,
  TopologyReportSchema,
  VmProviderStatusSchema,
  type AddEnvironmentNetworkInput,
  type AttachTargetNetworkInput,
  type ConfirmEnvironmentActionInput,
  type CreateEnvironmentFromTemplateInput,
  type CreateEnvironmentInput,
  type DetachTargetNetworkInput,
  type EnvironmentActionOutcome,
  type EnvironmentActionTicket,
  type EnvironmentDetail,
  type EnvironmentIdInput,
  type EnvironmentNetworkAttachment,
  type EnvironmentNetworkRecord,
  type EnvironmentSummary,
  type EnvironmentTemplate,
  type RequestEnvironmentActionInput,
  type TemplateIdInput,
  type TemplateReadinessReport,
  type TopologyReport,
  type VmProviderStatus,
} from './environments';
import {
  AcquisitionOutcomeSchema,
  AcquisitionTicketSchema,
  AddFindingInputSchema,
  AddTimelineNoteInputSchema,
  ConfirmAcquisitionInputSchema,
  CreateForensicCaseInputSchema,
  CreateIocInputSchema,
  EvidenceIdInputSchema,
  ExportReportInputSchema,
  FileAnalysisResultSchema,
  ForensicCaseDetailSchema,
  ForensicCaseIdInputSchema,
  ForensicCasePackSummarySchema,
  ForensicCaseSummarySchema,
  ForensicEvidenceRecordSchema,
  ForensicFindingRecordSchema,
  ForensicReportDetailSchema,
  ForensicReportSummarySchema,
  GenerateReportInputSchema,
  ImportEvidenceInputSchema,
  ImportPlatformReferenceInputSchema,
  IocMatchRecordSchema,
  IocRecordSchema,
  LoadCasePackInputSchema,
  NetworkCaptureRecordSchema,
  NetworkSessionRecordSchema,
  ReportExportResultSchema,
  RequestAcquisitionInputSchema,
  UpdateCaseStatusInputSchema,
  type AcquisitionOutcome,
  type AcquisitionTicket,
  type AddFindingInput,
  type AddTimelineNoteInput,
  type ConfirmAcquisitionInput,
  type CreateForensicCaseInput,
  type CreateIocInput,
  type EvidenceIdInput,
  type ExportReportInput,
  type FileAnalysisResult,
  type ForensicCaseDetail,
  type ForensicCaseIdInput,
  type ForensicCasePackSummary,
  type ForensicCaseSummary,
  type ForensicEvidenceRecord,
  type ForensicFindingRecord,
  type ForensicReportDetail,
  type ForensicReportSummary,
  type GenerateReportInput,
  type ImportEvidenceInput,
  type ImportPlatformReferenceInput,
  type IocMatchRecord,
  type IocRecord,
  type LoadCasePackInput,
  type NetworkCaptureRecord,
  type NetworkSessionRecord,
  type ReportExportResult,
  type RequestAcquisitionInput,
  type UpdateCaseStatusInput,
} from './forensics';
import {
  AiInteractionRecordSchema,
  AiProviderCapabilitiesSchema,
  AiReportDraftSchema,
  AskAiAssistantInputSchema,
  CancelAiRequestInputSchema,
  ConfigureAiProviderInputSchema,
  GenerateAiReportDraftInputSchema,
  ListAiInteractionsQuerySchema,
  ListAiReportDraftsQuerySchema,
  SubmitAiProposalDecisionInputSchema,
  SubmitAiProposalResultSchema,
  ValidateAiProviderInputSchema,
  type AiInteractionRecord,
  type AiProviderCapabilities,
  type AiReportDraft,
  type AskAiAssistantInput,
  type CancelAiRequestInput,
  type ConfigureAiProviderInput,
  type GenerateAiReportDraftInput,
  type ListAiInteractionsQuery,
  type ListAiReportDraftsQuery,
  type SubmitAiProposalDecisionInput,
  type SubmitAiProposalResult,
  type ValidateAiProviderInput,
} from './ai';
import {
  AcademyProgressReportSchema,
  ArchivePublishedVersionInputSchema,
  AssessmentOutcomeSchema,
  AuthoredMissionVersionSummarySchema,
  AuthoringDraftIdInputSchema,
  CampaignSummarySchema,
  CourseDetailViewSchema,
  CourseIdInputSchema,
  CourseSummarySchema,
  GenerateScenarioDraftInputSchema,
  GenerateScenarioDraftResultSchema,
  KnowledgeCheckOutcomeSchema,
  LearningPathSummarySchema,
  LessonDetailViewSchema,
  LessonIdInputSchema,
  MissionAuthoringDraftRecordSchema,
  MissionAuthoringReviewRecordSchema,
  ReviewAuthoringDraftInputSchema,
  SaveAuthoringDraftInputSchema,
  SubmitCourseAssessmentInputSchema,
  SubmitKnowledgeCheckInputSchema,
  VerifyLessonPracticalInputSchema,
  type AcademyProgressReport,
  type ArchivePublishedVersionInput,
  type AssessmentOutcome,
  type AuthoredMissionVersionSummary,
  type AuthoringDraftIdInput,
  type CampaignSummary,
  type CourseDetailView,
  type CourseIdInput,
  type CourseSummary,
  type GenerateScenarioDraftInput,
  type GenerateScenarioDraftResult,
  type KnowledgeCheckOutcome,
  type LearningPathSummary,
  type LessonDetailView,
  type LessonIdInput,
  type MissionAuthoringDraftRecord,
  type MissionAuthoringReviewRecord,
  type ReviewAuthoringDraftInput,
  type SaveAuthoringDraftInput,
  type SubmitCourseAssessmentInput,
  type SubmitKnowledgeCheckInput,
  type VerifyLessonPracticalInput,
} from './academy';
import {
  ALL_IPC_CHANNELS,
  IPC_API_VERSION,
  IPC_CHANNELS,
  type IpcChannel,
} from './channels';

export { ALL_IPC_CHANNELS, IPC_API_VERSION, IPC_CHANNELS, type IpcChannel };

export const EmptyPayloadSchema = z.undefined().optional();

export const IPC_REQUEST_SCHEMAS = {
  [IPC_CHANNELS.appGetInfo]: EmptyPayloadSchema,
  [IPC_CHANNELS.appGetReadiness]: EmptyPayloadSchema,
  [IPC_CHANNELS.settingsGet]: EmptyPayloadSchema,
  [IPC_CHANNELS.settingsUpdate]: AppSettingsPatchSchema,
  [IPC_CHANNELS.settingsReset]: EmptyPayloadSchema,
  [IPC_CHANNELS.databaseCreateBackup]: EmptyPayloadSchema,
  [IPC_CHANNELS.databaseListBackups]: EmptyPayloadSchema,
  [IPC_CHANNELS.logsListRecent]: LogsQuerySchema.optional(),
  [IPC_CHANNELS.executionGetStatus]: EmptyPayloadSchema,
  [IPC_CHANNELS.executionListApprovals]: ApprovalsQuerySchema.optional(),
  [IPC_CHANNELS.executionDecideApproval]: ApprovalDecisionInputSchema,
  [IPC_CHANNELS.executionListJobs]: JobsQuerySchema.optional(),
  [IPC_CHANNELS.executionCancelJob]: CancelJobInputSchema,
  [IPC_CHANNELS.executionListAuditEvents]: AuditQuerySchema.optional(),
  [IPC_CHANNELS.rangeGetProviderStatus]: EmptyPayloadSchema,
  [IPC_CHANNELS.rangeListLabs]: EmptyPayloadSchema,
  [IPC_CHANNELS.rangeGetLabDetails]: LabIdInputSchema,
  [IPC_CHANNELS.rangeCreateLab]: CreateManagedLabInputSchema,
  [IPC_CHANNELS.rangeRequestAction]: RequestLabActionInputSchema,
  [IPC_CHANNELS.rangeConfirmAction]: ConfirmLabActionInputSchema,
  [IPC_CHANNELS.rangeRefreshHealth]: LabIdInputSchema,
  [IPC_CHANNELS.rangeReconcile]: EmptyPayloadSchema,
  [IPC_CHANNELS.rangeRemoveOrphan]: RemoveOrphanInputSchema,
  [IPC_CHANNELS.missionListCatalogue]: MissionCatalogueQuerySchema.optional(),
  [IPC_CHANNELS.missionGetDetails]: MissionIdInputSchema,
  [IPC_CHANNELS.missionStart]: StartMissionInputSchema,
  [IPC_CHANNELS.missionGetInstance]: MissionInstanceIdInputSchema,
  [IPC_CHANNELS.missionListHistory]: MissionHistoryQuerySchema.optional(),
  [IPC_CHANNELS.missionSubmitChallenge]: SubmitChallengeInputSchema,
  [IPC_CHANNELS.missionRevealHint]: RevealHintInputSchema,
  [IPC_CHANNELS.missionSkipObjective]: SkipObjectiveInputSchema,
  [IPC_CHANNELS.missionPause]: MissionInstanceIdInputSchema,
  [IPC_CHANNELS.missionResume]: MissionInstanceIdInputSchema,
  [IPC_CHANNELS.missionCancel]: CancelMissionInputSchema,
  [IPC_CHANNELS.missionReset]: ResetMissionInputSchema,
  [IPC_CHANNELS.opsListTools]: EmptyPayloadSchema,
  [IPC_CHANNELS.opsCheckCapabilities]: CheckCapabilitiesInputSchema.optional(),
  [IPC_CHANNELS.opsRequestOperation]: RequestOperationInputSchema,
  [IPC_CHANNELS.opsConfirmOperation]: ConfirmOperationInputSchema,
  [IPC_CHANNELS.opsCancelOperation]: CancelOperationInputSchema,
  [IPC_CHANNELS.opsListOperations]: OperationsQuerySchema.optional(),
  [IPC_CHANNELS.opsGetOperation]: OperationIdInputSchema,
  [IPC_CHANNELS.opsListEvidence]: OperationEvidenceQuerySchema.optional(),
  [IPC_CHANNELS.opsListDiscoveries]: DiscoveriesQuerySchema.optional(),
  [IPC_CHANNELS.sessionRequestOpen]: RequestSessionOpenInputSchema,
  [IPC_CHANNELS.sessionConfirmOpen]: ConfirmSessionOpenInputSchema,
  [IPC_CHANNELS.sessionRequestCommand]: RequestSessionCommandInputSchema,
  [IPC_CHANNELS.sessionConfirmCommand]: ConfirmSessionCommandInputSchema,
  [IPC_CHANNELS.sessionClose]: CloseLabSessionInputSchema,
  [IPC_CHANNELS.sessionList]: ListLabSessionsQuerySchema.optional(),
  [IPC_CHANNELS.defensiveGetOverview]: DefensiveOverviewQuerySchema.optional(),
  [IPC_CHANNELS.defensiveListSources]: EmptyPayloadSchema,
  [IPC_CHANNELS.defensiveCheckSources]: CheckSourcesInputSchema.optional(),
  [IPC_CHANNELS.defensiveListFixturePacks]: EmptyPayloadSchema,
  [IPC_CHANNELS.defensiveLoadFixturePack]: LoadFixturePackInputSchema,
  [IPC_CHANNELS.defensiveCollectKyjiTelemetry]: DefensiveOverviewQuerySchema.optional(),
  [IPC_CHANNELS.defensiveCollectFromTarget]: CollectTelemetryInputSchema,
  [IPC_CHANNELS.defensiveListCollectionRuns]: DefensiveOverviewQuerySchema.optional(),
  [IPC_CHANNELS.defensiveQueryEvents]: SecurityEventQuerySchema.optional(),
  [IPC_CHANNELS.defensivePinEvent]: PinEventInputSchema,
  [IPC_CHANNELS.defensiveListRules]: EmptyPayloadSchema,
  [IPC_CHANNELS.defensiveSetRuleEnabled]: SetDetectionRuleEnabledInputSchema,
  [IPC_CHANNELS.defensiveRunDetections]: RunDetectionsInputSchema.optional(),
  [IPC_CHANNELS.defensiveListAlerts]: AlertsQuerySchema.optional(),
  [IPC_CHANNELS.defensiveTransitionAlert]: TransitionAlertInputSchema,
  [IPC_CHANNELS.defensiveListInvestigations]: InvestigationsQuerySchema.optional(),
  [IPC_CHANNELS.defensiveGetInvestigation]: InvestigationIdInputSchema,
  [IPC_CHANNELS.defensiveCreateInvestigation]: CreateInvestigationInputSchema,
  [IPC_CHANNELS.defensiveLinkInvestigationItem]: LinkInvestigationItemInputSchema,
  [IPC_CHANNELS.defensiveAddFinding]: AddInvestigationFindingInputSchema,
  [IPC_CHANNELS.defensiveUpdateInvestigationStatus]: UpdateInvestigationStatusInputSchema,
  [IPC_CHANNELS.defensiveListResponseCapabilities]: CheckSourcesInputSchema.optional(),
  [IPC_CHANNELS.defensiveListResponseActions]: ResponseActionsQuerySchema.optional(),
  [IPC_CHANNELS.defensiveRequestResponseAction]: RequestResponseActionInputSchema,
  [IPC_CHANNELS.defensiveConfirmResponseAction]: ConfirmResponseActionInputSchema,
  [IPC_CHANNELS.envList]: EmptyPayloadSchema,
  [IPC_CHANNELS.envGetDetail]: EnvironmentIdInputSchema,
  [IPC_CHANNELS.envCreate]: CreateEnvironmentInputSchema,
  [IPC_CHANNELS.envCreateFromTemplate]: CreateEnvironmentFromTemplateInputSchema,
  [IPC_CHANNELS.envListTemplates]: EmptyPayloadSchema,
  [IPC_CHANNELS.envCheckTemplateReadiness]: TemplateIdInputSchema,
  [IPC_CHANNELS.envAddNetwork]: AddEnvironmentNetworkInputSchema,
  [IPC_CHANNELS.envAttachTarget]: AttachTargetNetworkInputSchema,
  [IPC_CHANNELS.envDetachTarget]: DetachTargetNetworkInputSchema,
  [IPC_CHANNELS.envVerifyTopology]: EnvironmentIdInputSchema,
  [IPC_CHANNELS.envRequestAction]: RequestEnvironmentActionInputSchema,
  [IPC_CHANNELS.envConfirmAction]: ConfirmEnvironmentActionInputSchema,
  [IPC_CHANNELS.envListVmProviders]: EmptyPayloadSchema,
  [IPC_CHANNELS.envRefreshVmProviders]: EmptyPayloadSchema,
  [IPC_CHANNELS.envReconcile]: EmptyPayloadSchema,
  [IPC_CHANNELS.forensicListCasePacks]: EmptyPayloadSchema,
  [IPC_CHANNELS.forensicLoadCasePack]: LoadCasePackInputSchema,
  [IPC_CHANNELS.forensicListCases]: EmptyPayloadSchema,
  [IPC_CHANNELS.forensicGetCaseDetail]: ForensicCaseIdInputSchema,
  [IPC_CHANNELS.forensicCreateCase]: CreateForensicCaseInputSchema,
  [IPC_CHANNELS.forensicUpdateCaseStatus]: UpdateCaseStatusInputSchema,
  [IPC_CHANNELS.forensicRequestAcquisition]: RequestAcquisitionInputSchema,
  [IPC_CHANNELS.forensicConfirmAcquisition]: ConfirmAcquisitionInputSchema,
  [IPC_CHANNELS.forensicImportEvidence]: ImportEvidenceInputSchema,
  [IPC_CHANNELS.forensicImportPlatformRefs]: ImportPlatformReferenceInputSchema,
  [IPC_CHANNELS.forensicVerifyIntegrity]: EvidenceIdInputSchema,
  [IPC_CHANNELS.forensicAnalyzeEvidence]: EvidenceIdInputSchema,
  [IPC_CHANNELS.forensicParseCapture]: EvidenceIdInputSchema,
  [IPC_CHANNELS.forensicCreateIoc]: CreateIocInputSchema,
  [IPC_CHANNELS.forensicCorrelateIocs]: ForensicCaseIdInputSchema,
  [IPC_CHANNELS.forensicRebuildTimeline]: ForensicCaseIdInputSchema,
  [IPC_CHANNELS.forensicAddTimelineNote]: AddTimelineNoteInputSchema,
  [IPC_CHANNELS.forensicAddFinding]: AddFindingInputSchema,
  [IPC_CHANNELS.forensicGenerateReport]: GenerateReportInputSchema,
  [IPC_CHANNELS.forensicListReports]: ForensicCaseIdInputSchema.optional(),
  [IPC_CHANNELS.forensicGetReport]: z.object({ reportId: z.string().min(1).max(128) }).strict(),
  [IPC_CHANNELS.forensicExportReport]: ExportReportInputSchema,
  [IPC_CHANNELS.aiListProviders]: EmptyPayloadSchema,
  [IPC_CHANNELS.aiValidateProvider]: ValidateAiProviderInputSchema,
  [IPC_CHANNELS.aiConfigureProvider]: ConfigureAiProviderInputSchema,
  [IPC_CHANNELS.aiAskAssistant]: AskAiAssistantInputSchema,
  [IPC_CHANNELS.aiCancelRequest]: CancelAiRequestInputSchema,
  [IPC_CHANNELS.aiListInteractions]: ListAiInteractionsQuerySchema.optional(),
  [IPC_CHANNELS.aiSubmitProposalDecision]: SubmitAiProposalDecisionInputSchema,
  [IPC_CHANNELS.aiGenerateReportDraft]: GenerateAiReportDraftInputSchema,
  [IPC_CHANNELS.aiListReportDrafts]: ListAiReportDraftsQuerySchema.optional(),
  [IPC_CHANNELS.aiGenerateScenarioDraft]: GenerateScenarioDraftInputSchema,
  [IPC_CHANNELS.academyListPaths]: EmptyPayloadSchema,
  [IPC_CHANNELS.academyListCourses]: z.object({ pathId: z.string().min(1).max(80) }).strict().optional(),
  [IPC_CHANNELS.academyEnrollCourse]: CourseIdInputSchema,
  [IPC_CHANNELS.academyGetCourseDetail]: CourseIdInputSchema,
  [IPC_CHANNELS.academyGetLessonDetail]: LessonIdInputSchema,
  [IPC_CHANNELS.academySubmitKnowledgeCheck]: SubmitKnowledgeCheckInputSchema,
  [IPC_CHANNELS.academyVerifyLessonPractical]: VerifyLessonPracticalInputSchema,
  [IPC_CHANNELS.academySubmitAssessment]: SubmitCourseAssessmentInputSchema,
  [IPC_CHANNELS.academyGetProgressReport]: EmptyPayloadSchema,
  [IPC_CHANNELS.missionListCampaigns]: EmptyPayloadSchema,
  [IPC_CHANNELS.authoringListDrafts]: EmptyPayloadSchema,
  [IPC_CHANNELS.authoringGetDraft]: AuthoringDraftIdInputSchema,
  [IPC_CHANNELS.authoringSaveDraft]: SaveAuthoringDraftInputSchema,
  [IPC_CHANNELS.authoringValidateDraft]: AuthoringDraftIdInputSchema,
  [IPC_CHANNELS.authoringReviewDraft]: ReviewAuthoringDraftInputSchema,
  [IPC_CHANNELS.authoringListReviews]: AuthoringDraftIdInputSchema,
  [IPC_CHANNELS.authoringListPublishedVersions]: EmptyPayloadSchema,
  [IPC_CHANNELS.authoringArchiveVersion]: ArchivePublishedVersionInputSchema,
} as const;

export const IPC_RESPONSE_SCHEMAS = {
  [IPC_CHANNELS.appGetInfo]: AppInfoSchema,
  [IPC_CHANNELS.appGetReadiness]: SystemReadinessSchema,
  [IPC_CHANNELS.settingsGet]: AppSettingsSchema,
  [IPC_CHANNELS.settingsUpdate]: AppSettingsSchema,
  [IPC_CHANNELS.settingsReset]: AppSettingsSchema,
  [IPC_CHANNELS.databaseCreateBackup]: BackupRecordSchema,
  [IPC_CHANNELS.databaseListBackups]: z.array(BackupRecordSchema),
  [IPC_CHANNELS.logsListRecent]: z.array(LogEntrySchema),
  [IPC_CHANNELS.executionGetStatus]: ExecutionSystemStatusSchema,
  [IPC_CHANNELS.executionListApprovals]: z.array(ApprovalRecordSchema),
  [IPC_CHANNELS.executionDecideApproval]: ApprovalRecordSchema,
  [IPC_CHANNELS.executionListJobs]: z.array(ExecutionJobSchema),
  [IPC_CHANNELS.executionCancelJob]: ExecutionJobSchema,
  [IPC_CHANNELS.executionListAuditEvents]: z.array(AuditEventSchema),
  [IPC_CHANNELS.rangeGetProviderStatus]: ProviderStatusSchema,
  [IPC_CHANNELS.rangeListLabs]: z.array(ManagedLabSummarySchema),
  [IPC_CHANNELS.rangeGetLabDetails]: ManagedLabDetailSchema,
  [IPC_CHANNELS.rangeCreateLab]: ManagedLabDetailSchema,
  [IPC_CHANNELS.rangeRequestAction]: LabActionApprovalTicketSchema,
  [IPC_CHANNELS.rangeConfirmAction]: LabActionOutcomeSchema,
  [IPC_CHANNELS.rangeRefreshHealth]: ManagedLabDetailSchema,
  [IPC_CHANNELS.rangeReconcile]: ReconciliationReportSchema,
  [IPC_CHANNELS.rangeRemoveOrphan]: ReconciliationReportSchema,
  [IPC_CHANNELS.missionListCatalogue]: z.array(MissionCatalogueItemSchema),
  [IPC_CHANNELS.missionGetDetails]: MissionDetailSchema,
  [IPC_CHANNELS.missionStart]: MissionInstanceDetailSchema,
  [IPC_CHANNELS.missionGetInstance]: MissionInstanceDetailSchema,
  [IPC_CHANNELS.missionListHistory]: z.array(MissionInstanceSummarySchema),
  [IPC_CHANNELS.missionSubmitChallenge]: SubmitChallengeOutcomeSchema,
  [IPC_CHANNELS.missionRevealHint]: RevealHintOutcomeSchema,
  [IPC_CHANNELS.missionSkipObjective]: MissionInstanceDetailSchema,
  [IPC_CHANNELS.missionPause]: MissionInstanceDetailSchema,
  [IPC_CHANNELS.missionResume]: MissionInstanceDetailSchema,
  [IPC_CHANNELS.missionCancel]: MissionInstanceDetailSchema,
  [IPC_CHANNELS.missionReset]: MissionInstanceDetailSchema,
  [IPC_CHANNELS.opsListTools]: z.array(ToolDefinitionPublicSchema),
  [IPC_CHANNELS.opsCheckCapabilities]: z.array(ToolCapabilityReportSchema),
  [IPC_CHANNELS.opsRequestOperation]: OperationApprovalTicketSchema,
  [IPC_CHANNELS.opsConfirmOperation]: OperationalRunDetailSchema,
  [IPC_CHANNELS.opsCancelOperation]: OperationalRunSummarySchema,
  [IPC_CHANNELS.opsListOperations]: z.array(OperationalRunSummarySchema),
  [IPC_CHANNELS.opsGetOperation]: OperationalRunDetailSchema,
  [IPC_CHANNELS.opsListEvidence]: z.array(OperationEvidenceRecordSchema),
  [IPC_CHANNELS.opsListDiscoveries]: LabDiscoveriesReportSchema,
  [IPC_CHANNELS.sessionRequestOpen]: SessionOpenApprovalTicketSchema,
  [IPC_CHANNELS.sessionConfirmOpen]: ConfirmSessionOpenResultSchema,
  [IPC_CHANNELS.sessionRequestCommand]: RequestSessionCommandResultSchema,
  [IPC_CHANNELS.sessionConfirmCommand]: ConfirmSessionCommandResultSchema,
  [IPC_CHANNELS.sessionClose]: LabSessionSummarySchema,
  [IPC_CHANNELS.sessionList]: z.array(LabSessionSummarySchema),
  [IPC_CHANNELS.defensiveGetOverview]: DefensiveOverviewSchema,
  [IPC_CHANNELS.defensiveListSources]: z.array(DefensiveSourceDefinitionSchema),
  [IPC_CHANNELS.defensiveCheckSources]: z.array(DefensiveSourceStatusSchema),
  [IPC_CHANNELS.defensiveListFixturePacks]: z.array(FixturePackSummarySchema),
  [IPC_CHANNELS.defensiveLoadFixturePack]: CollectionRunSummarySchema,
  [IPC_CHANNELS.defensiveCollectKyjiTelemetry]: CollectionRunSummarySchema,
  [IPC_CHANNELS.defensiveCollectFromTarget]: CollectionRunSummarySchema,
  [IPC_CHANNELS.defensiveListCollectionRuns]: z.array(CollectionRunSummarySchema),
  [IPC_CHANNELS.defensiveQueryEvents]: SecurityEventPageSchema,
  [IPC_CHANNELS.defensivePinEvent]: SecurityEventSchema,
  [IPC_CHANNELS.defensiveListRules]: z.array(DetectionRuleDefinitionSchema),
  [IPC_CHANNELS.defensiveSetRuleEnabled]: DetectionRuleDefinitionSchema,
  [IPC_CHANNELS.defensiveRunDetections]: DetectionRunResultSchema,
  [IPC_CHANNELS.defensiveListAlerts]: z.array(DefensiveAlertSchema),
  [IPC_CHANNELS.defensiveTransitionAlert]: DefensiveAlertSchema,
  [IPC_CHANNELS.defensiveListInvestigations]: z.array(InvestigationSummarySchema),
  [IPC_CHANNELS.defensiveGetInvestigation]: InvestigationDetailSchema,
  [IPC_CHANNELS.defensiveCreateInvestigation]: InvestigationDetailSchema,
  [IPC_CHANNELS.defensiveLinkInvestigationItem]: InvestigationDetailSchema,
  [IPC_CHANNELS.defensiveAddFinding]: InvestigationDetailSchema,
  [IPC_CHANNELS.defensiveUpdateInvestigationStatus]: InvestigationDetailSchema,
  [IPC_CHANNELS.defensiveListResponseCapabilities]: z.array(ResponseActionCapabilitySchema),
  [IPC_CHANNELS.defensiveListResponseActions]: z.array(ResponseActionRecordSchema),
  [IPC_CHANNELS.defensiveRequestResponseAction]: ResponseActionTicketSchema,
  [IPC_CHANNELS.defensiveConfirmResponseAction]: ResponseActionRecordSchema,
  [IPC_CHANNELS.envList]: z.array(EnvironmentSummarySchema),
  [IPC_CHANNELS.envGetDetail]: EnvironmentDetailSchema,
  [IPC_CHANNELS.envCreate]: EnvironmentDetailSchema,
  [IPC_CHANNELS.envCreateFromTemplate]: EnvironmentDetailSchema,
  [IPC_CHANNELS.envListTemplates]: z.array(EnvironmentTemplateSchema),
  [IPC_CHANNELS.envCheckTemplateReadiness]: TemplateReadinessReportSchema,
  [IPC_CHANNELS.envAddNetwork]: EnvironmentNetworkRecordSchema,
  [IPC_CHANNELS.envAttachTarget]: EnvironmentNetworkAttachmentSchema,
  [IPC_CHANNELS.envDetachTarget]: z.object({ detached: z.literal(true) }).strict(),
  [IPC_CHANNELS.envVerifyTopology]: TopologyReportSchema,
  [IPC_CHANNELS.envRequestAction]: EnvironmentActionTicketSchema,
  [IPC_CHANNELS.envConfirmAction]: EnvironmentActionOutcomeSchema,
  [IPC_CHANNELS.envListVmProviders]: z.array(VmProviderStatusSchema),
  [IPC_CHANNELS.envRefreshVmProviders]: z.array(VmProviderStatusSchema),
  [IPC_CHANNELS.envReconcile]: z.object({ checked: z.number().int().nonnegative(), flaggedForRecovery: z.number().int().nonnegative() }).strict(),
  [IPC_CHANNELS.forensicListCasePacks]: z.array(ForensicCasePackSummarySchema),
  [IPC_CHANNELS.forensicLoadCasePack]: ForensicCaseDetailSchema,
  [IPC_CHANNELS.forensicListCases]: z.array(ForensicCaseSummarySchema),
  [IPC_CHANNELS.forensicGetCaseDetail]: ForensicCaseDetailSchema,
  [IPC_CHANNELS.forensicCreateCase]: ForensicCaseSummarySchema,
  [IPC_CHANNELS.forensicUpdateCaseStatus]: ForensicCaseSummarySchema,
  [IPC_CHANNELS.forensicRequestAcquisition]: AcquisitionTicketSchema,
  [IPC_CHANNELS.forensicConfirmAcquisition]: AcquisitionOutcomeSchema,
  [IPC_CHANNELS.forensicImportEvidence]: ForensicEvidenceRecordSchema,
  [IPC_CHANNELS.forensicImportPlatformRefs]: z
    .object({
      importedCount: z.number().int().nonnegative(),
      evidenceIds: z.array(z.string()),
    })
    .strict(),
  [IPC_CHANNELS.forensicVerifyIntegrity]: ForensicEvidenceRecordSchema,
  [IPC_CHANNELS.forensicAnalyzeEvidence]: FileAnalysisResultSchema,
  [IPC_CHANNELS.forensicParseCapture]: z
    .object({
      capture: NetworkCaptureRecordSchema,
      sessions: z.array(NetworkSessionRecordSchema),
    })
    .strict(),
  [IPC_CHANNELS.forensicCreateIoc]: IocRecordSchema,
  [IPC_CHANNELS.forensicCorrelateIocs]: z.array(IocMatchRecordSchema),
  [IPC_CHANNELS.forensicRebuildTimeline]: z
    .object({
      eventCount: z.number().int().nonnegative(),
      correlationCount: z.number().int().nonnegative(),
    })
    .strict(),
  [IPC_CHANNELS.forensicAddTimelineNote]: z.object({ added: z.literal(true) }).strict(),
  [IPC_CHANNELS.forensicAddFinding]: ForensicFindingRecordSchema,
  [IPC_CHANNELS.forensicGenerateReport]: ForensicReportDetailSchema,
  [IPC_CHANNELS.forensicListReports]: z.array(ForensicReportSummarySchema),
  [IPC_CHANNELS.forensicGetReport]: ForensicReportDetailSchema,
  [IPC_CHANNELS.forensicExportReport]: ReportExportResultSchema,
  [IPC_CHANNELS.aiListProviders]: z.array(AiProviderCapabilitiesSchema),
  [IPC_CHANNELS.aiValidateProvider]: z
    .object({
      providerId: z.enum(['gemini', 'ollama']),
      valid: z.boolean(),
      status: z.enum(['ready', 'unconfigured', 'unavailable']),
      detail: z.string().min(1),
      checkedAt: z.string().min(1),
    })
    .strict(),
  [IPC_CHANNELS.aiConfigureProvider]: z.array(AiProviderCapabilitiesSchema),
  [IPC_CHANNELS.aiAskAssistant]: AiInteractionRecordSchema,
  [IPC_CHANNELS.aiCancelRequest]: z.object({ cancelled: z.boolean() }).strict(),
  [IPC_CHANNELS.aiListInteractions]: z.array(AiInteractionRecordSchema),
  [IPC_CHANNELS.aiSubmitProposalDecision]: SubmitAiProposalResultSchema,
  [IPC_CHANNELS.aiGenerateReportDraft]: AiReportDraftSchema,
  [IPC_CHANNELS.aiListReportDrafts]: z.array(AiReportDraftSchema),
  [IPC_CHANNELS.aiGenerateScenarioDraft]: GenerateScenarioDraftResultSchema,
  [IPC_CHANNELS.academyListPaths]: z.array(LearningPathSummarySchema),
  [IPC_CHANNELS.academyListCourses]: z.array(CourseSummarySchema),
  [IPC_CHANNELS.academyEnrollCourse]: CourseDetailViewSchema,
  [IPC_CHANNELS.academyGetCourseDetail]: CourseDetailViewSchema,
  [IPC_CHANNELS.academyGetLessonDetail]: LessonDetailViewSchema,
  [IPC_CHANNELS.academySubmitKnowledgeCheck]: KnowledgeCheckOutcomeSchema,
  [IPC_CHANNELS.academyVerifyLessonPractical]: LessonDetailViewSchema,
  [IPC_CHANNELS.academySubmitAssessment]: AssessmentOutcomeSchema,
  [IPC_CHANNELS.academyGetProgressReport]: AcademyProgressReportSchema,
  [IPC_CHANNELS.missionListCampaigns]: z.array(CampaignSummarySchema),
  [IPC_CHANNELS.authoringListDrafts]: z.array(MissionAuthoringDraftRecordSchema),
  [IPC_CHANNELS.authoringGetDraft]: MissionAuthoringDraftRecordSchema,
  [IPC_CHANNELS.authoringSaveDraft]: MissionAuthoringDraftRecordSchema,
  [IPC_CHANNELS.authoringValidateDraft]: MissionAuthoringDraftRecordSchema,
  [IPC_CHANNELS.authoringReviewDraft]: MissionAuthoringDraftRecordSchema,
  [IPC_CHANNELS.authoringListReviews]: z.array(MissionAuthoringReviewRecordSchema),
  [IPC_CHANNELS.authoringListPublishedVersions]: z.array(AuthoredMissionVersionSummarySchema),
  [IPC_CHANNELS.authoringArchiveVersion]: AuthoredMissionVersionSummarySchema,
} as const;

/**
 * Narrow, versioned API exposed via Electron contextBridge as `window.kyjiAPI`.
 */
export interface KyjiDesktopApi {
  readonly apiVersion: typeof IPC_API_VERSION;
  readonly isElectron: true;
  getAppInfo(): Promise<IpcResult<AppInfo>>;
  getReadiness(): Promise<IpcResult<SystemReadiness>>;
  getSettings(): Promise<IpcResult<AppSettings>>;
  updateSettings(patch: AppSettingsPatch): Promise<IpcResult<AppSettings>>;
  resetSettings(): Promise<IpcResult<AppSettings>>;
  createDatabaseBackup(): Promise<IpcResult<BackupRecord>>;
  listDatabaseBackups(): Promise<IpcResult<BackupRecord[]>>;
  listRecentLogs(query?: LogsQuery): Promise<IpcResult<LogEntry[]>>;
  getExecutionStatus(): Promise<IpcResult<ExecutionSystemStatus>>;
  listApprovals(query?: ApprovalsQuery): Promise<IpcResult<ApprovalRecord[]>>;
  decideApproval(input: ApprovalDecisionInput): Promise<IpcResult<ApprovalRecord>>;
  listJobs(query?: JobsQuery): Promise<IpcResult<ExecutionJob[]>>;
  cancelJob(input: CancelJobInput): Promise<IpcResult<ExecutionJob>>;
  listAuditEvents(query?: AuditQuery): Promise<IpcResult<AuditEvent[]>>;
  getRangeProviderStatus(): Promise<IpcResult<ProviderStatus>>;
  listManagedLabs(): Promise<IpcResult<ManagedLabSummary[]>>;
  getManagedLabDetails(input: LabIdInput): Promise<IpcResult<ManagedLabDetail>>;
  createManagedLab(input: CreateManagedLabInput): Promise<IpcResult<ManagedLabDetail>>;
  requestLabAction(input: RequestLabActionInput): Promise<IpcResult<LabActionApprovalTicket>>;
  confirmLabAction(input: ConfirmLabActionInput): Promise<IpcResult<LabActionOutcome>>;
  refreshLabHealth(input: LabIdInput): Promise<IpcResult<ManagedLabDetail>>;
  reconcileRange(): Promise<IpcResult<ReconciliationReport>>;
  removeOrphanResource(input: RemoveOrphanInput): Promise<IpcResult<ReconciliationReport>>;
  listMissionCatalogue(query?: MissionCatalogueQuery): Promise<IpcResult<MissionCatalogueItem[]>>;
  getMissionDetails(input: MissionIdInput): Promise<IpcResult<MissionDetail>>;
  startMission(input: StartMissionInput): Promise<IpcResult<MissionInstanceDetail>>;
  getMissionInstance(input: MissionInstanceIdInput): Promise<IpcResult<MissionInstanceDetail>>;
  listMissionHistory(query?: MissionHistoryQuery): Promise<IpcResult<MissionInstanceSummary[]>>;
  submitMissionChallenge(input: SubmitChallengeInput): Promise<IpcResult<SubmitChallengeOutcome>>;
  revealMissionHint(input: RevealHintInput): Promise<IpcResult<RevealHintOutcome>>;
  skipMissionObjective(input: SkipObjectiveInput): Promise<IpcResult<MissionInstanceDetail>>;
  pauseMission(input: MissionInstanceIdInput): Promise<IpcResult<MissionInstanceDetail>>;
  resumeMission(input: MissionInstanceIdInput): Promise<IpcResult<MissionInstanceDetail>>;
  cancelMission(input: CancelMissionInput): Promise<IpcResult<MissionInstanceDetail>>;
  resetMission(input: ResetMissionInput): Promise<IpcResult<MissionInstanceDetail>>;
  listOperationalTools(): Promise<IpcResult<ToolDefinitionPublic[]>>;
  checkToolCapabilities(input?: CheckCapabilitiesInput): Promise<IpcResult<ToolCapabilityReport[]>>;
  requestOperation(input: RequestOperationInput): Promise<IpcResult<OperationApprovalTicket>>;
  confirmOperation(input: ConfirmOperationInput): Promise<IpcResult<OperationalRunDetail>>;
  cancelOperation(input: CancelOperationInput): Promise<IpcResult<OperationalRunSummary>>;
  listOperations(query?: OperationsQuery): Promise<IpcResult<OperationalRunSummary[]>>;
  getOperation(input: OperationIdInput): Promise<IpcResult<OperationalRunDetail>>;
  listOperationEvidence(query?: OperationEvidenceQuery): Promise<IpcResult<OperationEvidenceRecord[]>>;
  listDiscoveries(query?: DiscoveriesQuery): Promise<IpcResult<LabDiscoveriesReport>>;
  requestSessionOpen(input: RequestSessionOpenInput): Promise<IpcResult<SessionOpenApprovalTicket>>;
  confirmSessionOpen(input: ConfirmSessionOpenInput): Promise<IpcResult<ConfirmSessionOpenResult>>;
  requestSessionCommand(
    input: RequestSessionCommandInput,
  ): Promise<IpcResult<RequestSessionCommandResult>>;
  confirmSessionCommand(
    input: ConfirmSessionCommandInput,
  ): Promise<IpcResult<ConfirmSessionCommandResult>>;
  closeLabSession(input: CloseLabSessionInput): Promise<IpcResult<LabSessionSummary>>;
  listLabSessions(query?: ListLabSessionsQuery): Promise<IpcResult<LabSessionSummary[]>>;
  getDefensiveOverview(query?: DefensiveOverviewQuery): Promise<IpcResult<DefensiveOverview>>;
  listDefensiveSources(): Promise<IpcResult<DefensiveSourceDefinition[]>>;
  checkDefensiveSources(input?: CheckSourcesInput): Promise<IpcResult<DefensiveSourceStatus[]>>;
  listFixturePacks(): Promise<IpcResult<FixturePackSummary[]>>;
  loadFixturePack(input: LoadFixturePackInput): Promise<IpcResult<CollectionRunSummary>>;
  collectKyjiTelemetry(query?: DefensiveOverviewQuery): Promise<IpcResult<CollectionRunSummary>>;
  collectFromTarget(input: CollectTelemetryInput): Promise<IpcResult<CollectionRunSummary>>;
  listCollectionRuns(query?: DefensiveOverviewQuery): Promise<IpcResult<CollectionRunSummary[]>>;
  querySecurityEvents(query?: SecurityEventQuery): Promise<IpcResult<SecurityEventPage>>;
  pinSecurityEvent(input: PinEventInput): Promise<IpcResult<SecurityEvent>>;
  listDetectionRules(): Promise<IpcResult<DetectionRuleDefinition[]>>;
  setDetectionRuleEnabled(input: SetDetectionRuleEnabledInput): Promise<IpcResult<DetectionRuleDefinition>>;
  runDetections(input?: RunDetectionsInput): Promise<IpcResult<DetectionRunResult>>;
  listAlerts(query?: AlertsQuery): Promise<IpcResult<DefensiveAlert[]>>;
  transitionAlert(input: TransitionAlertInput): Promise<IpcResult<DefensiveAlert>>;
  listInvestigations(query?: InvestigationsQuery): Promise<IpcResult<InvestigationSummary[]>>;
  getInvestigation(input: InvestigationIdInput): Promise<IpcResult<InvestigationDetail>>;
  createInvestigation(input: CreateInvestigationInput): Promise<IpcResult<InvestigationDetail>>;
  linkInvestigationItem(input: LinkInvestigationItemInput): Promise<IpcResult<InvestigationDetail>>;
  addInvestigationFinding(input: AddInvestigationFindingInput): Promise<IpcResult<InvestigationDetail>>;
  updateInvestigationStatus(input: UpdateInvestigationStatusInput): Promise<IpcResult<InvestigationDetail>>;
  listResponseCapabilities(input?: CheckSourcesInput): Promise<IpcResult<ResponseActionCapability[]>>;
  listResponseActions(query?: ResponseActionsQuery): Promise<IpcResult<ResponseActionRecord[]>>;
  requestResponseAction(input: RequestResponseActionInput): Promise<IpcResult<ResponseActionTicket>>;
  confirmResponseAction(input: ConfirmResponseActionInput): Promise<IpcResult<ResponseActionRecord>>;
  listEnvironments(): Promise<IpcResult<EnvironmentSummary[]>>;
  getEnvironmentDetail(input: EnvironmentIdInput): Promise<IpcResult<EnvironmentDetail>>;
  createEnvironment(input: CreateEnvironmentInput): Promise<IpcResult<EnvironmentDetail>>;
  createEnvironmentFromTemplate(input: CreateEnvironmentFromTemplateInput): Promise<IpcResult<EnvironmentDetail>>;
  listEnvironmentTemplates(): Promise<IpcResult<EnvironmentTemplate[]>>;
  checkTemplateReadiness(input: TemplateIdInput): Promise<IpcResult<TemplateReadinessReport>>;
  addEnvironmentNetwork(input: AddEnvironmentNetworkInput): Promise<IpcResult<EnvironmentNetworkRecord>>;
  attachTargetToNetwork(input: AttachTargetNetworkInput): Promise<IpcResult<EnvironmentNetworkAttachment>>;
  detachTargetFromNetwork(input: DetachTargetNetworkInput): Promise<IpcResult<{ detached: true }>>;
  verifyEnvironmentTopology(input: EnvironmentIdInput): Promise<IpcResult<TopologyReport>>;
  requestEnvironmentAction(input: RequestEnvironmentActionInput): Promise<IpcResult<EnvironmentActionTicket>>;
  confirmEnvironmentAction(input: ConfirmEnvironmentActionInput): Promise<IpcResult<EnvironmentActionOutcome>>;
  listVmProviders(): Promise<IpcResult<VmProviderStatus[]>>;
  refreshVmProviders(): Promise<IpcResult<VmProviderStatus[]>>;
  reconcileEnvironments(): Promise<IpcResult<{ checked: number; flaggedForRecovery: number }>>;
  listForensicCasePacks(): Promise<IpcResult<ForensicCasePackSummary[]>>;
  loadForensicCasePack(input: LoadCasePackInput): Promise<IpcResult<ForensicCaseDetail>>;
  listForensicCases(): Promise<IpcResult<ForensicCaseSummary[]>>;
  getForensicCaseDetail(input: ForensicCaseIdInput): Promise<IpcResult<ForensicCaseDetail>>;
  createForensicCase(input: CreateForensicCaseInput): Promise<IpcResult<ForensicCaseSummary>>;
  updateForensicCaseStatus(input: UpdateCaseStatusInput): Promise<IpcResult<ForensicCaseSummary>>;
  requestForensicAcquisition(input: RequestAcquisitionInput): Promise<IpcResult<AcquisitionTicket>>;
  confirmForensicAcquisition(input: ConfirmAcquisitionInput): Promise<IpcResult<AcquisitionOutcome>>;
  importForensicEvidence(input: ImportEvidenceInput): Promise<IpcResult<ForensicEvidenceRecord>>;
  importForensicPlatformRefs(
    input: ImportPlatformReferenceInput,
  ): Promise<IpcResult<{ importedCount: number; evidenceIds: string[] }>>;
  verifyForensicIntegrity(input: EvidenceIdInput): Promise<IpcResult<ForensicEvidenceRecord>>;
  analyzeForensicEvidence(input: EvidenceIdInput): Promise<IpcResult<FileAnalysisResult>>;
  parseForensicCapture(
    input: EvidenceIdInput,
  ): Promise<IpcResult<{ capture: NetworkCaptureRecord; sessions: NetworkSessionRecord[] }>>;
  createForensicIoc(input: CreateIocInput): Promise<IpcResult<IocRecord>>;
  correlateForensicIocs(input: ForensicCaseIdInput): Promise<IpcResult<IocMatchRecord[]>>;
  rebuildForensicTimeline(
    input: ForensicCaseIdInput,
  ): Promise<IpcResult<{ eventCount: number; correlationCount: number }>>;
  addForensicTimelineNote(input: AddTimelineNoteInput): Promise<IpcResult<{ added: true }>>;
  addForensicFinding(input: AddFindingInput): Promise<IpcResult<ForensicFindingRecord>>;
  generateForensicReport(input: GenerateReportInput): Promise<IpcResult<ForensicReportDetail>>;
  listForensicReports(input?: ForensicCaseIdInput): Promise<IpcResult<ForensicReportSummary[]>>;
  getForensicReport(input: { reportId: string }): Promise<IpcResult<ForensicReportDetail>>;
  exportForensicReport(input: ExportReportInput): Promise<IpcResult<ReportExportResult>>;
  listAiProviders(): Promise<IpcResult<AiProviderCapabilities[]>>;
  validateAiProvider(
    input: ValidateAiProviderInput,
  ): Promise<
    IpcResult<{
      providerId: 'gemini' | 'ollama';
      valid: boolean;
      status: 'ready' | 'unconfigured' | 'unavailable';
      detail: string;
      checkedAt: string;
    }>
  >;
  configureAiProvider(input: ConfigureAiProviderInput): Promise<IpcResult<AiProviderCapabilities[]>>;
  askAiAssistant(input: AskAiAssistantInput): Promise<IpcResult<AiInteractionRecord>>;
  cancelAiRequest(input: CancelAiRequestInput): Promise<IpcResult<{ cancelled: boolean }>>;
  listAiInteractions(query?: ListAiInteractionsQuery): Promise<IpcResult<AiInteractionRecord[]>>;
  submitAiProposalDecision(
    input: SubmitAiProposalDecisionInput,
  ): Promise<IpcResult<SubmitAiProposalResult>>;
  generateAiReportDraft(input: GenerateAiReportDraftInput): Promise<IpcResult<AiReportDraft>>;
  listAiReportDrafts(query?: ListAiReportDraftsQuery): Promise<IpcResult<AiReportDraft[]>>;
  generateAiScenarioDraft(
    input: GenerateScenarioDraftInput,
  ): Promise<IpcResult<GenerateScenarioDraftResult>>;
  listAcademyPaths(): Promise<IpcResult<LearningPathSummary[]>>;
  listAcademyCourses(input?: { pathId: string }): Promise<IpcResult<CourseSummary[]>>;
  enrollAcademyCourse(input: CourseIdInput): Promise<IpcResult<CourseDetailView>>;
  getAcademyCourseDetail(input: CourseIdInput): Promise<IpcResult<CourseDetailView>>;
  getAcademyLessonDetail(input: LessonIdInput): Promise<IpcResult<LessonDetailView>>;
  submitAcademyKnowledgeCheck(
    input: SubmitKnowledgeCheckInput,
  ): Promise<IpcResult<KnowledgeCheckOutcome>>;
  verifyAcademyLessonPractical(
    input: VerifyLessonPracticalInput,
  ): Promise<IpcResult<LessonDetailView>>;
  submitAcademyAssessment(
    input: SubmitCourseAssessmentInput,
  ): Promise<IpcResult<AssessmentOutcome>>;
  getAcademyProgressReport(): Promise<IpcResult<AcademyProgressReport>>;
  listCampaigns(): Promise<IpcResult<CampaignSummary[]>>;
  listAuthoringDrafts(): Promise<IpcResult<MissionAuthoringDraftRecord[]>>;
  getAuthoringDraft(input: AuthoringDraftIdInput): Promise<IpcResult<MissionAuthoringDraftRecord>>;
  saveAuthoringDraft(input: SaveAuthoringDraftInput): Promise<IpcResult<MissionAuthoringDraftRecord>>;
  validateAuthoringDraft(input: AuthoringDraftIdInput): Promise<IpcResult<MissionAuthoringDraftRecord>>;
  reviewAuthoringDraft(
    input: ReviewAuthoringDraftInput,
  ): Promise<IpcResult<MissionAuthoringDraftRecord>>;
  listAuthoringReviews(
    input: AuthoringDraftIdInput,
  ): Promise<IpcResult<MissionAuthoringReviewRecord[]>>;
  listPublishedAuthoredVersions(): Promise<IpcResult<AuthoredMissionVersionSummary[]>>;
  archivePublishedAuthoredVersion(
    input: ArchivePublishedVersionInput,
  ): Promise<IpcResult<AuthoredMissionVersionSummary>>;
}
