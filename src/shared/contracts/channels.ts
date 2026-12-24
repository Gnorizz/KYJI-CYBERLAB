export const IPC_API_VERSION = '1.9.0' as const;

/**
 * Explicitly approved control-plane IPC channels (zero runtime dependencies).
 *
 * Security invariants:
 * - Zero shell, exec, spawn, terminal, arbitrary Docker CLI, or generic filesystem channels.
 * - Zero renderer channels to bypass policy, forge approvals, override ownership checks,
 *   forge mission completion/scores, or override audit events.
 * - Kept separate from Zod schemas so the sandboxed Electron preload bundle stays minimal.
 */
export const IPC_CHANNELS = {
  // Phase 1 foundation channels
  appGetInfo: 'kyji:v1:app:get-info',
  appGetReadiness: 'kyji:v1:app:get-readiness',
  settingsGet: 'kyji:v1:settings:get',
  settingsUpdate: 'kyji:v1:settings:update',
  settingsReset: 'kyji:v1:settings:reset',
  databaseCreateBackup: 'kyji:v1:database:create-backup',
  databaseListBackups: 'kyji:v1:database:list-backups',
  logsListRecent: 'kyji:v1:logs:list-recent',

  // Phase 2 execution-control inspection & user-decision channels
  executionGetStatus: 'kyji:v1:execution:get-status',
  executionListApprovals: 'kyji:v1:execution:list-approvals',
  executionDecideApproval: 'kyji:v1:execution:decide-approval',
  executionListJobs: 'kyji:v1:execution:list-jobs',
  executionCancelJob: 'kyji:v1:execution:cancel-job',
  executionListAuditEvents: 'kyji:v1:execution:list-audit-events',

  // Phase 3 Cyber Range Engine channels (narrow, typed, broker-gated)
  rangeGetProviderStatus: 'kyji:v1:range:get-provider-status',
  rangeListLabs: 'kyji:v1:range:list-labs',
  rangeGetLabDetails: 'kyji:v1:range:get-lab-details',
  rangeCreateLab: 'kyji:v1:range:create-lab',
  rangeRequestAction: 'kyji:v1:range:request-action',
  rangeConfirmAction: 'kyji:v1:range:confirm-action',
  rangeRefreshHealth: 'kyji:v1:range:refresh-health',
  rangeReconcile: 'kyji:v1:range:reconcile',
  rangeRemoveOrphan: 'kyji:v1:range:remove-orphan',

  // Phase 4 Mission & Challenge Engine channels (narrow, deterministic main-process validation)
  missionListCatalogue: 'kyji:v1:mission:list-catalogue',
  missionGetDetails: 'kyji:v1:mission:get-details',
  missionStart: 'kyji:v1:mission:start',
  missionGetInstance: 'kyji:v1:mission:get-instance',
  missionListHistory: 'kyji:v1:mission:list-history',
  missionSubmitChallenge: 'kyji:v1:mission:submit-challenge',
  missionRevealHint: 'kyji:v1:mission:reveal-hint',
  missionSkipObjective: 'kyji:v1:mission:skip-objective',
  missionPause: 'kyji:v1:mission:pause',
  missionResume: 'kyji:v1:mission:resume',
  missionCancel: 'kyji:v1:mission:cancel',
  missionReset: 'kyji:v1:mission:reset',

  // Phase 5 First Real Operations channels (narrow, typed, broker-gated, container-scoped)
  opsListTools: 'kyji:v1:ops:list-tools',
  opsCheckCapabilities: 'kyji:v1:ops:check-capabilities',
  opsRequestOperation: 'kyji:v1:ops:request-operation',
  opsConfirmOperation: 'kyji:v1:ops:confirm-operation',
  opsCancelOperation: 'kyji:v1:ops:cancel-operation',
  opsListOperations: 'kyji:v1:ops:list-operations',
  opsGetOperation: 'kyji:v1:ops:get-operation',
  opsListEvidence: 'kyji:v1:ops:list-evidence',
  opsListDiscoveries: 'kyji:v1:ops:list-discoveries',
  sessionRequestOpen: 'kyji:v1:session:request-open',
  sessionConfirmOpen: 'kyji:v1:session:confirm-open',
  sessionRequestCommand: 'kyji:v1:session:request-command',
  sessionConfirmCommand: 'kyji:v1:session:confirm-command',
  sessionClose: 'kyji:v1:session:close',
  sessionList: 'kyji:v1:session:list',

  // Phase 6 Defensive Security, Detection, Investigation & Bounded Response channels
  defensiveGetOverview: 'kyji:v1:defensive:get-overview',
  defensiveListSources: 'kyji:v1:defensive:list-sources',
  defensiveCheckSources: 'kyji:v1:defensive:check-sources',
  defensiveListFixturePacks: 'kyji:v1:defensive:list-fixture-packs',
  defensiveLoadFixturePack: 'kyji:v1:defensive:load-fixture-pack',
  defensiveCollectKyjiTelemetry: 'kyji:v1:defensive:collect-kyji-telemetry',
  defensiveCollectFromTarget: 'kyji:v1:defensive:collect-from-target',
  defensiveListCollectionRuns: 'kyji:v1:defensive:list-collection-runs',
  defensiveQueryEvents: 'kyji:v1:defensive:query-events',
  defensivePinEvent: 'kyji:v1:defensive:pin-event',
  defensiveListRules: 'kyji:v1:defensive:list-rules',
  defensiveSetRuleEnabled: 'kyji:v1:defensive:set-rule-enabled',
  defensiveRunDetections: 'kyji:v1:defensive:run-detections',
  defensiveListAlerts: 'kyji:v1:defensive:list-alerts',
  defensiveTransitionAlert: 'kyji:v1:defensive:transition-alert',
  defensiveListInvestigations: 'kyji:v1:defensive:list-investigations',
  defensiveGetInvestigation: 'kyji:v1:defensive:get-investigation',
  defensiveCreateInvestigation: 'kyji:v1:defensive:create-investigation',
  defensiveLinkInvestigationItem: 'kyji:v1:defensive:link-investigation-item',
  defensiveAddFinding: 'kyji:v1:defensive:add-finding',
  defensiveUpdateInvestigationStatus: 'kyji:v1:defensive:update-investigation-status',
  defensiveListResponseCapabilities: 'kyji:v1:defensive:list-response-capabilities',
  defensiveListResponseActions: 'kyji:v1:defensive:list-response-actions',
  defensiveRequestResponseAction: 'kyji:v1:defensive:request-response-action',
  defensiveConfirmResponseAction: 'kyji:v1:defensive:confirm-response-action',

  // Phase 7 Advanced Environments, Multi-Host Networks & Optional VM Providers channels
  envList: 'kyji:v1:env:list',
  envGetDetail: 'kyji:v1:env:get-detail',
  envCreate: 'kyji:v1:env:create',
  envCreateFromTemplate: 'kyji:v1:env:create-from-template',
  envListTemplates: 'kyji:v1:env:list-templates',
  envCheckTemplateReadiness: 'kyji:v1:env:check-template-readiness',
  envAddNetwork: 'kyji:v1:env:add-network',
  envAttachTarget: 'kyji:v1:env:attach-target',
  envDetachTarget: 'kyji:v1:env:detach-target',
  envVerifyTopology: 'kyji:v1:env:verify-topology',
  envRequestAction: 'kyji:v1:env:request-action',
  envConfirmAction: 'kyji:v1:env:confirm-action',
  envListVmProviders: 'kyji:v1:env:list-vm-providers',
  envRefreshVmProviders: 'kyji:v1:env:refresh-vm-providers',
  envReconcile: 'kyji:v1:env:reconcile',

  // Phase 8 Intelligence, Digital Forensics & Reporting channels
  forensicListCasePacks: 'kyji:v1:forensic:list-case-packs',
  forensicLoadCasePack: 'kyji:v1:forensic:load-case-pack',
  forensicListCases: 'kyji:v1:forensic:list-cases',
  forensicGetCaseDetail: 'kyji:v1:forensic:get-case-detail',
  forensicCreateCase: 'kyji:v1:forensic:create-case',
  forensicUpdateCaseStatus: 'kyji:v1:forensic:update-case-status',
  forensicRequestAcquisition: 'kyji:v1:forensic:request-acquisition',
  forensicConfirmAcquisition: 'kyji:v1:forensic:confirm-acquisition',
  forensicImportEvidence: 'kyji:v1:forensic:import-evidence',
  forensicImportPlatformRefs: 'kyji:v1:forensic:import-platform-refs',
  forensicVerifyIntegrity: 'kyji:v1:forensic:verify-integrity',
  forensicAnalyzeEvidence: 'kyji:v1:forensic:analyze-evidence',
  forensicParseCapture: 'kyji:v1:forensic:parse-capture',
  forensicCreateIoc: 'kyji:v1:forensic:create-ioc',
  forensicCorrelateIocs: 'kyji:v1:forensic:correlate-iocs',
  forensicRebuildTimeline: 'kyji:v1:forensic:rebuild-timeline',
  forensicAddTimelineNote: 'kyji:v1:forensic:add-timeline-note',
  forensicAddFinding: 'kyji:v1:forensic:add-finding',
  forensicGenerateReport: 'kyji:v1:forensic:generate-report',
  forensicListReports: 'kyji:v1:forensic:list-reports',
  forensicGetReport: 'kyji:v1:forensic:get-report',
  forensicExportReport: 'kyji:v1:forensic:export-report',

  // Phase 8 Intelligence Engine (AI Assistant & Evidence-Grounded Report Drafting) channels
  aiListProviders: 'kyji:v1:ai:list-providers',
  aiValidateProvider: 'kyji:v1:ai:validate-provider',
  aiConfigureProvider: 'kyji:v1:ai:configure-provider',
  aiAskAssistant: 'kyji:v1:ai:ask-assistant',
  aiCancelRequest: 'kyji:v1:ai:cancel-request',
  aiListInteractions: 'kyji:v1:ai:list-interactions',
  aiSubmitProposalDecision: 'kyji:v1:ai:submit-proposal-decision',
  aiGenerateReportDraft: 'kyji:v1:ai:generate-report-draft',
  aiListReportDrafts: 'kyji:v1:ai:list-report-drafts',
  aiGenerateScenarioDraft: 'kyji:v1:ai:generate-scenario-draft',

  // Phase 9 Academy, Connected Campaigns & Mission Authoring channels
  academyListPaths: 'kyji:v1:academy:list-paths',
  academyListCourses: 'kyji:v1:academy:list-courses',
  academyEnrollCourse: 'kyji:v1:academy:enroll-course',
  academyGetCourseDetail: 'kyji:v1:academy:get-course-detail',
  academyGetLessonDetail: 'kyji:v1:academy:get-lesson-detail',
  academySubmitKnowledgeCheck: 'kyji:v1:academy:submit-knowledge-check',
  academyVerifyLessonPractical: 'kyji:v1:academy:verify-lesson-practical',
  academySubmitAssessment: 'kyji:v1:academy:submit-assessment',
  academyGetProgressReport: 'kyji:v1:academy:get-progress-report',
  missionListCampaigns: 'kyji:v1:mission:list-campaigns',
  authoringListDrafts: 'kyji:v1:authoring:list-drafts',
  authoringGetDraft: 'kyji:v1:authoring:get-draft',
  authoringSaveDraft: 'kyji:v1:authoring:save-draft',
  authoringValidateDraft: 'kyji:v1:authoring:validate-draft',
  authoringReviewDraft: 'kyji:v1:authoring:review-draft',
  authoringListReviews: 'kyji:v1:authoring:list-reviews',
  authoringListPublishedVersions: 'kyji:v1:authoring:list-published-versions',
  authoringArchiveVersion: 'kyji:v1:authoring:archive-version',
} as const;

export type IpcChannel = (typeof IPC_CHANNELS)[keyof typeof IPC_CHANNELS];

export const ALL_IPC_CHANNELS: readonly IpcChannel[] = Object.values(IPC_CHANNELS);
