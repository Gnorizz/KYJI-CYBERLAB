import { useCallback, useEffect, useState } from 'react';
import type {
  AppInfo,
  BackupRecord,
  LogEntry,
  LogsQuery,
  SystemReadiness,
} from '@shared/contracts/app';
import type {
  ApprovalDecisionInput,
  ApprovalRecord,
  AuditEvent,
  AuditQuery,
  ExecutionJob,
  ExecutionSystemStatus,
} from '@shared/contracts/execution';
import type {
  ConfirmLabActionInput,
  CreateManagedLabInput,
  LabActionApprovalTicket,
  LabActionOutcome,
  LabLifecycleAction,
  ManagedLabDetail,
  ManagedLabSummary,
  ProviderStatus,
  ReconciliationReport,
} from '@shared/contracts/range';
import type {
  ChallengeSubmissionPayload,
  MissionCatalogueItem,
  MissionCatalogueQuery,
  MissionDetail,
  MissionInstanceDetail,
  MissionInstanceSummary,
  RevealHintOutcome,
  SubmitChallengeOutcome,
} from '@shared/contracts/mission';
import type {
  CancelOperationInput,
  CheckCapabilitiesInput,
  ConfirmOperationInput,
  ConfirmSessionCommandInput,
  ConfirmSessionCommandResult,
  ConfirmSessionOpenInput,
  ConfirmSessionOpenResult,
  DiscoveriesQuery,
  LabDiscoveriesReport,
  LabSessionSummary,
  OperationApprovalTicket,
  OperationEvidenceQuery,
  OperationEvidenceRecord,
  OperationalRunDetail,
  OperationalRunSummary,
  OperationsQuery,
  RequestOperationInput,
  RequestSessionCommandResult,
  SessionOpenApprovalTicket,
  ToolCapabilityReport,
  ToolDefinitionPublic,
} from '@shared/contracts/operations';
import type {
  AddInvestigationFindingInput,
  AlertsQuery,
  CheckSourcesInput,
  CollectionRunSummary,
  CollectTelemetryInput,
  ConfirmResponseActionInput,
  CreateInvestigationInput,
  DefensiveAlert,
  DefensiveOverview,
  DefensiveOverviewQuery,
  DefensiveSourceDefinition,
  DefensiveSourceStatus,
  DetectionRuleDefinition,
  DetectionRunResult,
  FixturePackSummary,
  InvestigationDetail,
  InvestigationSummary,
  InvestigationsQuery,
  LinkInvestigationItemInput,
  LoadFixturePackInput,
  PinEventInput,
  RequestResponseActionInput,
  ResponseActionCapability,
  ResponseActionRecord,
  ResponseActionTicket,
  ResponseActionsQuery,
  RunDetectionsInput,
  SecurityEvent,
  SecurityEventPage,
  SecurityEventQuery,
  SetDetectionRuleEnabledInput,
  TransitionAlertInput,
  UpdateInvestigationStatusInput,
} from '@shared/contracts/defensive';
import {
  DEFAULT_APP_SETTINGS,
  type AppSettings,
  type AppSettingsPatch,
} from '@shared/contracts/settings';
import type {
  AcademyProgressReport,
  ArchivePublishedVersionInput,
  AssessmentOutcome,
  AuthoredMissionVersionSummary,
  CampaignSummary,
  CourseDetailView,
  CourseSummary,
  GenerateScenarioDraftInput,
  GenerateScenarioDraftResult,
  KnowledgeCheckOutcome,
  LearningPathSummary,
  LessonDetailView,
  MissionAuthoringDraftRecord,
  MissionAuthoringReviewRecord,
  ReviewAuthoringDraftInput,
  SaveAuthoringDraftInput,
  SubmitCourseAssessmentInput,
  SubmitKnowledgeCheckInput,
  VerifyLessonPracticalInput,
} from '@shared/contracts/academy';
import { getDesktopBridge, type DesktopBridgeStatus } from '@/services/desktop-client';

export interface DesktopState {
  readonly bridge: DesktopBridgeStatus;
  readonly loading: boolean;
  readonly error: string | null;
  readonly appInfo: AppInfo | null;
  readonly readiness: SystemReadiness | null;
  readonly settings: AppSettings;
  readonly backups: BackupRecord[];
  readonly logs: LogEntry[];
  readonly executionStatus: ExecutionSystemStatus | null;
  readonly approvals: ApprovalRecord[];
  readonly jobs: ExecutionJob[];
  readonly auditEvents: AuditEvent[];
  readonly providerStatus: ProviderStatus | null;
  readonly managedLabs: ManagedLabSummary[];
  readonly reconciliationReport: ReconciliationReport | null;
  readonly missionCatalogue: MissionCatalogueItem[];
  readonly missionHistory: MissionInstanceSummary[];
  readonly activeMission: MissionInstanceDetail | null;
  readonly operationalTools: ToolDefinitionPublic[];
  readonly toolCapabilities: ToolCapabilityReport[];
  readonly operationalRuns: OperationalRunSummary[];
  readonly operationEvidence: OperationEvidenceRecord[];
  readonly discoveries: LabDiscoveriesReport | null;
  readonly labSessions: LabSessionSummary[];
  readonly defensiveOverview: DefensiveOverview | null;
  readonly defensiveSources: DefensiveSourceDefinition[];
  readonly defensiveSourceStatuses: DefensiveSourceStatus[];
  readonly fixturePacks: FixturePackSummary[];
  readonly collectionRuns: CollectionRunSummary[];
  readonly securityEventsPage: SecurityEventPage | null;
  readonly detectionRules: DetectionRuleDefinition[];
  readonly lastDetectionRun: DetectionRunResult | null;
  readonly defensiveAlerts: DefensiveAlert[];
  readonly investigations: InvestigationSummary[];
  readonly activeInvestigation: InvestigationDetail | null;
  readonly responseCapabilities: ResponseActionCapability[];
  readonly responseActions: ResponseActionRecord[];
  readonly academyPaths: LearningPathSummary[];
  readonly academyCourses: CourseSummary[];
  readonly academyProgressReport: AcademyProgressReport | null;
  readonly campaigns: CampaignSummary[];
  readonly authoringDrafts: MissionAuthoringDraftRecord[];
  readonly authoringPublishedVersions: AuthoredMissionVersionSummary[];
  readonly busyAction: string | null;
  readonly actionFeedback: { kind: 'success' | 'error'; message: string } | null;
  refreshAll(): Promise<void>;
  updateSettings(patch: AppSettingsPatch): Promise<boolean>;
  resetSettings(): Promise<boolean>;
  createBackup(): Promise<boolean>;
  refreshLogs(query?: LogsQuery): Promise<void>;
  decideApproval(input: ApprovalDecisionInput): Promise<boolean>;
  cancelJob(jobId: string, reason?: string): Promise<boolean>;
  refreshAuditEvents(query?: AuditQuery): Promise<void>;
  refreshRangeProvider(): Promise<ProviderStatus | null>;
  refreshManagedLabs(): Promise<ManagedLabSummary[]>;
  getManagedLabDetails(labId: string): Promise<ManagedLabDetail | null>;
  createManagedLab(input: CreateManagedLabInput): Promise<ManagedLabDetail | null>;
  requestLabAction(labId: string, action: LabLifecycleAction): Promise<LabActionApprovalTicket | null>;
  confirmLabAction(input: ConfirmLabActionInput): Promise<LabActionOutcome | null>;
  refreshLabHealth(labId: string): Promise<ManagedLabDetail | null>;
  reconcileRange(): Promise<ReconciliationReport | null>;
  removeOrphanResource(issueId: string): Promise<ReconciliationReport | null>;
  refreshMissionCatalogue(query?: MissionCatalogueQuery): Promise<MissionCatalogueItem[]>;
  refreshMissionHistory(): Promise<MissionInstanceSummary[]>;
  getMissionDetails(missionId: string): Promise<MissionDetail | null>;
  startMission(missionId: string, existingLabId?: string): Promise<MissionInstanceDetail | null>;
  loadMissionInstance(instanceId: string): Promise<MissionInstanceDetail | null>;
  submitMissionChallenge(
    instanceId: string,
    objectiveId: string,
    submission: ChallengeSubmissionPayload,
  ): Promise<SubmitChallengeOutcome | null>;
  revealMissionHint(instanceId: string, hintId: string): Promise<RevealHintOutcome | null>;
  skipMissionObjective(instanceId: string, objectiveId: string): Promise<MissionInstanceDetail | null>;
  pauseMission(instanceId: string): Promise<MissionInstanceDetail | null>;
  resumeMission(instanceId: string): Promise<MissionInstanceDetail | null>;
  cancelMission(instanceId: string, reason?: string): Promise<MissionInstanceDetail | null>;
  resetMission(instanceId: string): Promise<MissionInstanceDetail | null>;
  checkToolCapabilities(input?: CheckCapabilitiesInput): Promise<ToolCapabilityReport[]>;
  requestOperation(input: RequestOperationInput): Promise<OperationApprovalTicket | null>;
  confirmOperation(input: ConfirmOperationInput): Promise<OperationalRunDetail | null>;
  cancelOperation(input: CancelOperationInput): Promise<OperationalRunSummary | null>;
  refreshOperations(query?: OperationsQuery): Promise<OperationalRunSummary[]>;
  getOperation(runId: string): Promise<OperationalRunDetail | null>;
  refreshOperationEvidence(query?: OperationEvidenceQuery): Promise<OperationEvidenceRecord[]>;
  refreshDiscoveries(query?: DiscoveriesQuery): Promise<LabDiscoveriesReport | null>;
  requestSessionOpen(labId: string, targetId: string): Promise<SessionOpenApprovalTicket | null>;
  confirmSessionOpen(input: ConfirmSessionOpenInput): Promise<ConfirmSessionOpenResult | null>;
  requestSessionCommand(
    sessionId: string,
    command: string,
  ): Promise<RequestSessionCommandResult | null>;
  confirmSessionCommand(
    input: ConfirmSessionCommandInput,
  ): Promise<ConfirmSessionCommandResult | null>;
  closeLabSession(sessionId: string, reason?: string): Promise<LabSessionSummary | null>;
  refreshLabSessions(labId?: string): Promise<LabSessionSummary[]>;
  refreshDefensiveWorkspace(scope?: { labId?: string; targetId?: string }): Promise<void>;
  checkDefensiveSources(input?: CheckSourcesInput): Promise<DefensiveSourceStatus[]>;
  loadFixturePack(input: LoadFixturePackInput): Promise<CollectionRunSummary | null>;
  collectKyjiTelemetry(query?: DefensiveOverviewQuery): Promise<CollectionRunSummary | null>;
  collectFromTarget(input: CollectTelemetryInput): Promise<CollectionRunSummary | null>;
  querySecurityEvents(query?: SecurityEventQuery): Promise<SecurityEventPage | null>;
  pinSecurityEvent(input: PinEventInput): Promise<SecurityEvent | null>;
  setDetectionRuleEnabled(
    input: SetDetectionRuleEnabledInput,
  ): Promise<DetectionRuleDefinition | null>;
  runDetections(input?: RunDetectionsInput): Promise<DetectionRunResult | null>;
  refreshDefensiveAlerts(query?: AlertsQuery): Promise<DefensiveAlert[]>;
  transitionAlert(input: TransitionAlertInput): Promise<DefensiveAlert | null>;
  refreshInvestigations(query?: InvestigationsQuery): Promise<InvestigationSummary[]>;
  getInvestigation(investigationId: string): Promise<InvestigationDetail | null>;
  createInvestigation(input: CreateInvestigationInput): Promise<InvestigationDetail | null>;
  linkInvestigationItem(input: LinkInvestigationItemInput): Promise<InvestigationDetail | null>;
  addInvestigationFinding(input: AddInvestigationFindingInput): Promise<InvestigationDetail | null>;
  updateInvestigationStatus(
    input: UpdateInvestigationStatusInput,
  ): Promise<InvestigationDetail | null>;
  refreshResponseCapabilities(input?: CheckSourcesInput): Promise<ResponseActionCapability[]>;
  refreshResponseActions(query?: ResponseActionsQuery): Promise<ResponseActionRecord[]>;
  requestResponseAction(input: RequestResponseActionInput): Promise<ResponseActionTicket | null>;
  confirmResponseAction(input: ConfirmResponseActionInput): Promise<ResponseActionRecord | null>;
  refreshAcademy(): Promise<void>;
  refreshCampaigns(): Promise<CampaignSummary[]>;
  enrollAcademyCourse(courseId: string): Promise<CourseDetailView | null>;
  getAcademyCourseDetail(courseId: string): Promise<CourseDetailView | null>;
  getAcademyLessonDetail(courseId: string, lessonId: string): Promise<LessonDetailView | null>;
  submitAcademyKnowledgeCheck(
    input: SubmitKnowledgeCheckInput,
  ): Promise<KnowledgeCheckOutcome | null>;
  verifyAcademyLessonPractical(
    input: VerifyLessonPracticalInput,
  ): Promise<LessonDetailView | null>;
  submitAcademyAssessment(input: SubmitCourseAssessmentInput): Promise<AssessmentOutcome | null>;
  refreshAuthoring(): Promise<void>;
  getAuthoringDraft(draftId: string): Promise<MissionAuthoringDraftRecord | null>;
  saveAuthoringDraft(input: SaveAuthoringDraftInput): Promise<MissionAuthoringDraftRecord | null>;
  validateAuthoringDraft(draftId: string): Promise<MissionAuthoringDraftRecord | null>;
  reviewAuthoringDraft(
    input: ReviewAuthoringDraftInput,
  ): Promise<MissionAuthoringDraftRecord | null>;
  listAuthoringReviews(draftId: string): Promise<MissionAuthoringReviewRecord[]>;
  archivePublishedAuthoredVersion(
    input: ArchivePublishedVersionInput,
  ): Promise<AuthoredMissionVersionSummary | null>;
  generateAiScenarioDraft(
    input: GenerateScenarioDraftInput,
  ): Promise<GenerateScenarioDraftResult | null>;
  clearFeedback(): void;
}

export function useDesktopState(): DesktopState {
  const [bridge] = useState<DesktopBridgeStatus>(() => getDesktopBridge());
  const [loading, setLoading] = useState<boolean>(bridge.available);
  const [error, setError] = useState<string | null>(null);
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [readiness, setReadiness] = useState<SystemReadiness | null>(null);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_APP_SETTINGS);
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [executionStatus, setExecutionStatus] = useState<ExecutionSystemStatus | null>(null);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [jobs, setJobs] = useState<ExecutionJob[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [providerStatus, setProviderStatus] = useState<ProviderStatus | null>(null);
  const [managedLabs, setManagedLabs] = useState<ManagedLabSummary[]>([]);
  const [reconciliationReport, setReconciliationReport] = useState<ReconciliationReport | null>(null);
  const [missionCatalogue, setMissionCatalogue] = useState<MissionCatalogueItem[]>([]);
  const [missionHistory, setMissionHistory] = useState<MissionInstanceSummary[]>([]);
  const [activeMission, setActiveMission] = useState<MissionInstanceDetail | null>(null);
  const [operationalTools, setOperationalTools] = useState<ToolDefinitionPublic[]>([]);
  const [toolCapabilities, setToolCapabilities] = useState<ToolCapabilityReport[]>([]);
  const [operationalRuns, setOperationalRuns] = useState<OperationalRunSummary[]>([]);
  const [operationEvidence, setOperationEvidence] = useState<OperationEvidenceRecord[]>([]);
  const [discoveries, setDiscoveries] = useState<LabDiscoveriesReport | null>(null);
  const [labSessions, setLabSessions] = useState<LabSessionSummary[]>([]);
  const [defensiveOverview, setDefensiveOverview] = useState<DefensiveOverview | null>(null);
  const [defensiveSources, setDefensiveSources] = useState<DefensiveSourceDefinition[]>([]);
  const [defensiveSourceStatuses, setDefensiveSourceStatuses] = useState<DefensiveSourceStatus[]>([]);
  const [fixturePacks, setFixturePacks] = useState<FixturePackSummary[]>([]);
  const [collectionRuns, setCollectionRuns] = useState<CollectionRunSummary[]>([]);
  const [securityEventsPage, setSecurityEventsPage] = useState<SecurityEventPage | null>(null);
  const [detectionRules, setDetectionRules] = useState<DetectionRuleDefinition[]>([]);
  const [lastDetectionRun, setLastDetectionRun] = useState<DetectionRunResult | null>(null);
  const [defensiveAlerts, setDefensiveAlerts] = useState<DefensiveAlert[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [activeInvestigation, setActiveInvestigation] = useState<InvestigationDetail | null>(null);
  const [responseCapabilities, setResponseCapabilities] = useState<ResponseActionCapability[]>([]);
  const [responseActions, setResponseActions] = useState<ResponseActionRecord[]>([]);
  const [academyPaths, setAcademyPaths] = useState<LearningPathSummary[]>([]);
  const [academyCourses, setAcademyCourses] = useState<CourseSummary[]>([]);
  const [academyProgressReport, setAcademyProgressReport] =
    useState<AcademyProgressReport | null>(null);
  const [campaigns, setCampaigns] = useState<CampaignSummary[]>([]);
  const [authoringDrafts, setAuthoringDrafts] = useState<MissionAuthoringDraftRecord[]>([]);
  const [authoringPublishedVersions, setAuthoringPublishedVersions] = useState<
    AuthoredMissionVersionSummary[]
  >([]);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<{
    kind: 'success' | 'error';
    message: string;
  } | null>(null);

  const refreshAll = useCallback(async () => {
    if (!bridge.available) {
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const [
        infoRes,
        readinessRes,
        settingsRes,
        backupsRes,
        logsRes,
        execStatusRes,
        approvalsRes,
        jobsRes,
        auditRes,
        labsRes,
        catalogueRes,
        historyRes,
        opsToolsRes,
        opsRunsRes,
        opsEvdRes,
        opsDiscRes,
        sessionsRes,
        defOverviewRes,
        pathsRes,
        coursesRes,
        academyReportRes,
        campaignsRes,
        draftsRes,
        publishedRes,
      ] = await Promise.all([
        bridge.api.getAppInfo(),
        bridge.api.getReadiness(),
        bridge.api.getSettings(),
        bridge.api.listDatabaseBackups(),
        bridge.api.listRecentLogs({ limit: 100 }),
        bridge.api.getExecutionStatus(),
        bridge.api.listApprovals({ limit: 50 }),
        bridge.api.listJobs({ limit: 50 }),
        bridge.api.listAuditEvents({ limit: 100 }),
        bridge.api.listManagedLabs(),
        bridge.api.listMissionCatalogue(),
        bridge.api.listMissionHistory({ limit: 50 }),
        bridge.api.listOperationalTools(),
        bridge.api.listOperations({ limit: 50 }),
        bridge.api.listOperationEvidence({ limit: 50 }),
        bridge.api.listDiscoveries(),
        bridge.api.listLabSessions({ includeClosed: false }),
        bridge.api.getDefensiveOverview(),
        bridge.api.listAcademyPaths(),
        bridge.api.listAcademyCourses(),
        bridge.api.getAcademyProgressReport(),
        bridge.api.listCampaigns(),
        bridge.api.listAuthoringDrafts(),
        bridge.api.listPublishedAuthoredVersions(),
      ]);

      if (infoRes.ok) {
        setAppInfo(infoRes.data);
      } else {
        setError(infoRes.error.message);
      }

      if (readinessRes.ok) setReadiness(readinessRes.data);
      if (settingsRes.ok) setSettings(settingsRes.data);
      if (backupsRes.ok) setBackups(backupsRes.data);
      if (logsRes.ok) setLogs(logsRes.data);
      if (execStatusRes.ok) setExecutionStatus(execStatusRes.data);
      if (approvalsRes.ok) setApprovals(approvalsRes.data);
      if (jobsRes.ok) setJobs(jobsRes.data);
      if (auditRes.ok) setAuditEvents(auditRes.data);
      if (labsRes.ok) setManagedLabs(labsRes.data);
      if (catalogueRes.ok) setMissionCatalogue(catalogueRes.data);
      if (historyRes.ok) setMissionHistory(historyRes.data);
      if (opsToolsRes.ok) setOperationalTools(opsToolsRes.data);
      if (opsRunsRes.ok) setOperationalRuns(opsRunsRes.data);
      if (opsEvdRes.ok) setOperationEvidence(opsEvdRes.data);
      if (opsDiscRes.ok) setDiscoveries(opsDiscRes.data);
      if (sessionsRes.ok) setLabSessions(sessionsRes.data);
      if (defOverviewRes.ok) setDefensiveOverview(defOverviewRes.data);
      if (pathsRes.ok) setAcademyPaths(pathsRes.data);
      if (coursesRes.ok) setAcademyCourses(coursesRes.data);
      if (academyReportRes.ok) setAcademyProgressReport(academyReportRes.data);
      if (campaignsRes.ok) setCampaigns(campaignsRes.data);
      if (draftsRes.ok) setAuthoringDrafts(draftsRes.data);
      if (publishedRes.ok) setAuthoringPublishedVersions(publishedRes.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to communicate with desktop process.');
    } finally {
      setLoading(false);
    }
  }, [bridge]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    const root = document.documentElement;
    if (settings.reduceMotion) {
      root.classList.add('reduce-motion');
    } else {
      root.classList.remove('reduce-motion');
    }
  }, [settings.reduceMotion]);

  const updateSettings = useCallback(
    async (patch: AppSettingsPatch): Promise<boolean> => {
      if (!bridge.available) {
        setActionFeedback({
          kind: 'error',
          message: 'Settings cannot be persisted because the Electron desktop runtime is unavailable.',
        });
        return false;
      }

      setBusyAction('settings');
      setActionFeedback(null);
      try {
        const res = await bridge.api.updateSettings(patch);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return false;
        }
        setSettings(res.data);
        setActionFeedback({ kind: 'success', message: 'Preferences saved to local SQLite database.' });
        return true;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to save preferences.',
        });
        return false;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge],
  );

  const resetSettings = useCallback(async (): Promise<boolean> => {
    if (!bridge.available) return false;
    setBusyAction('reset');
    setActionFeedback(null);
    try {
      const res = await bridge.api.resetSettings();
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return false;
      }
      setSettings(res.data);
      setActionFeedback({ kind: 'success', message: 'Preferences reset to defaults.' });
      return true;
    } catch (err) {
      setActionFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Failed to reset preferences.',
      });
      return false;
    } finally {
      setBusyAction(null);
    }
  }, [bridge]);

  const createBackup = useCallback(async (): Promise<boolean> => {
    if (!bridge.available) return false;
    setBusyAction('backup');
    setActionFeedback(null);
    try {
      const res = await bridge.api.createDatabaseBackup();
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return false;
      }
      setActionFeedback({
        kind: 'success',
        message: `Verified backup created: ${res.data.fileName}`,
      });
      await refreshAll();
      return true;
    } catch (err) {
      setActionFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Backup creation failed.',
      });
      return false;
    } finally {
      setBusyAction(null);
    }
  }, [bridge, refreshAll]);

  const refreshLogs = useCallback(
    async (query?: LogsQuery) => {
      if (!bridge.available) return;
      const res = await bridge.api.listRecentLogs(query);
      if (res.ok) {
        setLogs(res.data);
      }
    },
    [bridge],
  );

  const decideApproval = useCallback(
    async (input: ApprovalDecisionInput): Promise<boolean> => {
      if (!bridge.available) return false;
      setBusyAction(`approval:${input.approvalId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.decideApproval(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return false;
        }
        setActionFeedback({
          kind: 'success',
          message: `Approval ${res.data.status}.`,
        });
        await refreshAll();
        return true;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to record approval decision.',
        });
        return false;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAll],
  );

  const cancelJob = useCallback(
    async (jobId: string, reason?: string): Promise<boolean> => {
      if (!bridge.available) return false;
      setBusyAction(`job:${jobId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.cancelJob(reason ? { jobId, reason } : { jobId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return false;
        }
        setActionFeedback({
          kind: 'success',
          message: `Job state updated to ${res.data.state}.`,
        });
        await refreshAll();
        return true;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to cancel execution job.',
        });
        return false;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAll],
  );

  const refreshAuditEvents = useCallback(
    async (query?: AuditQuery) => {
      if (!bridge.available) return;
      const res = await bridge.api.listAuditEvents(query);
      if (res.ok) {
        setAuditEvents(res.data);
      }
    },
    [bridge],
  );

  const refreshRangeProvider = useCallback(async (): Promise<ProviderStatus | null> => {
    if (!bridge.available) return null;
    setBusyAction('range:provider');
    try {
      const res = await bridge.api.getRangeProviderStatus();
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      setProviderStatus(res.data);
      return res.data;
    } catch (err) {
      setActionFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to inspect Docker provider status.',
      });
      return null;
    } finally {
      setBusyAction(null);
    }
  }, [bridge]);

  const refreshManagedLabs = useCallback(async (): Promise<ManagedLabSummary[]> => {
    if (!bridge.available) return [];
    const res = await bridge.api.listManagedLabs();
    if (res.ok) {
      setManagedLabs(res.data);
      return res.data;
    }
    return [];
  }, [bridge]);

  const getManagedLabDetails = useCallback(
    async (labId: string): Promise<ManagedLabDetail | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getManagedLabDetails({ labId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      return res.data;
    },
    [bridge],
  );

  const createManagedLab = useCallback(
    async (input: CreateManagedLabInput): Promise<ManagedLabDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('range:create');
      setActionFeedback(null);
      try {
        const res = await bridge.api.createManagedLab(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Created isolated draft lab "${res.data.name}" (${res.data.network?.subnetCidr ?? 'no subnet'}). No containers started or images pulled.`,
        });
        await refreshAll();
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to create lab configuration.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAll],
  );

  const requestLabAction = useCallback(
    async (labId: string, action: LabLifecycleAction): Promise<LabActionApprovalTicket | null> => {
      if (!bridge.available) return null;
      setBusyAction(`range:request:${action}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.requestLabAction({ labId, action });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : `Failed to request "${action}".`,
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge],
  );

  const confirmLabAction = useCallback(
    async (input: ConfirmLabActionInput): Promise<LabActionOutcome | null> => {
      if (!bridge.available) return null;
      setBusyAction(`range:confirm:${input.decision}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.confirmLabAction(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: res.data.decision === 'denied' || res.data.jobState === 'completed' ? 'success' : 'error',
          message: res.data.message,
        });
        await refreshAll();
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to execute confirmed lab action.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAll],
  );

  const refreshLabHealth = useCallback(
    async (labId: string): Promise<ManagedLabDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction(`range:health:${labId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.refreshLabHealth({ labId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        await refreshManagedLabs();
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to inspect target health.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshManagedLabs],
  );

  const reconcileRange = useCallback(async (): Promise<ReconciliationReport | null> => {
    if (!bridge.available) return null;
    setBusyAction('range:reconcile');
    setActionFeedback(null);
    try {
      const res = await bridge.api.reconcileRange();
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      setReconciliationReport(res.data);
      setActionFeedback({
        kind: res.data.issuesFound === 0 ? 'success' : 'error',
        message: res.data.message,
      });
      await refreshManagedLabs();
      return res.data;
    } catch (err) {
      setActionFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Reconciliation failed.',
      });
      return null;
    } finally {
      setBusyAction(null);
    }
  }, [bridge, refreshManagedLabs]);

  const removeOrphanResource = useCallback(
    async (issueId: string): Promise<ReconciliationReport | null> => {
      if (!bridge.available) return null;
      setBusyAction(`range:orphan:${issueId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.removeOrphanResource({ issueId, confirmOwnership: true });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setReconciliationReport(res.data);
        setActionFeedback({
          kind: 'success',
          message: 'Verified orphaned resource removed and range re-reconciled.',
        });
        await refreshManagedLabs();
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to remove orphaned resource.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshManagedLabs],
  );

  const refreshMissionCatalogue = useCallback(
    async (query?: MissionCatalogueQuery): Promise<MissionCatalogueItem[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listMissionCatalogue(query);
      if (res.ok) {
        setMissionCatalogue(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const refreshMissionHistory = useCallback(async (): Promise<MissionInstanceSummary[]> => {
    if (!bridge.available) return [];
    const res = await bridge.api.listMissionHistory({ limit: 50 });
    if (res.ok) {
      setMissionHistory(res.data);
      return res.data;
    }
    return [];
  }, [bridge]);

  const syncMissionViews = useCallback(async () => {
    if (!bridge.available) return;
    const [catRes, histRes, campRes, pathsRes, coursesRes, reportRes] = await Promise.all([
      bridge.api.listMissionCatalogue(),
      bridge.api.listMissionHistory({ limit: 50 }),
      bridge.api.listCampaigns(),
      bridge.api.listAcademyPaths(),
      bridge.api.listAcademyCourses(),
      bridge.api.getAcademyProgressReport(),
    ]);
    if (catRes.ok) setMissionCatalogue(catRes.data);
    if (histRes.ok) setMissionHistory(histRes.data);
    if (campRes.ok) setCampaigns(campRes.data);
    if (pathsRes.ok) setAcademyPaths(pathsRes.data);
    if (coursesRes.ok) setAcademyCourses(coursesRes.data);
    if (reportRes.ok) setAcademyProgressReport(reportRes.data);
  }, [bridge]);

  const getMissionDetails = useCallback(
    async (missionId: string): Promise<MissionDetail | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getMissionDetails({ missionId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      return res.data;
    },
    [bridge],
  );

  const startMission = useCallback(
    async (missionId: string, existingLabId?: string): Promise<MissionInstanceDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction(`mission:start:${missionId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.startMission(
          existingLabId ? { missionId, existingLabId } : { missionId },
        );
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data);
        setActionFeedback({
          kind: 'success',
          message: `Mission "${res.data.missionTitle}" started (${res.data.state}).`,
        });
        await syncMissionViews();
        if (res.data.labId) {
          await refreshManagedLabs();
        }
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to start mission.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshManagedLabs, syncMissionViews],
  );

  const loadMissionInstance = useCallback(
    async (instanceId: string): Promise<MissionInstanceDetail | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getMissionInstance({ instanceId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      setActiveMission(res.data);
      return res.data;
    },
    [bridge],
  );

  const submitMissionChallenge = useCallback(
    async (
      instanceId: string,
      objectiveId: string,
      submission: ChallengeSubmissionPayload,
    ): Promise<SubmitChallengeOutcome | null> => {
      if (!bridge.available) return null;
      setBusyAction(`mission:submit:${objectiveId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.submitMissionChallenge({
          instanceId,
          objectiveId,
          submission,
        });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data.instance);
        setActionFeedback({
          kind: res.data.validation.verdict === 'verified' ? 'success' : 'error',
          message: `${res.data.validation.verdict}: ${res.data.validation.reason}`,
        });
        await syncMissionViews();
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Challenge submission failed.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, syncMissionViews],
  );

  const revealMissionHint = useCallback(
    async (instanceId: string, hintId: string): Promise<RevealHintOutcome | null> => {
      if (!bridge.available) return null;
      setBusyAction(`mission:hint:${hintId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.revealMissionHint({ instanceId, hintId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data.instance);
        setActionFeedback({
          kind: 'success',
          message:
            res.data.hint.scorePenalty > 0
              ? `Hint revealed (−${res.data.hint.scorePenalty} pts applied to score).`
              : 'Hint revealed (no score penalty).',
        });
        await syncMissionViews();
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to reveal hint.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, syncMissionViews],
  );

  const skipMissionObjective = useCallback(
    async (instanceId: string, objectiveId: string): Promise<MissionInstanceDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction(`mission:skip:${objectiveId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.skipMissionObjective({ instanceId, objectiveId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data);
        setActionFeedback({ kind: 'success', message: 'Optional objective skipped.' });
        await syncMissionViews();
        return res.data;
      } catch (err) {
        setActionFeedback({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Failed to skip objective.',
        });
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, syncMissionViews],
  );

  const pauseMission = useCallback(
    async (instanceId: string): Promise<MissionInstanceDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('mission:pause');
      setActionFeedback(null);
      try {
        const res = await bridge.api.pauseMission({ instanceId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data);
        await syncMissionViews();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, syncMissionViews],
  );

  const resumeMission = useCallback(
    async (instanceId: string): Promise<MissionInstanceDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('mission:resume');
      setActionFeedback(null);
      try {
        const res = await bridge.api.resumeMission({ instanceId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data);
        await syncMissionViews();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, syncMissionViews],
  );

  const cancelMission = useCallback(
    async (instanceId: string, reason?: string): Promise<MissionInstanceDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('mission:cancel');
      setActionFeedback(null);
      try {
        const res = await bridge.api.cancelMission(reason ? { instanceId, reason } : { instanceId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data);
        setActionFeedback({ kind: 'success', message: 'Mission cancelled; history preserved.' });
        await syncMissionViews();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, syncMissionViews],
  );

  const resetMission = useCallback(
    async (instanceId: string): Promise<MissionInstanceDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('mission:reset');
      setActionFeedback(null);
      try {
        const res = await bridge.api.resetMission({ instanceId, confirmReset: true });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveMission(res.data);
        setActionFeedback({
          kind: 'success',
          message: 'Mission reset safely; prior attempt history preserved.',
        });
        await syncMissionViews();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, syncMissionViews],
  );

  const checkToolCapabilities = useCallback(
    async (input?: CheckCapabilitiesInput): Promise<ToolCapabilityReport[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.checkToolCapabilities(input);
      if (res.ok) {
        setToolCapabilities(res.data);
        return res.data;
      }
      setActionFeedback({ kind: 'error', message: res.error.message });
      return [];
    },
    [bridge],
  );

  const refreshOperations = useCallback(
    async (query?: OperationsQuery): Promise<OperationalRunSummary[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listOperations(query ?? { limit: 50 });
      if (res.ok) {
        setOperationalRuns(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const refreshOperationEvidence = useCallback(
    async (query?: OperationEvidenceQuery): Promise<OperationEvidenceRecord[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listOperationEvidence(query ?? { limit: 50 });
      if (res.ok) {
        setOperationEvidence(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const refreshDiscoveries = useCallback(
    async (query?: DiscoveriesQuery): Promise<LabDiscoveriesReport | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.listDiscoveries(query);
      if (res.ok) {
        setDiscoveries(res.data);
        return res.data;
      }
      return null;
    },
    [bridge],
  );

  const refreshLabSessions = useCallback(
    async (labId?: string): Promise<LabSessionSummary[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listLabSessions(
        labId ? { labId, includeClosed: false } : { includeClosed: false },
      );
      if (res.ok) {
        setLabSessions(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const requestOperation = useCallback(
    async (input: RequestOperationInput): Promise<OperationApprovalTicket | null> => {
      if (!bridge.available) return null;
      setBusyAction(`ops:request:${input.toolId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.requestOperation(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge],
  );

  const confirmOperation = useCallback(
    async (input: ConfirmOperationInput): Promise<OperationalRunDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction(`ops:confirm:${input.decision}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.confirmOperation(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: res.data.status === 'completed' || input.decision === 'deny' ? 'success' : 'error',
          message:
            input.decision === 'deny'
              ? 'Operation denied before execution.'
              : res.data.summary ?? res.data.errorMessage ?? `Operation ended in state "${res.data.status}".`,
        });
        await Promise.all([
          refreshOperations(),
          refreshOperationEvidence(),
          refreshDiscoveries(),
        ]);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDiscoveries, refreshOperationEvidence, refreshOperations],
  );

  const cancelOperation = useCallback(
    async (input: CancelOperationInput): Promise<OperationalRunSummary | null> => {
      if (!bridge.available) return null;
      setBusyAction(`ops:cancel:${input.runId}`);
      try {
        const res = await bridge.api.cancelOperation(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        await refreshOperations();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshOperations],
  );

  const getOperation = useCallback(
    async (runId: string): Promise<OperationalRunDetail | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getOperation({ runId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      return res.data;
    },
    [bridge],
  );

  const requestSessionOpen = useCallback(
    async (labId: string, targetId: string): Promise<SessionOpenApprovalTicket | null> => {
      if (!bridge.available) return null;
      setBusyAction('session:request-open');
      setActionFeedback(null);
      try {
        const res = await bridge.api.requestSessionOpen({ labId, targetId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge],
  );

  const confirmSessionOpen = useCallback(
    async (input: ConfirmSessionOpenInput): Promise<ConfirmSessionOpenResult | null> => {
      if (!bridge.available) return null;
      setBusyAction('session:confirm-open');
      setActionFeedback(null);
      try {
        const res = await bridge.api.confirmSessionOpen(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: res.data.decision === 'granted' ? 'success' : 'error',
          message: res.data.message,
        });
        await refreshLabSessions();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshLabSessions],
  );

  const requestSessionCommand = useCallback(
    async (sessionId: string, command: string): Promise<RequestSessionCommandResult | null> => {
      if (!bridge.available) return null;
      setBusyAction('session:request-command');
      try {
        const res = await bridge.api.requestSessionCommand({ sessionId, command });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        await refreshLabSessions();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshLabSessions],
  );

  const confirmSessionCommand = useCallback(
    async (input: ConfirmSessionCommandInput): Promise<ConfirmSessionCommandResult | null> => {
      if (!bridge.available) return null;
      setBusyAction('session:confirm-command');
      try {
        const res = await bridge.api.confirmSessionCommand(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        await refreshLabSessions();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshLabSessions],
  );

  const closeLabSession = useCallback(
    async (sessionId: string, reason?: string): Promise<LabSessionSummary | null> => {
      if (!bridge.available) return null;
      setBusyAction(`session:close:${sessionId}`);
      try {
        const res = await bridge.api.closeLabSession(reason ? { sessionId, reason } : { sessionId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        await refreshLabSessions();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshLabSessions],
  );

  const refreshDefensiveWorkspace = useCallback(
    async (scope?: { labId?: string; targetId?: string }) => {
      if (!bridge.available) return;
      const labQuery = scope?.labId ? { labId: scope.labId } : undefined;
      const [
        overviewRes,
        sourcesRes,
        statusesRes,
        packsRes,
        runsRes,
        eventsRes,
        rulesRes,
        alertsRes,
        invRes,
        respCapRes,
        respActRes,
      ] = await Promise.all([
        bridge.api.getDefensiveOverview(labQuery),
        bridge.api.listDefensiveSources(),
        bridge.api.checkDefensiveSources(scope),
        bridge.api.listFixturePacks(),
        bridge.api.listCollectionRuns(labQuery),
        bridge.api.querySecurityEvents({ ...(labQuery ?? {}), limit: 50, offset: 0 }),
        bridge.api.listDetectionRules(),
        bridge.api.listAlerts({ ...(labQuery ?? {}), limit: 100 }),
        bridge.api.listInvestigations({ ...(labQuery ?? {}), limit: 50 }),
        bridge.api.listResponseCapabilities(scope),
        bridge.api.listResponseActions({ ...(labQuery ?? {}), limit: 50 }),
      ]);

      if (overviewRes.ok) setDefensiveOverview(overviewRes.data);
      if (sourcesRes.ok) setDefensiveSources(sourcesRes.data);
      if (statusesRes.ok) setDefensiveSourceStatuses(statusesRes.data);
      if (packsRes.ok) setFixturePacks(packsRes.data);
      if (runsRes.ok) setCollectionRuns(runsRes.data);
      if (eventsRes.ok) setSecurityEventsPage(eventsRes.data);
      if (rulesRes.ok) setDetectionRules(rulesRes.data);
      if (alertsRes.ok) setDefensiveAlerts(alertsRes.data);
      if (invRes.ok) setInvestigations(invRes.data);
      if (respCapRes.ok) setResponseCapabilities(respCapRes.data);
      if (respActRes.ok) setResponseActions(respActRes.data);
    },
    [bridge],
  );

  const checkDefensiveSources = useCallback(
    async (input?: CheckSourcesInput): Promise<DefensiveSourceStatus[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.checkDefensiveSources(input);
      if (res.ok) {
        setDefensiveSourceStatuses(res.data);
        return res.data;
      }
      setActionFeedback({ kind: 'error', message: res.error.message });
      return [];
    },
    [bridge],
  );

  const loadFixturePack = useCallback(
    async (input: LoadFixturePackInput): Promise<CollectionRunSummary | null> => {
      if (!bridge.available) return null;
      setBusyAction(`defensive:fixture:${input.packId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.loadFixturePack(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Controlled fixture pack loaded: ${res.data.normalizedCount} normalized event(s), ${res.data.deduplicatedCount} deduplicated, ${res.data.redactedCount} redacted.`,
        });
        await refreshDefensiveWorkspace(input.labId ? { labId: input.labId } : undefined);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const collectKyjiTelemetry = useCallback(
    async (query?: DefensiveOverviewQuery): Promise<CollectionRunSummary | null> => {
      if (!bridge.available) return null;
      setBusyAction('defensive:collect-kyji');
      setActionFeedback(null);
      try {
        const res = await bridge.api.collectKyjiTelemetry(query);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `KYJI operational & audit telemetry normalized: ${res.data.normalizedCount} new event(s), ${res.data.deduplicatedCount} deduplicated.`,
        });
        await refreshDefensiveWorkspace(query?.labId ? { labId: query.labId } : undefined);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const collectFromTarget = useCallback(
    async (input: CollectTelemetryInput): Promise<CollectionRunSummary | null> => {
      if (!bridge.available) return null;
      setBusyAction(`defensive:collect:${input.sourceType}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.collectFromTarget(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind:
            res.data.status === 'completed' || res.data.status === 'partial'
              ? 'success'
              : 'error',
          message:
            res.data.failureReason ??
            `Collected ${res.data.normalizedCount} normalized event(s) (${res.data.deduplicatedCount} deduplicated).`,
        });
        await refreshDefensiveWorkspace({ labId: input.labId, targetId: input.targetId });
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const querySecurityEvents = useCallback(
    async (query?: SecurityEventQuery): Promise<SecurityEventPage | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.querySecurityEvents(query);
      if (res.ok) {
        setSecurityEventsPage(res.data);
        return res.data;
      }
      setActionFeedback({ kind: 'error', message: res.error.message });
      return null;
    },
    [bridge],
  );

  const pinSecurityEvent = useCallback(
    async (input: PinEventInput): Promise<SecurityEvent | null> => {
      if (!bridge.available) return null;
      setBusyAction(`defensive:pin:${input.eventId}`);
      try {
        const res = await bridge.api.pinSecurityEvent(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setSecurityEventsPage((prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((item) => (item.id === res.data.id ? res.data : item)),
              }
            : prev,
        );
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge],
  );

  const setDetectionRuleEnabled = useCallback(
    async (input: SetDetectionRuleEnabledInput): Promise<DetectionRuleDefinition | null> => {
      if (!bridge.available) return null;
      setBusyAction(`defensive:rule:${input.ruleId}`);
      try {
        const res = await bridge.api.setDetectionRuleEnabled(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setDetectionRules((prev) =>
          prev.map((rule) => (rule.id === res.data.id ? res.data : rule)),
        );
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge],
  );

  const runDetections = useCallback(
    async (input?: RunDetectionsInput): Promise<DetectionRunResult | null> => {
      if (!bridge.available) return null;
      setBusyAction('defensive:run-detections');
      setActionFeedback(null);
      try {
        const res = await bridge.api.runDetections(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setLastDetectionRun(res.data);
        setActionFeedback({
          kind: 'success',
          message: `Evaluated ${res.data.rulesEvaluated} rule(s): ${res.data.alertsCreated} alert(s) created, ${res.data.alertsUpdated} updated, ${res.data.rulesSkippedMissingTelemetry} skipped due to missing telemetry.`,
        });
        await refreshDefensiveWorkspace(input?.labId ? { labId: input.labId } : undefined);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const refreshDefensiveAlerts = useCallback(
    async (query?: AlertsQuery): Promise<DefensiveAlert[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listAlerts(query);
      if (res.ok) {
        setDefensiveAlerts(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const transitionAlert = useCallback(
    async (input: TransitionAlertInput): Promise<DefensiveAlert | null> => {
      if (!bridge.available) return null;
      setBusyAction(`defensive:alert:${input.alertId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.transitionAlert(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Alert "${res.data.title}" moved to ${res.data.status}.`,
        });
        await refreshDefensiveWorkspace(
          res.data.labId ? { labId: res.data.labId } : undefined,
        );
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const refreshInvestigations = useCallback(
    async (query?: InvestigationsQuery): Promise<InvestigationSummary[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listInvestigations(query);
      if (res.ok) {
        setInvestigations(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const getInvestigation = useCallback(
    async (investigationId: string): Promise<InvestigationDetail | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getInvestigation({ investigationId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      setActiveInvestigation(res.data);
      return res.data;
    },
    [bridge],
  );

  const createInvestigation = useCallback(
    async (input: CreateInvestigationInput): Promise<InvestigationDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('defensive:inv:create');
      setActionFeedback(null);
      try {
        const res = await bridge.api.createInvestigation(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveInvestigation(res.data);
        setActionFeedback({
          kind: 'success',
          message: `Investigation "${res.data.title}" opened.`,
        });
        await refreshDefensiveWorkspace(input.labId ? { labId: input.labId } : undefined);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const linkInvestigationItem = useCallback(
    async (input: LinkInvestigationItemInput): Promise<InvestigationDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('defensive:inv:link');
      setActionFeedback(null);
      try {
        const res = await bridge.api.linkInvestigationItem(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveInvestigation(res.data);
        await refreshDefensiveWorkspace(res.data.labId ? { labId: res.data.labId } : undefined);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const addInvestigationFinding = useCallback(
    async (input: AddInvestigationFindingInput): Promise<InvestigationDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('defensive:inv:finding');
      setActionFeedback(null);
      try {
        const res = await bridge.api.addInvestigationFinding(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveInvestigation(res.data);
        setActionFeedback({
          kind: 'success',
          message: `Finding "${input.title}" (${input.kind}) persisted to timeline.`,
        });
        await refreshDefensiveWorkspace(res.data.labId ? { labId: res.data.labId } : undefined);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const updateInvestigationStatus = useCallback(
    async (input: UpdateInvestigationStatusInput): Promise<InvestigationDetail | null> => {
      if (!bridge.available) return null;
      setBusyAction('defensive:inv:status');
      setActionFeedback(null);
      try {
        const res = await bridge.api.updateInvestigationStatus(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActiveInvestigation(res.data);
        setActionFeedback({
          kind: 'success',
          message: `Investigation updated to ${res.data.status}.`,
        });
        await refreshDefensiveWorkspace(res.data.labId ? { labId: res.data.labId } : undefined);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace],
  );

  const refreshResponseCapabilities = useCallback(
    async (input?: CheckSourcesInput): Promise<ResponseActionCapability[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listResponseCapabilities(input);
      if (res.ok) {
        setResponseCapabilities(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const refreshResponseActions = useCallback(
    async (query?: ResponseActionsQuery): Promise<ResponseActionRecord[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listResponseActions(query);
      if (res.ok) {
        setResponseActions(res.data);
        return res.data;
      }
      return [];
    },
    [bridge],
  );

  const requestResponseAction = useCallback(
    async (input: RequestResponseActionInput): Promise<ResponseActionTicket | null> => {
      if (!bridge.available) return null;
      setBusyAction(`defensive:resp:request:${input.action}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.requestResponseAction(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge],
  );

  const confirmResponseAction = useCallback(
    async (input: ConfirmResponseActionInput): Promise<ResponseActionRecord | null> => {
      if (!bridge.available) return null;
      setBusyAction(`defensive:resp:confirm:${input.decision}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.confirmResponseAction(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind:
            res.data.status === 'completed' || res.data.status === 'denied'
              ? 'success'
              : 'error',
          message:
            res.data.verificationDetail ??
            res.data.errorMessage ??
            `Response action ended in state "${res.data.status}".`,
        });
        await refreshDefensiveWorkspace({ labId: res.data.labId, targetId: res.data.targetId });
        if (input.decision === 'grant' && res.data.action === 'stop-lab-target') {
          await refreshManagedLabs();
        }
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshDefensiveWorkspace, refreshManagedLabs],
  );

  const refreshAcademy = useCallback(async () => {
    if (!bridge.available) return;
    const [pathsRes, coursesRes, reportRes] = await Promise.all([
      bridge.api.listAcademyPaths(),
      bridge.api.listAcademyCourses(),
      bridge.api.getAcademyProgressReport(),
    ]);
    if (pathsRes.ok) setAcademyPaths(pathsRes.data);
    if (coursesRes.ok) setAcademyCourses(coursesRes.data);
    if (reportRes.ok) setAcademyProgressReport(reportRes.data);
  }, [bridge]);

  const refreshCampaigns = useCallback(async (): Promise<CampaignSummary[]> => {
    if (!bridge.available) return [];
    const res = await bridge.api.listCampaigns();
    if (res.ok) {
      setCampaigns(res.data);
      return res.data;
    }
    return [];
  }, [bridge]);

  const enrollAcademyCourse = useCallback(
    async (courseId: string): Promise<CourseDetailView | null> => {
      if (!bridge.available) return null;
      setBusyAction(`academy:enroll:${courseId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.enrollAcademyCourse({ courseId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Enrolled in "${res.data.summary.title}".`,
        });
        await refreshAcademy();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAcademy],
  );

  const getAcademyCourseDetail = useCallback(
    async (courseId: string): Promise<CourseDetailView | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getAcademyCourseDetail({ courseId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      return res.data;
    },
    [bridge],
  );

  const getAcademyLessonDetail = useCallback(
    async (courseId: string, lessonId: string): Promise<LessonDetailView | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getAcademyLessonDetail({ courseId, lessonId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      return res.data;
    },
    [bridge],
  );

  const submitAcademyKnowledgeCheck = useCallback(
    async (input: SubmitKnowledgeCheckInput): Promise<KnowledgeCheckOutcome | null> => {
      if (!bridge.available) return null;
      setBusyAction(`academy:kc:${input.lessonId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.submitAcademyKnowledgeCheck(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: res.data.passed ? 'success' : 'error',
          message: res.data.passed
            ? `Knowledge check passed: ${res.data.explanation}`
            : `Incorrect selection: ${res.data.explanation}`,
        });
        await refreshAcademy();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAcademy],
  );

  const verifyAcademyLessonPractical = useCallback(
    async (input: VerifyLessonPracticalInput): Promise<LessonDetailView | null> => {
      if (!bridge.available) return null;
      setBusyAction(`academy:practical:${input.lessonId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.verifyAcademyLessonPractical(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Practical verification completed for "${res.data.title}".`,
        });
        await refreshAcademy();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAcademy],
  );

  const submitAcademyAssessment = useCallback(
    async (input: SubmitCourseAssessmentInput): Promise<AssessmentOutcome | null> => {
      if (!bridge.available) return null;
      setBusyAction(`academy:assess:${input.courseId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.submitAcademyAssessment(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: res.data.attempt.passed ? 'success' : 'error',
          message: res.data.attempt.passed
            ? `Assessment passed (${res.data.attempt.scorePercent}%).${res.data.courseCompleted ? ' Course completed and recorded.' : ''}`
            : `Assessment scored ${res.data.attempt.scorePercent}% (below passing threshold). Review feedback and try again.`,
        });
        await refreshAcademy();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAcademy],
  );

  const refreshAuthoring = useCallback(async () => {
    if (!bridge.available) return;
    const [draftsRes, publishedRes] = await Promise.all([
      bridge.api.listAuthoringDrafts(),
      bridge.api.listPublishedAuthoredVersions(),
    ]);
    if (draftsRes.ok) setAuthoringDrafts(draftsRes.data);
    if (publishedRes.ok) setAuthoringPublishedVersions(publishedRes.data);
  }, [bridge]);

  const getAuthoringDraft = useCallback(
    async (draftId: string): Promise<MissionAuthoringDraftRecord | null> => {
      if (!bridge.available) return null;
      const res = await bridge.api.getAuthoringDraft({ draftId });
      if (!res.ok) {
        setActionFeedback({ kind: 'error', message: res.error.message });
        return null;
      }
      return res.data;
    },
    [bridge],
  );

  const saveAuthoringDraft = useCallback(
    async (input: SaveAuthoringDraftInput): Promise<MissionAuthoringDraftRecord | null> => {
      if (!bridge.available) return null;
      setBusyAction('authoring:save');
      setActionFeedback(null);
      try {
        const res = await bridge.api.saveAuthoringDraft(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Draft "${res.data.title}" (${res.data.version}) saved in status "${res.data.status}".`,
        });
        await refreshAuthoring();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAuthoring],
  );

  const validateAuthoringDraft = useCallback(
    async (draftId: string): Promise<MissionAuthoringDraftRecord | null> => {
      if (!bridge.available) return null;
      setBusyAction(`authoring:validate:${draftId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.validateAuthoringDraft({ draftId });
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: res.data.validationErrors.length === 0 ? 'success' : 'error',
          message:
            res.data.validationErrors.length === 0
              ? 'Draft passed schema and security policy validation.'
              : `Validation flagged ${res.data.validationErrors.length} issue(s).`,
        });
        await refreshAuthoring();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAuthoring],
  );

  const reviewAuthoringDraft = useCallback(
    async (input: ReviewAuthoringDraftInput): Promise<MissionAuthoringDraftRecord | null> => {
      if (!bridge.available) return null;
      setBusyAction(`authoring:review:${input.decision}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.reviewAuthoringDraft(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Draft "${res.data.title}" updated to status "${res.data.status}".`,
        });
        await refreshAuthoring();
        if (input.decision === 'publish' || input.decision === 'archive') {
          await syncMissionViews();
        }
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAuthoring, syncMissionViews],
  );

  const listAuthoringReviews = useCallback(
    async (draftId: string): Promise<MissionAuthoringReviewRecord[]> => {
      if (!bridge.available) return [];
      const res = await bridge.api.listAuthoringReviews({ draftId });
      if (res.ok) return res.data;
      return [];
    },
    [bridge],
  );

  const archivePublishedAuthoredVersion = useCallback(
    async (
      input: ArchivePublishedVersionInput,
    ): Promise<AuthoredMissionVersionSummary | null> => {
      if (!bridge.available) return null;
      setBusyAction(`authoring:archive:${input.missionId}`);
      setActionFeedback(null);
      try {
        const res = await bridge.api.archivePublishedAuthoredVersion(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: 'success',
          message: `Published mission "${res.data.missionId}@${res.data.version}" archived cleanly.`,
        });
        await Promise.all([refreshAuthoring(), syncMissionViews()]);
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAuthoring, syncMissionViews],
  );

  const generateAiScenarioDraft = useCallback(
    async (input: GenerateScenarioDraftInput): Promise<GenerateScenarioDraftResult | null> => {
      if (!bridge.available) return null;
      setBusyAction('authoring:ai-generate');
      setActionFeedback(null);
      try {
        const res = await bridge.api.generateAiScenarioDraft(input);
        if (!res.ok) {
          setActionFeedback({ kind: 'error', message: res.error.message });
          return null;
        }
        setActionFeedback({
          kind: res.data.validationPassed ? 'success' : 'error',
          message: `AI candidate draft "${res.data.draft.title}" saved as unreviewed (${res.data.sourceBadge}) using ${res.data.providerId}/${res.data.modelName}. Human validation & approval required before publishing.`,
        });
        await refreshAuthoring();
        return res.data;
      } finally {
        setBusyAction(null);
      }
    },
    [bridge, refreshAuthoring],
  );

  const clearFeedback = useCallback(() => setActionFeedback(null), []);

  return {
    bridge,
    loading,
    error,
    appInfo,
    readiness,
    settings,
    backups,
    logs,
    executionStatus,
    approvals,
    jobs,
    auditEvents,
    providerStatus,
    managedLabs,
    reconciliationReport,
    missionCatalogue,
    missionHistory,
    activeMission,
    operationalTools,
    toolCapabilities,
    operationalRuns,
    operationEvidence,
    discoveries,
    labSessions,
    defensiveOverview,
    defensiveSources,
    defensiveSourceStatuses,
    fixturePacks,
    collectionRuns,
    securityEventsPage,
    detectionRules,
    lastDetectionRun,
    defensiveAlerts,
    investigations,
    activeInvestigation,
    responseCapabilities,
    responseActions,
    academyPaths,
    academyCourses,
    academyProgressReport,
    campaigns,
    authoringDrafts,
    authoringPublishedVersions,
    busyAction,
    actionFeedback,
    refreshAll,
    updateSettings,
    resetSettings,
    createBackup,
    refreshLogs,
    decideApproval,
    cancelJob,
    refreshAuditEvents,
    refreshRangeProvider,
    refreshManagedLabs,
    getManagedLabDetails,
    createManagedLab,
    requestLabAction,
    confirmLabAction,
    refreshLabHealth,
    reconcileRange,
    removeOrphanResource,
    refreshMissionCatalogue,
    refreshMissionHistory,
    getMissionDetails,
    startMission,
    loadMissionInstance,
    submitMissionChallenge,
    revealMissionHint,
    skipMissionObjective,
    pauseMission,
    resumeMission,
    cancelMission,
    resetMission,
    checkToolCapabilities,
    requestOperation,
    confirmOperation,
    cancelOperation,
    refreshOperations,
    getOperation,
    refreshOperationEvidence,
    refreshDiscoveries,
    requestSessionOpen,
    confirmSessionOpen,
    requestSessionCommand,
    confirmSessionCommand,
    closeLabSession,
    refreshLabSessions,
    refreshDefensiveWorkspace,
    checkDefensiveSources,
    loadFixturePack,
    collectKyjiTelemetry,
    collectFromTarget,
    querySecurityEvents,
    pinSecurityEvent,
    setDetectionRuleEnabled,
    runDetections,
    refreshDefensiveAlerts,
    transitionAlert,
    refreshInvestigations,
    getInvestigation,
    createInvestigation,
    linkInvestigationItem,
    addInvestigationFinding,
    updateInvestigationStatus,
    refreshResponseCapabilities,
    refreshResponseActions,
    requestResponseAction,
    confirmResponseAction,
    refreshAcademy,
    refreshCampaigns,
    enrollAcademyCourse,
    getAcademyCourseDetail,
    getAcademyLessonDetail,
    submitAcademyKnowledgeCheck,
    verifyAcademyLessonPractical,
    submitAcademyAssessment,
    refreshAuthoring,
    getAuthoringDraft,
    saveAuthoringDraft,
    validateAuthoringDraft,
    reviewAuthoringDraft,
    listAuthoringReviews,
    archivePublishedAuthoredVersion,
    generateAiScenarioDraft,
    clearFeedback,
  };
}
