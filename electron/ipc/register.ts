import type { IpcMain, IpcMainInvokeEvent } from 'electron';
import { ZodError } from 'zod';
import {
  IPC_CHANNELS,
  IPC_REQUEST_SCHEMAS,
  type IpcChannel,
} from '@shared/contracts/ipc';
import type { AppInfo, SystemReadiness } from '@shared/contracts/app';
import type {
  ApprovalDecisionInput,
  ApprovalsQuery,
  AuditQuery,
  CancelJobInput,
  JobsQuery,
} from '@shared/contracts/execution';
import { ipcFail, ipcOk, type IpcResult } from '@shared/contracts/errors';
import { containsForbiddenCredentialKey } from '@shared/contracts/settings';
import {
  validateIpcSender,
  type ExpectedWindowTrust,
  type IpcEventLike,
} from './sender-validation';
import { DatabaseError, type DatabaseService } from '../services/database.service';
import type { LoggerService } from '../services/logger.service';
import { ForbiddenSettingKeyError, type SettingsService } from '../services/settings.service';
import { redactString } from '../security/redaction';
import { ApprovalError, type ApprovalService } from '../execution/approval.service';
import { AuditPersistenceError, type SecurityAuditService } from '../execution/audit.service';
import { BrokerError, type ExecutionBroker } from '../execution/broker.service';
import { IdentityError } from '../execution/identity.service';
import { IllegalJobTransitionError } from '../execution/job-state-machine';
import type {
  ConfirmLabActionInput,
  CreateManagedLabInput,
  LabIdInput,
  RemoveOrphanInput,
  RequestLabActionInput,
} from '@shared/contracts/range';
import type {
  CancelMissionInput,
  MissionCatalogueQuery,
  MissionHistoryQuery,
  MissionIdInput,
  MissionInstanceIdInput,
  ResetMissionInput,
  RevealHintInput,
  SkipObjectiveInput,
  StartMissionInput,
  SubmitChallengeInput,
} from '@shared/contracts/mission';
import { ScopeValidationError } from '../execution/scope-policy.service';
import { ConcurrencyLimitError } from '../execution/supervision.service';
import { RangePolicyError } from '../range/policy';
import { ProviderError } from '../range/provider';
import { RangeManagerError, type RangeManagerService } from '../range/range-manager.service';
import { MissionDefinitionError } from '../mission/definition-validator';
import { EvidenceError } from '../mission/evidence';
import { IllegalMissionTransitionError } from '../mission/lifecycle';
import { MissionEngineError, type MissionEngineService } from '../mission/mission-engine.service';
import type {
  CancelOperationInput,
  CheckCapabilitiesInput,
  CloseLabSessionInput,
  ConfirmOperationInput,
  ConfirmSessionCommandInput,
  ConfirmSessionOpenInput,
  DiscoveriesQuery,
  ListLabSessionsQuery,
  OperationEvidenceQuery,
  OperationIdInput,
  OperationsQuery,
  RequestOperationInput,
  RequestSessionCommandInput,
  RequestSessionOpenInput,
} from '@shared/contracts/operations';
import type { ToolCapabilityService } from '../operations/capability.service';
import { LabSessionError, type LabSessionService } from '../operations/lab-session.service';
import {
  OperationsManagerError,
  type OperationsManagerService,
} from '../operations/operations-manager.service';
import type { ToolRegistry } from '../operations/tool-registry';
import type {
  AddInvestigationFindingInput,
  AlertsQuery,
  CheckSourcesInput,
  CollectTelemetryInput,
  ConfirmResponseActionInput,
  CreateInvestigationInput,
  DefensiveOverviewQuery,
  InvestigationIdInput,
  InvestigationsQuery,
  LinkInvestigationItemInput,
  LoadFixturePackInput,
  PinEventInput,
  RequestResponseActionInput,
  ResponseActionsQuery,
  RunDetectionsInput,
  SecurityEventQuery,
  SetDetectionRuleEnabledInput,
  TransitionAlertInput,
  UpdateInvestigationStatusInput,
} from '@shared/contracts/defensive';
import type { DefensiveManagerService } from '../defensive/defensive-manager.service';
import { DefensiveError } from '../defensive/errors';
import type {
  AddEnvironmentNetworkInput,
  AttachTargetNetworkInput,
  ConfirmEnvironmentActionInput,
  CreateEnvironmentFromTemplateInput,
  CreateEnvironmentInput,
  DetachTargetNetworkInput,
  EnvironmentIdInput,
  RequestEnvironmentActionInput,
  TemplateIdInput,
} from '@shared/contracts/environments';
import type { EnvironmentManagerService } from '../environments/environment-manager.service';
import { EnvironmentError } from '../environments/errors';
import type { VmProviderRegistry } from '../environments/vm-providers';
import type {
  AddFindingInput,
  AddTimelineNoteInput,
  ConfirmAcquisitionInput,
  CreateForensicCaseInput,
  CreateIocInput,
  EvidenceIdInput,
  ExportReportInput,
  ForensicCaseIdInput,
  GenerateReportInput,
  ImportEvidenceInput,
  ImportPlatformReferenceInput,
  LoadCasePackInput,
  RequestAcquisitionInput,
  UpdateCaseStatusInput,
} from '@shared/contracts/forensics';
import type { ForensicManagerService } from '../forensics/forensic-manager.service';
import { ForensicError } from '../forensics/errors';
import type {
  AskAiAssistantInput,
  CancelAiRequestInput,
  ConfigureAiProviderInput,
  GenerateAiReportDraftInput,
  ListAiInteractionsQuery,
  ListAiReportDraftsQuery,
  SubmitAiProposalDecisionInput,
  ValidateAiProviderInput,
} from '@shared/contracts/ai';
import type { IntelligenceManagerService } from '../intelligence/intelligence-manager.service';
import { AiError } from '../intelligence/errors';
import type {
  ArchivePublishedVersionInput,
  AuthoringDraftIdInput,
  CourseIdInput,
  GenerateScenarioDraftInput,
  LessonIdInput,
  ReviewAuthoringDraftInput,
  SaveAuthoringDraftInput,
  SubmitCourseAssessmentInput,
  SubmitKnowledgeCheckInput,
  VerifyLessonPracticalInput,
} from '@shared/contracts/academy';
import type { AcademyService } from '../academy/academy.service';
import { AcademyError } from '../academy/errors';
import type { MissionAuthoringService } from '../mission/authoring.service';
import { AuthoringError } from '../mission/authoring.service';

export interface IpcServiceDependencies {
  readonly database: DatabaseService;
  readonly settings: SettingsService;
  readonly logger: LoggerService;
  readonly broker: ExecutionBroker;
  readonly approvals: ApprovalService;
  readonly audit: SecurityAuditService;
  readonly range: RangeManagerService;
  readonly missions: MissionEngineService;
  readonly academy: AcademyService;
  readonly authoring: MissionAuthoringService;
  readonly toolRegistry: ToolRegistry;
  readonly toolCapabilities: ToolCapabilityService;
  readonly operations: OperationsManagerService;
  readonly sessions: LabSessionService;
  readonly defensive: DefensiveManagerService;
  readonly environments: EnvironmentManagerService;
  readonly vmProviders: VmProviderRegistry;
  readonly forensics: ForensicManagerService;
  readonly intelligence: IntelligenceManagerService;
  readonly getAppInfo: () => AppInfo;
  readonly getSecurityBaseline: () => SystemReadiness['electronSecurityBaseline'];
  readonly isConfigValid: () => boolean;
  readonly getWindowTrust: () => ExpectedWindowTrust | null;
}

export type ValidatedIpcHandler = (
  event: IpcEventLike,
  rawPayload?: unknown,
) => Promise<IpcResult<unknown>>;

function formatError(error: unknown, logger: LoggerService, channel: string): IpcResult<never> {
  if (error instanceof ForbiddenSettingKeyError) {
    return ipcFail('FORBIDDEN_SETTING_KEY', error.message);
  }

  if (error instanceof BrokerError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof ApprovalError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof IdentityError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof ScopeValidationError) {
    return ipcFail('POLICY_DENIED', redactString(error.message));
  }

  if (error instanceof IllegalJobTransitionError) {
    return ipcFail('JOB_INVALID_TRANSITION', redactString(error.message));
  }

  if (error instanceof ConcurrencyLimitError) {
    return ipcFail('RESOURCE_LIMIT_EXCEEDED', redactString(error.message));
  }

  if (error instanceof RangePolicyError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof ProviderError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof RangeManagerError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof MissionEngineError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof MissionDefinitionError) {
    return ipcFail('MISSION_INVALID_DEFINITION', redactString(error.message));
  }

  if (error instanceof IllegalMissionTransitionError) {
    return ipcFail('CHALLENGE_REJECTED', redactString(error.message));
  }

  if (error instanceof EvidenceError) {
    return ipcFail('EVIDENCE_INVALID', redactString(error.message));
  }

  if (error instanceof OperationsManagerError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof LabSessionError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof DefensiveError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof EnvironmentError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof ForensicError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof AiError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof AcademyError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof AuthoringError) {
    return ipcFail(error.code, redactString(error.message));
  }

  if (error instanceof AuditPersistenceError) {
    logger.error('ipc', 'audit-persistence-error', error.message, {
      context: { channel },
      errorCode: 'AUDIT_PERSISTENCE_FAILED',
    });
    return ipcFail('AUDIT_PERSISTENCE_FAILED', redactString(error.message));
  }

  if (error instanceof ZodError) {
    const firstIssue = error.issues[0];
    const message = firstIssue
      ? `Invalid request payload at "${firstIssue.path.join('.') || 'root'}": ${firstIssue.message}`
      : 'Invalid request payload.';
    logger.warn('ipc', 'payload-rejected', `Rejected invalid payload on ${channel}.`, {
      errorCode: 'INVALID_PAYLOAD',
    });
    return ipcFail('INVALID_PAYLOAD', message);
  }

  if (error instanceof DatabaseError) {
    logger.error('ipc', 'database-error', error.message, {
      context: { channel },
      errorCode: error.code,
    });
    return ipcFail(error.code, redactString(error.message));
  }

  const safeMessage =
    error instanceof Error ? redactString(error.message) : 'Unexpected internal application error.';
  logger.error('ipc', 'handler-error', safeMessage, {
    context: { channel },
    errorCode: 'INTERNAL_ERROR',
  });
  return ipcFail('INTERNAL_ERROR', 'Operation failed due to an internal error.');
}

/**
 * Wraps every privileged handler with independent sender validation and Zod payload validation.
 * No handler trusts caller identity or payload shape from another handler or from the renderer.
 */
function guardHandler(
  channel: IpcChannel,
  deps: IpcServiceDependencies,
  handler: (payload: unknown) => Promise<unknown> | unknown,
): ValidatedIpcHandler {
  return async (event: IpcEventLike, rawPayload?: unknown): Promise<IpcResult<unknown>> => {
    const trust = deps.getWindowTrust();
    const senderCheck = validateIpcSender(event, trust);
    if (!senderCheck.valid) {
      deps.logger.warn('ipc', 'sender-rejected', `Blocked IPC call on ${channel}.`, {
        context: { channel, reason: senderCheck.reason },
        errorCode: 'INVALID_SENDER',
      });
      return ipcFail('INVALID_SENDER', 'IPC request sender failed trust verification.');
    }

    try {
      // Explicit credential-key guard before strict schema parsing so error code is unambiguous.
      if (
        channel === IPC_CHANNELS.settingsUpdate &&
        rawPayload &&
        typeof rawPayload === 'object' &&
        !Array.isArray(rawPayload)
      ) {
        const forbiddenKey = containsForbiddenCredentialKey(rawPayload as Record<string, unknown>);
        if (forbiddenKey) {
          throw new ForbiddenSettingKeyError(forbiddenKey);
        }
      }

      const schema = IPC_REQUEST_SCHEMAS[channel];
      const parsedPayload = schema.parse(rawPayload);
      const data = await handler(parsedPayload);
      return ipcOk(data);
    } catch (error) {
      return formatError(error, deps.logger, channel);
    }
  };
}

export function createIpcHandlers(
  deps: IpcServiceDependencies,
): Record<IpcChannel, ValidatedIpcHandler> {
  return {
    [IPC_CHANNELS.appGetInfo]: guardHandler(IPC_CHANNELS.appGetInfo, deps, () => {
      return deps.getAppInfo();
    }),

    [IPC_CHANNELS.appGetReadiness]: guardHandler(IPC_CHANNELS.appGetReadiness, deps, () => {
      const readiness: SystemReadiness = {
        database: deps.database.getHealth(),
        configValid: deps.isConfigValid(),
        loggingActive: deps.logger.isFileLoggingActive(),
        electronSecurityBaseline: deps.getSecurityBaseline(),
        checkedAt: new Date().toISOString(),
      };
      return readiness;
    }),

    [IPC_CHANNELS.settingsGet]: guardHandler(IPC_CHANNELS.settingsGet, deps, () => {
      return deps.settings.getSettings();
    }),

    [IPC_CHANNELS.settingsUpdate]: guardHandler(IPC_CHANNELS.settingsUpdate, deps, (payload) => {
      return deps.settings.updateSettings(payload);
    }),

    [IPC_CHANNELS.settingsReset]: guardHandler(IPC_CHANNELS.settingsReset, deps, () => {
      return deps.settings.resetSettings();
    }),

    [IPC_CHANNELS.databaseCreateBackup]: guardHandler(
      IPC_CHANNELS.databaseCreateBackup,
      deps,
      async () => {
        return deps.database.createBackup('manual');
      },
    ),

    [IPC_CHANNELS.databaseListBackups]: guardHandler(IPC_CHANNELS.databaseListBackups, deps, () => {
      return deps.database.listBackups();
    }),

    [IPC_CHANNELS.logsListRecent]: guardHandler(IPC_CHANNELS.logsListRecent, deps, (payload) => {
      const query =
        payload && typeof payload === 'object'
          ? (payload as { minLevel?: 'debug' | 'info' | 'warn' | 'error'; limit?: number })
          : undefined;
      return deps.logger.listRecent(query);
    }),

    [IPC_CHANNELS.executionGetStatus]: guardHandler(IPC_CHANNELS.executionGetStatus, deps, () => {
      return deps.broker.getStatus();
    }),

    [IPC_CHANNELS.executionListApprovals]: guardHandler(
      IPC_CHANNELS.executionListApprovals,
      deps,
      (payload) => {
        const query = payload && typeof payload === 'object' ? (payload as ApprovalsQuery) : undefined;
        return deps.approvals.listApprovals(query);
      },
    ),

    [IPC_CHANNELS.executionDecideApproval]: guardHandler(
      IPC_CHANNELS.executionDecideApproval,
      deps,
      (payload) => {
        // Actor is fixed in the trusted main process; never accepted from renderer.
        return deps.broker.decideApproval(payload as ApprovalDecisionInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.executionListJobs]: guardHandler(
      IPC_CHANNELS.executionListJobs,
      deps,
      (payload) => {
        const query = payload && typeof payload === 'object' ? (payload as JobsQuery) : undefined;
        return deps.broker.listJobs(query);
      },
    ),

    [IPC_CHANNELS.executionCancelJob]: guardHandler(
      IPC_CHANNELS.executionCancelJob,
      deps,
      async (payload) => {
        const input = payload as CancelJobInput;
        return deps.broker.cancelJob(input.jobId, input.reason, 'local-user');
      },
    ),

    [IPC_CHANNELS.executionListAuditEvents]: guardHandler(
      IPC_CHANNELS.executionListAuditEvents,
      deps,
      (payload) => {
        const query = payload && typeof payload === 'object' ? (payload as AuditQuery) : undefined;
        return deps.audit.list(query);
      },
    ),

    [IPC_CHANNELS.rangeGetProviderStatus]: guardHandler(
      IPC_CHANNELS.rangeGetProviderStatus,
      deps,
      async () => {
        const status = await deps.range.getProviderStatus(true);
        deps.missions.setCachedProviderAvailability(status.availability);
        return status;
      },
    ),

    [IPC_CHANNELS.rangeListLabs]: guardHandler(
      IPC_CHANNELS.rangeListLabs,
      deps,
      () => {
        return deps.range.listLabs();
      },
    ),

    [IPC_CHANNELS.rangeGetLabDetails]: guardHandler(
      IPC_CHANNELS.rangeGetLabDetails,
      deps,
      (payload) => {
        const input = payload as LabIdInput;
        return deps.range.getLabDetails(input.labId);
      },
    ),

    [IPC_CHANNELS.rangeCreateLab]: guardHandler(
      IPC_CHANNELS.rangeCreateLab,
      deps,
      (payload) => {
        // Actor is fixed in the trusted main process; never accepted from renderer.
        return deps.range.createLab(payload as CreateManagedLabInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.rangeRequestAction]: guardHandler(
      IPC_CHANNELS.rangeRequestAction,
      deps,
      async (payload) => {
        const input = payload as RequestLabActionInput;
        return deps.range.requestLabAction(input.labId, input.action);
      },
    ),

    [IPC_CHANNELS.rangeConfirmAction]: guardHandler(
      IPC_CHANNELS.rangeConfirmAction,
      deps,
      async (payload) => {
        // Actor is fixed in the trusted main process; never accepted from renderer.
        return deps.range.confirmAndExecuteLabAction(payload as ConfirmLabActionInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.rangeRefreshHealth]: guardHandler(
      IPC_CHANNELS.rangeRefreshHealth,
      deps,
      async (payload) => {
        const input = payload as LabIdInput;
        return deps.range.refreshLabHealth(input.labId);
      },
    ),

    [IPC_CHANNELS.rangeReconcile]: guardHandler(
      IPC_CHANNELS.rangeReconcile,
      deps,
      async () => {
        return deps.range.reconcile();
      },
    ),

    [IPC_CHANNELS.rangeRemoveOrphan]: guardHandler(
      IPC_CHANNELS.rangeRemoveOrphan,
      deps,
      async (payload) => {
        const input = payload as RemoveOrphanInput;
        // Actor is fixed in the trusted main process; never accepted from renderer.
        return deps.range.removeOrphanResource(input.issueId, 'local-user');
      },
    ),

    [IPC_CHANNELS.missionListCatalogue]: guardHandler(
      IPC_CHANNELS.missionListCatalogue,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as MissionCatalogueQuery) : undefined;
        return deps.missions.listCatalogue(query);
      },
    ),

    [IPC_CHANNELS.missionGetDetails]: guardHandler(
      IPC_CHANNELS.missionGetDetails,
      deps,
      (payload) => {
        const input = payload as MissionIdInput;
        return deps.missions.getMissionDetails(input.missionId);
      },
    ),

    [IPC_CHANNELS.missionStart]: guardHandler(
      IPC_CHANNELS.missionStart,
      deps,
      (payload) => {
        // Actor is fixed in the trusted main process; never accepted from renderer.
        return deps.missions.startMission(payload as StartMissionInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.missionGetInstance]: guardHandler(
      IPC_CHANNELS.missionGetInstance,
      deps,
      (payload) => {
        const input = payload as MissionInstanceIdInput;
        return deps.missions.getInstanceDetail(input.instanceId);
      },
    ),

    [IPC_CHANNELS.missionListHistory]: guardHandler(
      IPC_CHANNELS.missionListHistory,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as MissionHistoryQuery) : undefined;
        return deps.missions.listHistory(query);
      },
    ),

    [IPC_CHANNELS.missionSubmitChallenge]: guardHandler(
      IPC_CHANNELS.missionSubmitChallenge,
      deps,
      (payload) => {
        // Actor, trust class, verdict, and score are derived strictly in main process.
        return deps.missions.submitChallenge(payload as SubmitChallengeInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.missionRevealHint]: guardHandler(
      IPC_CHANNELS.missionRevealHint,
      deps,
      (payload) => {
        return deps.missions.revealHint(payload as RevealHintInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.missionSkipObjective]: guardHandler(
      IPC_CHANNELS.missionSkipObjective,
      deps,
      (payload) => {
        return deps.missions.skipObjective(payload as SkipObjectiveInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.missionPause]: guardHandler(
      IPC_CHANNELS.missionPause,
      deps,
      (payload) => {
        const input = payload as MissionInstanceIdInput;
        return deps.missions.pauseMission(input.instanceId);
      },
    ),

    [IPC_CHANNELS.missionResume]: guardHandler(
      IPC_CHANNELS.missionResume,
      deps,
      (payload) => {
        const input = payload as MissionInstanceIdInput;
        return deps.missions.resumeMission(input.instanceId);
      },
    ),

    [IPC_CHANNELS.missionCancel]: guardHandler(
      IPC_CHANNELS.missionCancel,
      deps,
      (payload) => {
        const input = payload as CancelMissionInput;
        return deps.missions.cancelMission(input.instanceId, input.reason, 'local-user');
      },
    ),

    [IPC_CHANNELS.missionReset]: guardHandler(
      IPC_CHANNELS.missionReset,
      deps,
      (payload) => {
        const input = payload as ResetMissionInput;
        return deps.missions.resetMission(input.instanceId, 'local-user');
      },
    ),

    [IPC_CHANNELS.opsListTools]: guardHandler(
      IPC_CHANNELS.opsListTools,
      deps,
      () => deps.toolRegistry.listPublicDefinitions(),
    ),

    [IPC_CHANNELS.opsCheckCapabilities]: guardHandler(
      IPC_CHANNELS.opsCheckCapabilities,
      deps,
      async (payload) => {
        const input =
          payload && typeof payload === 'object' ? (payload as CheckCapabilitiesInput) : undefined;
        return deps.toolCapabilities.checkAll(input);
      },
    ),

    [IPC_CHANNELS.opsRequestOperation]: guardHandler(
      IPC_CHANNELS.opsRequestOperation,
      deps,
      async (payload) => {
        return deps.operations.requestOperation(payload as RequestOperationInput);
      },
    ),

    [IPC_CHANNELS.opsConfirmOperation]: guardHandler(
      IPC_CHANNELS.opsConfirmOperation,
      deps,
      async (payload) => {
        // Actor is fixed in the trusted main process; never accepted from renderer.
        return deps.operations.confirmOperation(payload as ConfirmOperationInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.opsCancelOperation]: guardHandler(
      IPC_CHANNELS.opsCancelOperation,
      deps,
      async (payload) => {
        return deps.operations.cancelOperation(payload as CancelOperationInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.opsListOperations]: guardHandler(
      IPC_CHANNELS.opsListOperations,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as OperationsQuery) : undefined;
        return deps.operations.listOperations(query);
      },
    ),

    [IPC_CHANNELS.opsGetOperation]: guardHandler(
      IPC_CHANNELS.opsGetOperation,
      deps,
      (payload) => {
        const input = payload as OperationIdInput;
        return deps.operations.getOperation(input.runId);
      },
    ),

    [IPC_CHANNELS.opsListEvidence]: guardHandler(
      IPC_CHANNELS.opsListEvidence,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as OperationEvidenceQuery) : undefined;
        return deps.operations.listEvidence(query);
      },
    ),

    [IPC_CHANNELS.opsListDiscoveries]: guardHandler(
      IPC_CHANNELS.opsListDiscoveries,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as DiscoveriesQuery) : undefined;
        return deps.operations.listDiscoveries(query);
      },
    ),

    [IPC_CHANNELS.sessionRequestOpen]: guardHandler(
      IPC_CHANNELS.sessionRequestOpen,
      deps,
      async (payload) => {
        return deps.sessions.requestSessionOpen(payload as RequestSessionOpenInput);
      },
    ),

    [IPC_CHANNELS.sessionConfirmOpen]: guardHandler(
      IPC_CHANNELS.sessionConfirmOpen,
      deps,
      async (payload) => {
        return deps.sessions.confirmSessionOpen(payload as ConfirmSessionOpenInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.sessionRequestCommand]: guardHandler(
      IPC_CHANNELS.sessionRequestCommand,
      deps,
      async (payload) => {
        return deps.sessions.requestSessionCommand(
          payload as RequestSessionCommandInput,
          'local-user',
        );
      },
    ),

    [IPC_CHANNELS.sessionConfirmCommand]: guardHandler(
      IPC_CHANNELS.sessionConfirmCommand,
      deps,
      async (payload) => {
        return deps.sessions.confirmSessionCommand(
          payload as ConfirmSessionCommandInput,
          'local-user',
        );
      },
    ),

    [IPC_CHANNELS.sessionClose]: guardHandler(
      IPC_CHANNELS.sessionClose,
      deps,
      (payload) => {
        return deps.sessions.closeSession(payload as CloseLabSessionInput, 'local-user');
      },
    ),

    [IPC_CHANNELS.sessionList]: guardHandler(
      IPC_CHANNELS.sessionList,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as ListLabSessionsQuery) : undefined;
        return deps.sessions.listSessions(query);
      },
    ),

    [IPC_CHANNELS.defensiveGetOverview]: guardHandler(
      IPC_CHANNELS.defensiveGetOverview,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as DefensiveOverviewQuery) : undefined;
        return deps.defensive.getOverview(query);
      },
    ),

    [IPC_CHANNELS.defensiveListSources]: guardHandler(
      IPC_CHANNELS.defensiveListSources,
      deps,
      () => deps.defensive.listSourceDefinitions(),
    ),

    [IPC_CHANNELS.defensiveCheckSources]: guardHandler(
      IPC_CHANNELS.defensiveCheckSources,
      deps,
      async (payload) => {
        const input =
          payload && typeof payload === 'object' ? (payload as CheckSourcesInput) : undefined;
        return deps.defensive.checkSources(input);
      },
    ),

    [IPC_CHANNELS.defensiveListFixturePacks]: guardHandler(
      IPC_CHANNELS.defensiveListFixturePacks,
      deps,
      () => deps.defensive.listFixturePacks(),
    ),

    [IPC_CHANNELS.defensiveLoadFixturePack]: guardHandler(
      IPC_CHANNELS.defensiveLoadFixturePack,
      deps,
      (payload) => deps.defensive.loadFixturePack(payload as LoadFixturePackInput),
    ),

    [IPC_CHANNELS.defensiveCollectKyjiTelemetry]: guardHandler(
      IPC_CHANNELS.defensiveCollectKyjiTelemetry,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as DefensiveOverviewQuery) : undefined;
        return deps.defensive.collectKyjiTelemetry(query);
      },
    ),

    [IPC_CHANNELS.defensiveCollectFromTarget]: guardHandler(
      IPC_CHANNELS.defensiveCollectFromTarget,
      deps,
      async (payload) => deps.defensive.collectFromTarget(payload as CollectTelemetryInput),
    ),

    [IPC_CHANNELS.defensiveListCollectionRuns]: guardHandler(
      IPC_CHANNELS.defensiveListCollectionRuns,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as DefensiveOverviewQuery) : undefined;
        return deps.defensive.listCollectionRuns(query?.labId);
      },
    ),

    [IPC_CHANNELS.defensiveQueryEvents]: guardHandler(
      IPC_CHANNELS.defensiveQueryEvents,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as SecurityEventQuery) : undefined;
        return deps.defensive.queryEvents(query);
      },
    ),

    [IPC_CHANNELS.defensivePinEvent]: guardHandler(
      IPC_CHANNELS.defensivePinEvent,
      deps,
      (payload) => deps.defensive.setEventPinned(payload as PinEventInput),
    ),

    [IPC_CHANNELS.defensiveListRules]: guardHandler(
      IPC_CHANNELS.defensiveListRules,
      deps,
      () => deps.defensive.listRules(),
    ),

    [IPC_CHANNELS.defensiveSetRuleEnabled]: guardHandler(
      IPC_CHANNELS.defensiveSetRuleEnabled,
      deps,
      (payload) => deps.defensive.setRuleEnabled(payload as SetDetectionRuleEnabledInput),
    ),

    [IPC_CHANNELS.defensiveRunDetections]: guardHandler(
      IPC_CHANNELS.defensiveRunDetections,
      deps,
      (payload) => {
        const input =
          payload && typeof payload === 'object' ? (payload as RunDetectionsInput) : undefined;
        return deps.defensive.runDetections(input);
      },
    ),

    [IPC_CHANNELS.defensiveListAlerts]: guardHandler(
      IPC_CHANNELS.defensiveListAlerts,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as AlertsQuery) : undefined;
        return deps.defensive.listAlerts(query);
      },
    ),

    [IPC_CHANNELS.defensiveTransitionAlert]: guardHandler(
      IPC_CHANNELS.defensiveTransitionAlert,
      deps,
      (payload) =>
        deps.defensive.alerts.transitionAlert(payload as TransitionAlertInput, 'local-user'),
    ),

    [IPC_CHANNELS.defensiveListInvestigations]: guardHandler(
      IPC_CHANNELS.defensiveListInvestigations,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as InvestigationsQuery) : undefined;
        return deps.defensive.listInvestigations(query);
      },
    ),

    [IPC_CHANNELS.defensiveGetInvestigation]: guardHandler(
      IPC_CHANNELS.defensiveGetInvestigation,
      deps,
      (payload) => {
        const input = payload as InvestigationIdInput;
        return deps.defensive.getInvestigationDetail(input.investigationId);
      },
    ),

    [IPC_CHANNELS.defensiveCreateInvestigation]: guardHandler(
      IPC_CHANNELS.defensiveCreateInvestigation,
      deps,
      (payload) =>
        deps.defensive.investigations.createInvestigation(
          payload as CreateInvestigationInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.defensiveLinkInvestigationItem]: guardHandler(
      IPC_CHANNELS.defensiveLinkInvestigationItem,
      deps,
      (payload) =>
        deps.defensive.investigations.linkItem(
          payload as LinkInvestigationItemInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.defensiveAddFinding]: guardHandler(
      IPC_CHANNELS.defensiveAddFinding,
      deps,
      (payload) =>
        deps.defensive.investigations.addFinding(
          payload as AddInvestigationFindingInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.defensiveUpdateInvestigationStatus]: guardHandler(
      IPC_CHANNELS.defensiveUpdateInvestigationStatus,
      deps,
      (payload) =>
        deps.defensive.investigations.updateStatus(
          payload as UpdateInvestigationStatusInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.defensiveListResponseCapabilities]: guardHandler(
      IPC_CHANNELS.defensiveListResponseCapabilities,
      deps,
      async (payload) => {
        const input =
          payload && typeof payload === 'object' ? (payload as CheckSourcesInput) : undefined;
        return deps.defensive.listResponseCapabilities(input?.labId, input?.targetId);
      },
    ),

    [IPC_CHANNELS.defensiveListResponseActions]: guardHandler(
      IPC_CHANNELS.defensiveListResponseActions,
      deps,
      (payload) => {
        const query =
          payload && typeof payload === 'object' ? (payload as ResponseActionsQuery) : undefined;
        return deps.defensive.listResponseActions(query);
      },
    ),

    [IPC_CHANNELS.defensiveRequestResponseAction]: guardHandler(
      IPC_CHANNELS.defensiveRequestResponseAction,
      deps,
      async (payload) =>
        deps.defensive.requestResponseAction(payload as RequestResponseActionInput),
    ),

    [IPC_CHANNELS.defensiveConfirmResponseAction]: guardHandler(
      IPC_CHANNELS.defensiveConfirmResponseAction,
      deps,
      async (payload) =>
        deps.defensive.responses.confirmResponseAction(
          payload as ConfirmResponseActionInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.envList]: guardHandler(IPC_CHANNELS.envList, deps, () =>
      deps.environments.listEnvironments(),
    ),

    [IPC_CHANNELS.envGetDetail]: guardHandler(IPC_CHANNELS.envGetDetail, deps, (payload) =>
      deps.environments.getEnvironmentDetail((payload as EnvironmentIdInput).environmentId),
    ),

    [IPC_CHANNELS.envCreate]: guardHandler(IPC_CHANNELS.envCreate, deps, (payload) =>
      deps.environments.createEnvironment(payload as CreateEnvironmentInput, {
        actor: 'local-user',
      }),
    ),

    [IPC_CHANNELS.envCreateFromTemplate]: guardHandler(
      IPC_CHANNELS.envCreateFromTemplate,
      deps,
      (payload) =>
        deps.environments.createEnvironmentFromTemplate(
          payload as CreateEnvironmentFromTemplateInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.envListTemplates]: guardHandler(IPC_CHANNELS.envListTemplates, deps, () =>
      deps.environments.listTemplates(),
    ),

    [IPC_CHANNELS.envCheckTemplateReadiness]: guardHandler(
      IPC_CHANNELS.envCheckTemplateReadiness,
      deps,
      async (payload) =>
        deps.environments.checkTemplateReadiness((payload as TemplateIdInput).templateId),
    ),

    [IPC_CHANNELS.envAddNetwork]: guardHandler(IPC_CHANNELS.envAddNetwork, deps, (payload) =>
      deps.environments.topology.addNetworkSegment(
        payload as AddEnvironmentNetworkInput,
        'local-user',
      ),
    ),

    [IPC_CHANNELS.envAttachTarget]: guardHandler(IPC_CHANNELS.envAttachTarget, deps, (payload) =>
      deps.environments.topology.attachTargetToNetwork(
        payload as AttachTargetNetworkInput,
        'local-user',
      ),
    ),

    [IPC_CHANNELS.envDetachTarget]: guardHandler(IPC_CHANNELS.envDetachTarget, deps, (payload) => {
      deps.environments.topology.detachTargetFromNetwork(
        payload as DetachTargetNetworkInput,
        'local-user',
      );
      return { detached: true as const };
    }),

    [IPC_CHANNELS.envVerifyTopology]: guardHandler(
      IPC_CHANNELS.envVerifyTopology,
      deps,
      async (payload) =>
        deps.environments.verifyTopology(
          (payload as EnvironmentIdInput).environmentId,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.envRequestAction]: guardHandler(
      IPC_CHANNELS.envRequestAction,
      deps,
      async (payload) =>
        deps.environments.requestEnvironmentAction(payload as RequestEnvironmentActionInput),
    ),

    [IPC_CHANNELS.envConfirmAction]: guardHandler(
      IPC_CHANNELS.envConfirmAction,
      deps,
      async (payload) =>
        deps.environments.confirmEnvironmentAction(payload as ConfirmEnvironmentActionInput),
    ),

    [IPC_CHANNELS.envListVmProviders]: guardHandler(IPC_CHANNELS.envListVmProviders, deps, () =>
      deps.vmProviders.listCached(),
    ),

    [IPC_CHANNELS.envRefreshVmProviders]: guardHandler(
      IPC_CHANNELS.envRefreshVmProviders,
      deps,
      async () => deps.vmProviders.refreshAll(),
    ),

    [IPC_CHANNELS.envReconcile]: guardHandler(IPC_CHANNELS.envReconcile, deps, async () =>
      deps.environments.reconcileOnStartup(),
    ),

    [IPC_CHANNELS.forensicListCasePacks]: guardHandler(
      IPC_CHANNELS.forensicListCasePacks,
      deps,
      () => deps.forensics.listCasePacks(),
    ),

    [IPC_CHANNELS.forensicLoadCasePack]: guardHandler(
      IPC_CHANNELS.forensicLoadCasePack,
      deps,
      (payload) =>
        deps.forensics.loadCasePack((payload as LoadCasePackInput).packId, 'local-user'),
    ),

    [IPC_CHANNELS.forensicListCases]: guardHandler(IPC_CHANNELS.forensicListCases, deps, () =>
      deps.forensics.listCases(),
    ),

    [IPC_CHANNELS.forensicGetCaseDetail]: guardHandler(
      IPC_CHANNELS.forensicGetCaseDetail,
      deps,
      (payload) => deps.forensics.getCaseDetail((payload as ForensicCaseIdInput).caseId),
    ),

    [IPC_CHANNELS.forensicCreateCase]: guardHandler(
      IPC_CHANNELS.forensicCreateCase,
      deps,
      (payload) => deps.forensics.createCase(payload as CreateForensicCaseInput, 'local-user'),
    ),

    [IPC_CHANNELS.forensicUpdateCaseStatus]: guardHandler(
      IPC_CHANNELS.forensicUpdateCaseStatus,
      deps,
      (payload) => {
        const input = payload as UpdateCaseStatusInput;
        return deps.forensics.updateCaseStatus(input.caseId, input.status, 'local-user');
      },
    ),

    [IPC_CHANNELS.forensicRequestAcquisition]: guardHandler(
      IPC_CHANNELS.forensicRequestAcquisition,
      deps,
      async (payload) =>
        deps.forensics.requestAcquisition(payload as RequestAcquisitionInput, 'local-user'),
    ),

    [IPC_CHANNELS.forensicConfirmAcquisition]: guardHandler(
      IPC_CHANNELS.forensicConfirmAcquisition,
      deps,
      async (payload) =>
        deps.forensics.confirmAcquisition(payload as ConfirmAcquisitionInput, 'local-user'),
    ),

    [IPC_CHANNELS.forensicImportEvidence]: guardHandler(
      IPC_CHANNELS.forensicImportEvidence,
      deps,
      (payload) => deps.forensics.importEvidence(payload as ImportEvidenceInput, 'local-user'),
    ),

    [IPC_CHANNELS.forensicImportPlatformRefs]: guardHandler(
      IPC_CHANNELS.forensicImportPlatformRefs,
      deps,
      (payload) =>
        deps.forensics.importPlatformReferences(
          payload as ImportPlatformReferenceInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.forensicVerifyIntegrity]: guardHandler(
      IPC_CHANNELS.forensicVerifyIntegrity,
      deps,
      (payload) => {
        const input = payload as EvidenceIdInput;
        return deps.forensics.evidence.verifyIntegrity(input.caseId, input.evidenceId, 'local-user');
      },
    ),

    [IPC_CHANNELS.forensicAnalyzeEvidence]: guardHandler(
      IPC_CHANNELS.forensicAnalyzeEvidence,
      deps,
      (payload) => {
        const input = payload as EvidenceIdInput;
        return deps.forensics.analyzeEvidence(input.caseId, input.evidenceId, 'local-user');
      },
    ),

    [IPC_CHANNELS.forensicParseCapture]: guardHandler(
      IPC_CHANNELS.forensicParseCapture,
      deps,
      (payload) => {
        const input = payload as EvidenceIdInput;
        return deps.forensics.parseNetworkCapture(input.caseId, input.evidenceId, 'local-user');
      },
    ),

    [IPC_CHANNELS.forensicCreateIoc]: guardHandler(
      IPC_CHANNELS.forensicCreateIoc,
      deps,
      (payload) => deps.forensics.createIoc(payload as CreateIocInput, 'local-user'),
    ),

    [IPC_CHANNELS.forensicCorrelateIocs]: guardHandler(
      IPC_CHANNELS.forensicCorrelateIocs,
      deps,
      (payload) =>
        deps.forensics.iocs.correlateCaseIocs(
          (payload as ForensicCaseIdInput).caseId,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.forensicRebuildTimeline]: guardHandler(
      IPC_CHANNELS.forensicRebuildTimeline,
      deps,
      (payload) =>
        deps.forensics.timeline.rebuildTimelineAndCorrelations(
          (payload as ForensicCaseIdInput).caseId,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.forensicAddTimelineNote]: guardHandler(
      IPC_CHANNELS.forensicAddTimelineNote,
      deps,
      (payload) => {
        deps.forensics.addTimelineNote(payload as AddTimelineNoteInput);
        return { added: true as const };
      },
    ),

    [IPC_CHANNELS.forensicAddFinding]: guardHandler(
      IPC_CHANNELS.forensicAddFinding,
      deps,
      (payload) => deps.forensics.addFinding(payload as AddFindingInput, 'local-user'),
    ),

    [IPC_CHANNELS.forensicGenerateReport]: guardHandler(
      IPC_CHANNELS.forensicGenerateReport,
      deps,
      (payload) => {
        const input = payload as GenerateReportInput;
        return deps.forensics.generateReport(input.caseId, 'local-user', input.title);
      },
    ),

    [IPC_CHANNELS.forensicListReports]: guardHandler(
      IPC_CHANNELS.forensicListReports,
      deps,
      (payload) => {
        const input =
          payload && typeof payload === 'object' ? (payload as ForensicCaseIdInput) : undefined;
        return deps.forensics.listReports(input?.caseId);
      },
    ),

    [IPC_CHANNELS.forensicGetReport]: guardHandler(
      IPC_CHANNELS.forensicGetReport,
      deps,
      (payload) => deps.forensics.getReport((payload as { reportId: string }).reportId),
    ),

    [IPC_CHANNELS.forensicExportReport]: guardHandler(
      IPC_CHANNELS.forensicExportReport,
      deps,
      (payload) => {
        const input = payload as ExportReportInput;
        return deps.forensics.exportReport(input.reportId, input.format, 'local-user');
      },
    ),

    [IPC_CHANNELS.aiListProviders]: guardHandler(IPC_CHANNELS.aiListProviders, deps, () =>
      deps.intelligence.listProviders(),
    ),

    [IPC_CHANNELS.aiValidateProvider]: guardHandler(
      IPC_CHANNELS.aiValidateProvider,
      deps,
      (payload) => deps.intelligence.validateProvider(payload as ValidateAiProviderInput, 'local-user'),
    ),

    [IPC_CHANNELS.aiConfigureProvider]: guardHandler(
      IPC_CHANNELS.aiConfigureProvider,
      deps,
      (payload) =>
        deps.intelligence.configureProvider(payload as ConfigureAiProviderInput, 'local-user'),
    ),

    [IPC_CHANNELS.aiAskAssistant]: guardHandler(
      IPC_CHANNELS.aiAskAssistant,
      deps,
      (payload) => deps.intelligence.askAssistant(payload as AskAiAssistantInput, 'local-user'),
    ),

    [IPC_CHANNELS.aiCancelRequest]: guardHandler(
      IPC_CHANNELS.aiCancelRequest,
      deps,
      (payload) =>
        deps.intelligence.cancelRequest((payload as CancelAiRequestInput).requestId, 'local-user'),
    ),

    [IPC_CHANNELS.aiListInteractions]: guardHandler(
      IPC_CHANNELS.aiListInteractions,
      deps,
      (payload) =>
        deps.intelligence.listInteractions(
          payload && typeof payload === 'object' ? (payload as ListAiInteractionsQuery) : undefined,
        ),
    ),

    [IPC_CHANNELS.aiSubmitProposalDecision]: guardHandler(
      IPC_CHANNELS.aiSubmitProposalDecision,
      deps,
      (payload) =>
        deps.intelligence.submitProposalDecision(
          payload as SubmitAiProposalDecisionInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.aiGenerateReportDraft]: guardHandler(
      IPC_CHANNELS.aiGenerateReportDraft,
      deps,
      (payload) =>
        deps.intelligence.generateReportDraft(payload as GenerateAiReportDraftInput, 'local-user'),
    ),

    [IPC_CHANNELS.aiListReportDrafts]: guardHandler(
      IPC_CHANNELS.aiListReportDrafts,
      deps,
      (payload) =>
        deps.intelligence.listReportDrafts(
          payload && typeof payload === 'object' ? (payload as ListAiReportDraftsQuery) : undefined,
        ),
    ),

    [IPC_CHANNELS.aiGenerateScenarioDraft]: guardHandler(
      IPC_CHANNELS.aiGenerateScenarioDraft,
      deps,
      (payload) =>
        deps.intelligence.generateScenarioDraft(
          payload as GenerateScenarioDraftInput,
          'local-user',
        ),
    ),

    [IPC_CHANNELS.academyListPaths]: guardHandler(IPC_CHANNELS.academyListPaths, deps, () =>
      deps.academy.listLearningPaths(),
    ),

    [IPC_CHANNELS.academyListCourses]: guardHandler(
      IPC_CHANNELS.academyListCourses,
      deps,
      (payload) => {
        const pathId =
          payload && typeof payload === 'object' && 'pathId' in payload
            ? (payload as { pathId: string }).pathId
            : undefined;
        return deps.academy.listCourses(pathId);
      },
    ),

    [IPC_CHANNELS.academyEnrollCourse]: guardHandler(
      IPC_CHANNELS.academyEnrollCourse,
      deps,
      (payload) => deps.academy.enrollCourse((payload as CourseIdInput).courseId, 'local-user'),
    ),

    [IPC_CHANNELS.academyGetCourseDetail]: guardHandler(
      IPC_CHANNELS.academyGetCourseDetail,
      deps,
      (payload) => deps.academy.getCourseDetail((payload as CourseIdInput).courseId),
    ),

    [IPC_CHANNELS.academyGetLessonDetail]: guardHandler(
      IPC_CHANNELS.academyGetLessonDetail,
      deps,
      (payload) => {
        const input = payload as LessonIdInput;
        return deps.academy.getLessonDetail(input.courseId, input.lessonId);
      },
    ),

    [IPC_CHANNELS.academySubmitKnowledgeCheck]: guardHandler(
      IPC_CHANNELS.academySubmitKnowledgeCheck,
      deps,
      (payload) =>
        deps.academy.submitKnowledgeCheck(payload as SubmitKnowledgeCheckInput, 'local-user'),
    ),

    [IPC_CHANNELS.academyVerifyLessonPractical]: guardHandler(
      IPC_CHANNELS.academyVerifyLessonPractical,
      deps,
      (payload) =>
        deps.academy.verifyLessonPractical(payload as VerifyLessonPracticalInput, 'local-user'),
    ),

    [IPC_CHANNELS.academySubmitAssessment]: guardHandler(
      IPC_CHANNELS.academySubmitAssessment,
      deps,
      (payload) =>
        deps.academy.submitCourseAssessment(payload as SubmitCourseAssessmentInput, 'local-user'),
    ),

    [IPC_CHANNELS.academyGetProgressReport]: guardHandler(
      IPC_CHANNELS.academyGetProgressReport,
      deps,
      () => deps.academy.getProgressReport(),
    ),

    [IPC_CHANNELS.missionListCampaigns]: guardHandler(
      IPC_CHANNELS.missionListCampaigns,
      deps,
      () => deps.missions.listCampaigns(),
    ),

    [IPC_CHANNELS.authoringListDrafts]: guardHandler(
      IPC_CHANNELS.authoringListDrafts,
      deps,
      () => deps.authoring.listDrafts(),
    ),

    [IPC_CHANNELS.authoringGetDraft]: guardHandler(
      IPC_CHANNELS.authoringGetDraft,
      deps,
      (payload) => deps.authoring.getDraft((payload as AuthoringDraftIdInput).draftId),
    ),

    [IPC_CHANNELS.authoringSaveDraft]: guardHandler(
      IPC_CHANNELS.authoringSaveDraft,
      deps,
      (payload) => deps.authoring.saveDraft(payload as SaveAuthoringDraftInput, 'local-user'),
    ),

    [IPC_CHANNELS.authoringValidateDraft]: guardHandler(
      IPC_CHANNELS.authoringValidateDraft,
      deps,
      (payload) => deps.authoring.validateDraft((payload as AuthoringDraftIdInput).draftId, 'local-user'),
    ),

    [IPC_CHANNELS.authoringReviewDraft]: guardHandler(
      IPC_CHANNELS.authoringReviewDraft,
      deps,
      (payload) => deps.authoring.reviewDraft(payload as ReviewAuthoringDraftInput, 'local-user'),
    ),

    [IPC_CHANNELS.authoringListReviews]: guardHandler(
      IPC_CHANNELS.authoringListReviews,
      deps,
      (payload) => deps.authoring.listReviews((payload as AuthoringDraftIdInput).draftId),
    ),

    [IPC_CHANNELS.authoringListPublishedVersions]: guardHandler(
      IPC_CHANNELS.authoringListPublishedVersions,
      deps,
      () => deps.authoring.listPublishedVersions(),
    ),

    [IPC_CHANNELS.authoringArchiveVersion]: guardHandler(
      IPC_CHANNELS.authoringArchiveVersion,
      deps,
      (payload) => {
        const input = payload as ArchivePublishedVersionInput;
        return deps.authoring.archivePublishedVersion(input.missionId, input.version, 'local-user');
      },
    ),
  };
}

export function registerIpcHandlers(
  ipcMain: Pick<IpcMain, 'handle' | 'removeHandler'>,
  deps: IpcServiceDependencies,
): Record<IpcChannel, ValidatedIpcHandler> {
  const handlers = createIpcHandlers(deps);

  for (const [channel, handler] of Object.entries(handlers) as Array<
    [IpcChannel, ValidatedIpcHandler]
  >) {
    ipcMain.removeHandler(channel);
    ipcMain.handle(channel, (event: IpcMainInvokeEvent, rawPayload?: unknown) =>
      handler(event, rawPayload),
    );
  }

  deps.logger.info('ipc', 'registered', `Registered ${Object.keys(handlers).length} typed IPC handlers.`);
  return handlers;
}
