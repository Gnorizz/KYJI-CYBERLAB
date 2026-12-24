import type {
  AlertsQuery,
  CheckSourcesInput,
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
  AddInvestigationFindingInput,
  CollectionRunSummary,
} from '@shared/contracts/defensive';
import { DefensiveOverviewQuerySchema } from '@shared/contracts/defensive';
import type { SecurityAuditService } from '../execution/audit.service';
import type { ExecutionBroker } from '../execution/broker.service';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import type { PlatformExecutionAdapter } from '../operations/platform-execution-adapter';
import type { LabProvider } from '../range/provider';
import type { DatabaseService } from '../services/database.service';
import { DefensiveAlertService } from './alert.service';
import { DefensiveCollectionService, type FixturePackSummary } from './collection.service';
import { DefensiveDetectionEngine } from './detection-engine.service';
import { DefensiveError } from './errors';
import { DEFAULT_EVENT_RETENTION_CEILING, SecurityEventStore } from './event-store.service';
import { DefensiveInvestigationService } from './investigation.service';
import { DefensiveResponseService } from './response-workflow.service';
import { DefensiveSourceRegistryService } from './source-registry.service';

export interface DefensiveManagerDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly broker: ExecutionBroker;
  readonly audit: SecurityAuditService;
  readonly provider: LabProvider;
  readonly adapter: PlatformExecutionAdapter;
  readonly onLabInactive?: (labId: string, reason: string) => void;
  readonly eventRetentionCeiling?: number;
  readonly collectionCooldownMs?: number;
}

/**
 * Facade composing all Phase 6 Defensive Security services inside Electron main.
 */
export class DefensiveManagerService {
  private readonly database: DatabaseService;
  readonly sourceRegistry: DefensiveSourceRegistryService;
  readonly eventStore: SecurityEventStore;
  readonly collection: DefensiveCollectionService;
  readonly alerts: DefensiveAlertService;
  readonly detectionEngine: DefensiveDetectionEngine;
  readonly investigations: DefensiveInvestigationService;
  readonly responses: DefensiveResponseService;

  constructor(deps: DefensiveManagerDependencies) {
    this.database = deps.database;
    this.sourceRegistry = new DefensiveSourceRegistryService({
      database: deps.database,
      identity: deps.identity,
      scopePolicy: deps.scopePolicy,
      provider: deps.provider,
    });
    this.eventStore = new SecurityEventStore(
      deps.database,
      deps.eventRetentionCeiling ?? DEFAULT_EVENT_RETENTION_CEILING,
    );
    this.collection = new DefensiveCollectionService({
      database: deps.database,
      identity: deps.identity,
      scopePolicy: deps.scopePolicy,
      broker: deps.broker,
      audit: deps.audit,
      provider: deps.provider,
      sourceRegistry: this.sourceRegistry,
      eventStore: this.eventStore,
      adapter: deps.adapter,
      collectionCooldownMs: deps.collectionCooldownMs,
    });
    this.alerts = new DefensiveAlertService(deps.database, deps.audit);
    this.detectionEngine = new DefensiveDetectionEngine(
      deps.database,
      this.alerts,
      deps.audit,
    );
    this.investigations = new DefensiveInvestigationService(
      deps.database,
      deps.identity,
      this.alerts,
      deps.audit,
    );
    this.responses = new DefensiveResponseService({
      database: deps.database,
      identity: deps.identity,
      scopePolicy: deps.scopePolicy,
      broker: deps.broker,
      audit: deps.audit,
      provider: deps.provider,
      adapter: deps.adapter,
      sourceRegistry: this.sourceRegistry,
      eventStore: this.eventStore,
      alertService: this.alerts,
      investigationService: this.investigations,
      onLabInactive: deps.onLabInactive,
    });
  }

  initialize(): void {
    this.detectionEngine.syncBundledRules();
    this.reconcileOnStartup();
  }

  reconcileOnStartup(): number {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const res = db
      .prepare(
        `UPDATE defensive_response_actions
            SET status = 'failed',
                error_message = 'Response approval interrupted by application restart.',
                completed_at = ?
          WHERE status = 'awaiting-approval'`,
      )
      .run(now);
    return res.changes;
  }

  getOverview(rawQuery?: DefensiveOverviewQuery): DefensiveOverview {
    const query = rawQuery ? DefensiveOverviewQuerySchema.parse(rawQuery) : {};
    const labId = query.labId ?? null;
    const db = this.database.getConnection();

    const eventStats = (
      labId
        ? db
            .prepare(
              `SELECT
                 COUNT(*) AS total,
                 SUM(CASE WHEN pinned_for_investigation = 1 THEN 1 ELSE 0 END) AS pinned,
                 SUM(CASE WHEN trust_classification = 'real-lab-telemetry' THEN 1 ELSE 0 END) AS real_cnt,
                 SUM(CASE WHEN trust_classification IN ('kyji-tool-observation', 'kyji-audit-record') THEN 1 ELSE 0 END) AS kyji_cnt,
                 SUM(CASE WHEN trust_classification = 'controlled-fixture' THEN 1 ELSE 0 END) AS fixture_cnt
               FROM security_events
               WHERE lab_id = ?`,
            )
            .get(labId)
        : db
            .prepare(
              `SELECT
                 COUNT(*) AS total,
                 SUM(CASE WHEN pinned_for_investigation = 1 THEN 1 ELSE 0 END) AS pinned,
                 SUM(CASE WHEN trust_classification = 'real-lab-telemetry' THEN 1 ELSE 0 END) AS real_cnt,
                 SUM(CASE WHEN trust_classification IN ('kyji-tool-observation', 'kyji-audit-record') THEN 1 ELSE 0 END) AS kyji_cnt,
                 SUM(CASE WHEN trust_classification = 'controlled-fixture' THEN 1 ELSE 0 END) AS fixture_cnt
               FROM security_events`,
            )
            .get()
    ) as {
      total: number;
      pinned: number | null;
      real_cnt: number | null;
      kyji_cnt: number | null;
      fixture_cnt: number | null;
    };

    const ruleStats = db
      .prepare(
        'SELECT COUNT(*) AS total, SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) AS enabled_cnt FROM detection_rules',
      )
      .get() as { total: number; enabled_cnt: number | null };

    const alertStats = (
      labId
        ? db
            .prepare(
              `SELECT
                 COUNT(*) AS total,
                 SUM(CASE WHEN status IN ('new', 'acknowledged', 'investigating', 'reopened') THEN 1 ELSE 0 END) AS open_cnt,
                 SUM(CASE WHEN status IN ('new', 'acknowledged', 'investigating', 'reopened') AND severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_cnt
               FROM defensive_alerts
               WHERE lab_id = ?`,
            )
            .get(labId)
        : db
            .prepare(
              `SELECT
                 COUNT(*) AS total,
                 SUM(CASE WHEN status IN ('new', 'acknowledged', 'investigating', 'reopened') THEN 1 ELSE 0 END) AS open_cnt,
                 SUM(CASE WHEN status IN ('new', 'acknowledged', 'investigating', 'reopened') AND severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_cnt
               FROM defensive_alerts`,
            )
            .get()
    ) as { total: number; open_cnt: number | null; high_cnt: number | null };

    const invStats = (
      labId
        ? db
            .prepare(
              `SELECT
                 SUM(CASE WHEN status != 'closed' THEN 1 ELSE 0 END) AS open_cnt,
                 SUM(CASE WHEN status = 'closed' THEN 1 ELSE 0 END) AS closed_cnt
               FROM investigations
               WHERE lab_id = ?`,
            )
            .get(labId)
        : db
            .prepare(
              `SELECT
                 SUM(CASE WHEN status != 'closed' THEN 1 ELSE 0 END) AS open_cnt,
                 SUM(CASE WHEN status = 'closed' THEN 1 ELSE 0 END) AS closed_cnt
               FROM investigations`,
            )
            .get()
    ) as { open_cnt: number | null; closed_cnt: number | null };

    const responseActionsCount = (
      labId
        ? db
            .prepare('SELECT COUNT(*) AS cnt FROM defensive_response_actions WHERE lab_id = ?')
            .get(labId)
        : db.prepare('SELECT COUNT(*) AS cnt FROM defensive_response_actions').get()
    ) as { cnt: number };

    return {
      totalEvents: eventStats.total,
      pinnedEvents: eventStats.pinned ?? 0,
      eventRetentionCeiling: this.eventStore.retentionCeiling,
      realLabEventsCount: eventStats.real_cnt ?? 0,
      kyjiTelemetryEventsCount: eventStats.kyji_cnt ?? 0,
      fixtureEventsCount: eventStats.fixture_cnt ?? 0,
      totalRulesCount: ruleStats.total,
      enabledRulesCount: ruleStats.enabled_cnt ?? 0,
      totalAlertsCount: alertStats.total,
      openAlertsCount: alertStats.open_cnt ?? 0,
      highCriticalAlertsCount: alertStats.high_cnt ?? 0,
      openInvestigationsCount: invStats.open_cnt ?? 0,
      closedInvestigationsCount: invStats.closed_cnt ?? 0,
      responseActionsCount: responseActionsCount.cnt,
      recentCollections: this.collection.listCollectionRuns(labId ?? undefined, 10),
    };
  }

  /* Delegated typed surface */
  listSourceDefinitions(): DefensiveSourceDefinition[] {
    return this.sourceRegistry.listDefinitions();
  }
  checkSources(input?: CheckSourcesInput): Promise<DefensiveSourceStatus[]> {
    return this.sourceRegistry.checkSources(input);
  }
  listFixturePacks(): FixturePackSummary[] {
    return this.collection.listFixturePacks();
  }
  loadFixturePack(input: LoadFixturePackInput): CollectionRunSummary {
    return this.collection.loadFixturePack(input);
  }
  collectKyjiTelemetry(options?: { labId?: string }): CollectionRunSummary {
    return this.collection.collectKyjiTelemetry(options);
  }
  collectFromTarget(input: CollectTelemetryInput): Promise<CollectionRunSummary> {
    return this.collection.collectFromTarget(input);
  }
  listCollectionRuns(labId?: string, limit?: number): CollectionRunSummary[] {
    return this.collection.listCollectionRuns(labId, limit);
  }
  queryEvents(query?: SecurityEventQuery): SecurityEventPage {
    return this.eventStore.queryEvents(query);
  }
  setEventPinned(input: PinEventInput): SecurityEvent {
    const updated = this.eventStore.setPinned(input);
    if (!updated) {
      throw new DefensiveError(
        'DEFENSIVE_NOT_FOUND',
        `Security event "${input.eventId}" was not found.`,
      );
    }
    return updated;
  }
  listRules(): DetectionRuleDefinition[] {
    return this.detectionEngine.listRules();
  }
  setRuleEnabled(input: SetDetectionRuleEnabledInput): DetectionRuleDefinition {
    return this.detectionEngine.setRuleEnabled(input);
  }
  runDetections(input?: RunDetectionsInput): DetectionRunResult {
    return this.detectionEngine.runDetections(input);
  }
  listAlerts(query?: AlertsQuery): DefensiveAlert[] {
    return this.alerts.listAlerts(query);
  }
  transitionAlert(input: TransitionAlertInput): DefensiveAlert {
    return this.alerts.transitionAlert(input);
  }
  listInvestigations(query?: InvestigationsQuery): InvestigationSummary[] {
    return this.investigations.listInvestigations(query);
  }
  getInvestigationDetail(investigationId: string): InvestigationDetail {
    return this.investigations.getInvestigationDetail(investigationId);
  }
  createInvestigation(input: CreateInvestigationInput): InvestigationDetail {
    return this.investigations.createInvestigation(input);
  }
  linkInvestigationItem(input: LinkInvestigationItemInput): InvestigationDetail {
    return this.investigations.linkItem(input);
  }
  addInvestigationFinding(input: AddInvestigationFindingInput): InvestigationDetail {
    return this.investigations.addFinding(input);
  }
  updateInvestigationStatus(input: UpdateInvestigationStatusInput): InvestigationDetail {
    return this.investigations.updateStatus(input);
  }
  listResponseCapabilities(labId?: string, targetId?: string): Promise<ResponseActionCapability[]> {
    return this.responses.listResponseCapabilities(labId, targetId);
  }
  listResponseActions(query?: ResponseActionsQuery): ResponseActionRecord[] {
    return this.responses.listResponseActions(query);
  }
  requestResponseAction(input: RequestResponseActionInput): Promise<ResponseActionTicket> {
    return this.responses.requestResponseAction(input);
  }
  confirmResponseAction(input: ConfirmResponseActionInput): Promise<ResponseActionRecord> {
    return this.responses.confirmResponseAction(input);
  }
}
