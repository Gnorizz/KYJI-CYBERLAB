import type {
  CampaignStageSummary,
  CampaignSummary,
} from '@shared/contracts/academy';
import type { IpcErrorCode } from '@shared/contracts/errors';
import type { AuditEventType } from '@shared/contracts/execution';
import type {
  ChallengeSubmissionPayload,
  EvidenceItem,
  EvidenceTrustClass,
  MissionCatalogueItem,
  MissionCatalogueQuery,
  MissionDefinition,
  MissionDetail,
  MissionInstanceDetail,
  MissionInstanceState,
  MissionInstanceSummary,
  MissionPublicHint,
  ObjectiveProgressView,
  ObjectiveState,
  RevealHintOutcome,
  ScoreBreakdown,
  SubmitChallengeOutcome,
  ValidationRecord,
} from '@shared/contracts/mission';
import type { ManagedLabDetail, ProviderAvailabilityState } from '@shared/contracts/range';
import type { SecurityAuditService } from '../execution/audit.service';
import { generateSecureId } from '../execution/canonical';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { LoggerService } from '../services/logger.service';
import type { RangeManagerService } from '../range/range-manager.service';
import {
  type CatalogueAvailabilityContext,
  type MissionCatalogueService,
  type MissionHistoryStats,
} from './catalogue.service';
import { buildEvidenceRecord } from './evidence';
import {
  assertMissionTransition,
  assertObjectiveTransition,
  checkMissionCompletionCriteria,
  computeNewlyUnlockedObjectives,
} from './lifecycle';
import { calculateMissionScore } from './scoring';
import {
  evaluateObjectiveSubmission,
  type DefensiveStateSnapshot,
  type EnvironmentTopologySnapshot,
  type ForensicCaseSnapshot,
} from './validator';

export class MissionEngineError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'MissionEngineError';
    this.code = code;
  }
}

interface MissionInstanceRow {
  id: string;
  mission_id: string;
  mission_version: string;
  state: MissionInstanceState;
  lab_id: string | null;
  last_lab_topology_rev: number | null;
  owner: string;
  started_at: string;
  updated_at: string;
  completed_at: string | null;
  duration_ms: number | null;
  failure_reason: string | null;
  recovery_detail: string | null;
  score_json: string | null;
}

interface ObjectiveProgressRow {
  instance_id: string;
  objective_id: string;
  state: ObjectiveState;
  attempts: number;
  completed_at: string | null;
  failure_reason: string | null;
  last_validation_id: string | null;
  updated_at: string;
}

interface HintUsageRow {
  id: string;
  instance_id: string;
  objective_id: string;
  hint_id: string;
  hint_level: number;
  score_penalty: number;
  revealed_at: string;
}

interface EvidenceRow {
  id: string;
  instance_id: string;
  objective_id: string | null;
  evidence_type: string;
  source: string;
  trust_class: EvidenceTrustClass;
  validation_status: EvidenceItem['validationStatus'];
  content_hash: string;
  summary: string;
  payload_json: string;
  created_at: string;
}

interface ValidationRow {
  id: string;
  instance_id: string;
  objective_id: string;
  validator_type: string;
  validator_version: string;
  trust_level: EvidenceTrustClass;
  verdict: ValidationRecord['verdict'];
  score_awarded: number;
  reason: string;
  evidence_refs_json: string;
  input_digest: string;
  evaluated_at: string;
}

const ACTIVE_INSTANCE_STATES: readonly MissionInstanceState[] = [
  'not-started',
  'preparing',
  'provisioning',
  'ready',
  'running',
  'paused',
  'validating',
  'resetting',
  'recovery-required',
];

const INTERRUPTED_STATES: readonly MissionInstanceState[] = [
  'preparing',
  'provisioning',
  'validating',
  'resetting',
];

export interface MissionEngineDependencies {
  readonly database: DatabaseService;
  readonly catalogue: MissionCatalogueService;
  readonly range: RangeManagerService;
  readonly audit: SecurityAuditService;
  readonly logger?: LoggerService;
  /**
   * Optional provider-availability lookup used by catalogue queries.
   * Kept synchronous/non-blocking by default so startup and catalogue listing
   * never stall waiting for Docker daemon probes.
   */
  readonly getProviderAvailability?: () => ProviderAvailabilityState;
  readonly onMissionCompleted?: (missionId: string) => void;
}

const CAMPAIGN_METADATA: Readonly<
  Record<
    string,
    {
      codename: string;
      organisation: string;
      summary: string;
      recommendedTemplateId: string | null;
    }
  >
> = {
  'campaign-ledger-breach': {
    codename: 'Operation Ledger Breach',
    organisation: 'Northbridge Financial Operations',
    summary:
      'Stage 1 scoped discovery & enumeration on Northbridge’s settlement API paired with Stage 2 blue-team attack path correlation and surgical ACL containment.',
    recommendedTemplateId: null,
  },
  'campaign-broken-trust': {
    codename: 'Operation Broken Trust',
    organisation: 'Kestrel Clearing House',
    summary:
      'Stage 1 web edge security posture verification followed by Stage 2 Windows WinRM lateral movement and Event ID 7045 persistence investigation.',
    recommendedTemplateId: null,
  },
  'campaign-corporate-shadow': {
    codename: 'Operation Corporate Shadow',
    organisation: 'Halcyon Energy Grid',
    summary:
      'Stage 1 multi-host DMZ-to-worker enumeration and Phase 7 topology validation connected to Stage 2 dual-timestamp IR & Digital Forensics evidence correlation.',
    recommendedTemplateId: 'tpl-corporate-multihost-v1',
  },
  'campaign-red-vault': {
    codename: 'Operation Red Vault',
    organisation: 'Vanguard Defence Holdings',
    summary:
      'Stage 1 internal vault DNS inspection paired with Stage 2 split-horizon DNS hardening and cryptographic custody audit.',
    recommendedTemplateId: null,
  },
};

/**
 * Provider-independent Mission & Challenge Engine.
 *
 * Security invariants:
 * - Zero direct Docker CLI calls; `docker-lab` missions use Phase 3 `RangeManagerService`.
 * - Zero auto-provisioning and zero auto image pulls.
 * - Zero renderer-supplied completion booleans, scores, evidence trust classes, or actors.
 * - Deterministic main-process validation and scoring.
 * - Completed historical attempts are preserved across resets.
 * - Lab ownership is verified via `RangeManagerService` before referencing/resetting labs.
 */
export class MissionEngineService {
  private readonly database: DatabaseService;
  private readonly catalogue: MissionCatalogueService;
  private readonly range: RangeManagerService;
  private readonly audit: SecurityAuditService;
  private readonly logger?: LoggerService;
  private readonly getProviderAvailabilityFn?: () => ProviderAvailabilityState;
  private onMissionCompletedFn?: (missionId: string) => void;
  private cachedDockerAvailability: ProviderAvailabilityState = 'unknown';

  constructor(deps: MissionEngineDependencies) {
    this.database = deps.database;
    this.catalogue = deps.catalogue;
    this.range = deps.range;
    this.audit = deps.audit;
    this.logger = deps.logger;
    this.getProviderAvailabilityFn = deps.getProviderAvailability;
    this.onMissionCompletedFn = deps.onMissionCompleted;
  }

  setOnMissionCompleted(callback: (missionId: string) => void): void {
    this.onMissionCompletedFn = callback;
  }

  reloadCatalogueDefinitions(definitions: readonly MissionDefinition[]): void {
    this.catalogue.reloadDefinitions(definitions);
    this.syncCatalog();
  }

  private getCurrentDockerAvailability(): ProviderAvailabilityState {
    if (this.getProviderAvailabilityFn) {
      return this.getProviderAvailabilityFn();
    }
    return this.cachedDockerAvailability;
  }

  setCachedProviderAvailability(state: ProviderAvailabilityState): void {
    this.cachedDockerAvailability = state;
  }

  async refreshProviderAvailability(): Promise<ProviderAvailabilityState> {
    try {
      const status = await this.range.getProviderStatus(false);
      this.cachedDockerAvailability = status.availability;
      return status.availability;
    } catch {
      this.cachedDockerAvailability = 'unavailable';
      return 'unavailable';
    }
  }

  private emitAudit(input: {
    eventType: AuditEventType;
    actor: string;
    labId?: string | null;
    decision?: 'allow' | 'deny' | 'info' | 'error';
    outcome: string;
    errorCode?: string | null;
    message: string;
    metadata?: Record<string, unknown>;
  }): void {
    try {
      this.audit.record({
        eventType: input.eventType,
        actor: input.actor,
        labId: input.labId ?? null,
        decision: input.decision ?? 'info',
        outcome: input.outcome,
        errorCode: input.errorCode ?? null,
        message: input.message,
        metadata: input.metadata,
      });
    } catch {
      this.logger?.warn(
        'mission',
        'audit-write-warning',
        `Could not record mission audit event "${input.eventType}".`,
      );
    }
  }

  /**
   * Persists validated bundled catalogue metadata versions into SQLite.
   */
  syncCatalog(): void {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const stmt = db.prepare(`
      INSERT INTO mission_catalog_versions (
        mission_id, version, content_sha256, title, category, difficulty,
        environment_mode, retired, loaded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(mission_id, version) DO UPDATE SET
        content_sha256 = excluded.content_sha256,
        title = excluded.title,
        category = excluded.category,
        difficulty = excluded.difficulty,
        environment_mode = excluded.environment_mode,
        retired = excluded.retired,
        loaded_at = excluded.loaded_at
    `);

    const tx = db.transaction(() => {
      for (const def of this.catalogue.getAllDefinitions()) {
        stmt.run(
          def.id,
          def.version,
          def.contentSha256,
          def.title,
          def.category,
          def.difficulty,
          def.environmentMode,
          def.retired ? 1 : 0,
          now,
        );
      }
    });
    tx();
  }

  /**
   * Startup reconciliation (non-blocking — never probes Docker).
   * Moves interrupted attempts or docker-lab attempts whose linked lab is missing/destroyed/errored
   * into `recovery-required` so state is honestly surfaced rather than silently dropped.
   */
  reconcileOnStartup(): number {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const activeRows = db
      .prepare(
        `SELECT * FROM mission_instances
         WHERE state IN (${ACTIVE_INSTANCE_STATES.map(() => '?').join(',')})`,
      )
      .all(...ACTIVE_INSTANCE_STATES) as MissionInstanceRow[];

    let reconciled = 0;

    for (const row of activeRows) {
      let recoveryReason: string | null = null;

      if (INTERRUPTED_STATES.includes(row.state)) {
        recoveryReason = `Application closed while mission was in "${row.state}" state. Review progress or reset safely.`;
      } else if (row.lab_id && row.state !== 'recovery-required') {
        const labDetail = this.safeGetLabDetail(row.lab_id);
        if (!labDetail) {
          recoveryReason = `Linked managed lab "${row.lab_id}" is no longer present in SQLite.`;
        } else if (labDetail.lifecycleState === 'destroyed' || labDetail.lifecycleState === 'error') {
          recoveryReason = `Linked managed lab "${row.lab_id}" is in "${labDetail.lifecycleState}" state.`;
        }
      }

      if (recoveryReason) {
        db.prepare(
          `UPDATE mission_instances
           SET state = 'recovery-required', recovery_detail = ?, updated_at = ?
           WHERE id = ?`,
        ).run(recoveryReason, now, row.id);
        reconciled += 1;

        this.emitAudit({
          eventType: 'mission.recovery_required',
          actor: 'mission-engine',
          labId: row.lab_id,
          decision: 'error',
          outcome: 'recovery-required',
          message: `Mission instance "${row.id}" marked recovery-required: ${recoveryReason}`,
          metadata: { instanceId: row.id, missionId: row.mission_id, previousState: row.state },
        });
      }
    }

    return reconciled;
  }

  private buildAvailabilityContext(): CatalogueAvailabilityContext {
    const db = this.database.getConnection();
    const rows = db
      .prepare(
        `SELECT id, mission_id, state, score_json
         FROM mission_instances
         ORDER BY started_at DESC`,
      )
      .all() as Array<{
      id: string;
      mission_id: string;
      state: MissionInstanceState;
      score_json: string | null;
    }>;

    const completedMissionIds = new Set<string>();
    const statsMap = new Map<
      string,
      {
        activeInstanceId: string | null;
        completedCount: number;
        failedCount: number;
        bestScore: number | null;
      }
    >();

    for (const row of rows) {
      let entry = statsMap.get(row.mission_id);
      if (!entry) {
        entry = {
          activeInstanceId: null,
          completedCount: 0,
          failedCount: 0,
          bestScore: null,
        };
        statsMap.set(row.mission_id, entry);
      }

      if (ACTIVE_INSTANCE_STATES.includes(row.state) && !entry.activeInstanceId) {
        entry.activeInstanceId = row.id;
      }
      if (row.state === 'completed') {
        completedMissionIds.add(row.mission_id);
        entry.completedCount += 1;
        if (row.score_json) {
          try {
            const parsed = JSON.parse(row.score_json) as ScoreBreakdown;
            if (entry.bestScore === null || parsed.finalScore > entry.bestScore) {
              entry.bestScore = parsed.finalScore;
            }
          } catch {
            // Ignore malformed historical score snapshot.
          }
        }
      } else if (row.state === 'failed') {
        entry.failedCount += 1;
      }
    }

    const readonlyStats = new Map<string, MissionHistoryStats>();
    for (const [k, v] of statsMap.entries()) {
      readonlyStats.set(k, v);
    }

    return {
      completedMissionIds,
      statsByMissionId: readonlyStats,
      dockerAvailability: this.getCurrentDockerAvailability(),
    };
  }

  listCatalogue(query?: MissionCatalogueQuery): MissionCatalogueItem[] {
    return this.catalogue.listCatalogue(this.buildAvailabilityContext(), query);
  }

  getMissionDetails(missionId: string): MissionDetail {
    const def = this.catalogue.getDefinition(missionId);
    if (!def) {
      throw new MissionEngineError('MISSION_NOT_FOUND', `Mission "${missionId}" was not found.`);
    }
    return this.catalogue.getMissionDetail(missionId, this.buildAvailabilityContext());
  }

  private safeGetLabDetail(labId: string | null): ManagedLabDetail | null {
    if (!labId) return null;
    try {
      return this.range.getLabDetails(labId);
    } catch {
      return null;
    }
  }

  private requireInstanceRow(instanceId: string): MissionInstanceRow {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM mission_instances WHERE id = ?')
      .get(instanceId) as MissionInstanceRow | undefined;
    if (!row) {
      throw new MissionEngineError(
        'MISSION_INSTANCE_NOT_FOUND',
        `Mission instance "${instanceId}" was not found.`,
      );
    }
    return row;
  }

  private requireDefinitionForRow(row: MissionInstanceRow): MissionDefinition {
    const def = this.catalogue.getDefinition(row.mission_id);
    if (!def) {
      throw new MissionEngineError(
        'MISSION_NOT_FOUND',
        `Mission definition "${row.mission_id}" is no longer in the active catalogue.`,
      );
    }
    return def;
  }

  /**
   * Starts a brand new independent mission attempt.
   * Never overwrites completed or historical attempts.
   * For `docker-lab` missions: validates or prepares a draft managed lab config via
   * `RangeManagerService` — NEVER auto-pulls images or auto-provisions containers.
   */
  startMission(
    input: { missionId: string; existingLabId?: string },
    actor = 'local-user',
  ): MissionInstanceDetail {
    const def = this.catalogue.getDefinition(input.missionId);
    if (!def) {
      throw new MissionEngineError(
        'MISSION_NOT_FOUND',
        `Mission "${input.missionId}" was not found.`,
      );
    }

    const ctx = this.buildAvailabilityContext();
    const existingActiveId = ctx.statsByMissionId.get(def.id)?.activeInstanceId;
    if (existingActiveId) {
      return this.getInstanceDetail(existingActiveId);
    }

    // Prerequisite check.
    const missingPrereqs = def.prerequisites.filter((p) => !ctx.completedMissionIds.has(p));
    if (missingPrereqs.length > 0) {
      throw new MissionEngineError(
        'MISSION_UNAVAILABLE',
        `Prerequisites incomplete for "${def.title}": ${missingPrereqs.join(', ')}.`,
      );
    }

    if (def.retired) {
      throw new MissionEngineError('MISSION_UNAVAILABLE', `Mission "${def.title}" is retired.`);
    }

    let associatedLabId: string | null = null;
    let topologyRev: number | null = null;
    let initialState: MissionInstanceState = 'running';

    if (def.environmentMode === 'docker-lab' && def.requiredLab) {
      if (input.existingLabId) {
        // Ownership / existence verification via RangeManagerService.
        const existingLab = this.safeGetLabDetail(input.existingLabId);
        if (!existingLab) {
          throw new MissionEngineError(
            'LAB_NOT_FOUND',
            `Requested lab "${input.existingLabId}" does not exist.`,
          );
        }
        if (existingLab.lifecycleState === 'destroyed') {
          throw new MissionEngineError(
            'MISSION_UNAVAILABLE',
            `Lab "${input.existingLabId}" is already destroyed and cannot be attached to a mission.`,
          );
        }
        associatedLabId = existingLab.id;
        topologyRev = existingLab.topologyRevision;
        initialState = existingLab.lifecycleState === 'running' ? 'running' : 'ready';
      } else {
        // Ensure Docker isn't explicitly unsupported; still allow draft creation only when available
        // OR if caller already has Docker available. When unavailable, refuse honestly!
        const dockerAvail = this.getCurrentDockerAvailability();
        if (dockerAvail === 'unsupported') {
          throw new MissionEngineError(
            'MISSION_UNAVAILABLE',
            'Docker environment is unsupported for this mission.',
          );
        }
        if (dockerAvail !== 'available') {
          throw new MissionEngineError(
            'MISSION_UNAVAILABLE',
            `Docker provider is currently "${dockerAvail}". Start Docker and refresh provider status in Lab Manager before starting this live-lab mission.`,
          );
        }

        // Prepare a compliant draft lab configuration via RangeManagerService (zero auto-provision/pull).
        const suffix = generateSecureId('m').slice(-6);
        const createdLab = this.range.createLab(
          {
            name: `${def.id.slice(0, 32)}-${suffix}`,
            description: `Prepared for mission "${def.title}" v${def.version}. Approval required before provisioning.`,
            providerId: 'docker',
            subnetCidr: def.requiredLab.subnetCidr,
            allowInternet: false,
            hostNetwork: false,
            publishedPorts: def.requiredLab.publishedPorts,
            targets: def.requiredLab.targets.map((t) => ({
              name: t.name,
              targetType: t.targetType,
              imageReference: t.imageReference,
              imagePurpose: `Mission target (${t.role}) for ${def.id}`,
              ipAddress: t.ipAddress,
              allowedPorts: t.allowedPorts,
              resourceLimits: t.resourceLimits,
              hardening: {
                privileged: false,
                readOnlyRootFs: t.readOnlyRootFs,
                capDropAll: true,
                noNewPrivileges: true,
                nonRootUser: null,
                tmpfsPaths: ['/tmp'],
                mounts: [],
              },
            })),
          },
          actor,
        );
        associatedLabId = createdLab.id;
        topologyRev = createdLab.topologyRevision;
        initialState = 'ready';
      }
    }

    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const instanceId = generateSecureId('msn');

    const tx = db.transaction(() => {
      db.prepare(
        `INSERT INTO mission_instances (
           id, mission_id, mission_version, state, lab_id, last_lab_topology_rev,
           owner, started_at, updated_at, completed_at, duration_ms,
           failure_reason, recovery_detail, score_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL)`,
      ).run(
        instanceId,
        def.id,
        def.version,
        initialState,
        associatedLabId,
        topologyRev,
        actor,
        now,
        now,
      );

      const objStmt = db.prepare(
        `INSERT INTO mission_objective_progress (
           instance_id, objective_id, state, attempts, completed_at,
           failure_reason, last_validation_id, updated_at
         ) VALUES (?, ?, ?, 0, NULL, NULL, NULL, ?)`,
      );

      for (const obj of def.objectives) {
        const objState: ObjectiveState = obj.dependsOn.length === 0 ? 'available' : 'locked';
        objStmt.run(instanceId, obj.id, objState, now);
      }

      if (def.environmentMode === 'fixture-only') {
        const ev = buildEvidenceRecord({
          instanceId,
          objectiveId: null,
          evidenceType: 'fixture-reference',
          source: `mission-catalogue:${def.id}@${def.version}`,
          trustClass: 'controlled-fixture',
          validationStatus: 'verified',
          summary: `Loaded controlled fixture mission "${def.title}" (SHA-256 ${def.contentSha256.slice(0, 12)}...).`,
          payload: {
            missionId: def.id,
            version: def.version,
            environmentMode: def.environmentMode,
            contentSha256: def.contentSha256,
          },
          createdAt: now,
        });
        this.insertEvidence(db, ev);
      }
    });
    tx();

    this.emitAudit({
      eventType: 'mission.started',
      actor,
      labId: associatedLabId,
      decision: 'allow',
      outcome: initialState,
      message: `Started mission "${def.title}" (${def.id} v${def.version}) as instance "${instanceId}".`,
      metadata: {
        instanceId,
        missionId: def.id,
        version: def.version,
        environmentMode: def.environmentMode,
      },
    });

    if (associatedLabId) {
      this.emitAudit({
        eventType: 'mission.environment_prepared',
        actor,
        labId: associatedLabId,
        decision: 'info',
        outcome: initialState,
        message: `Associated managed lab "${associatedLabId}" with mission instance "${instanceId}".`,
        metadata: { instanceId, labId: associatedLabId, autoProvisioned: false },
      });
    }

    for (const obj of def.objectives) {
      if (obj.dependsOn.length === 0) {
        this.emitAudit({
          eventType: 'mission.objective_unlocked',
          actor: 'mission-engine',
          labId: associatedLabId,
          outcome: 'available',
          message: `Unlocked initial objective "${obj.id}" on instance "${instanceId}".`,
          metadata: { instanceId, objectiveId: obj.id },
        });
      }
    }

    return this.getInstanceDetail(instanceId);
  }

  /**
   * Submits a bounded, typed challenge interaction for deterministic main-process evaluation.
   */
  submitChallenge(
    input: {
      instanceId: string;
      objectiveId: string;
      submission: ChallengeSubmissionPayload;
    },
    actor = 'local-user',
  ): SubmitChallengeOutcome {
    const instanceRow = this.requireInstanceRow(input.instanceId);
    const def = this.requireDefinitionForRow(instanceRow);

    if (
      instanceRow.state === 'completed' ||
      instanceRow.state === 'failed' ||
      instanceRow.state === 'cancelled' ||
      instanceRow.state === 'paused' ||
      instanceRow.state === 'resetting'
    ) {
      throw new MissionEngineError(
        'CHALLENGE_REJECTED',
        `Cannot submit challenge while mission is in "${instanceRow.state}" state.`,
      );
    }

    const objective = def.objectives.find((o) => o.id === input.objectiveId);
    if (!objective) {
      throw new MissionEngineError(
        'CHALLENGE_REJECTED',
        `Objective "${input.objectiveId}" does not belong to mission "${def.id}".`,
      );
    }

    const db = this.database.getConnection();
    const objRow = db
      .prepare(
        'SELECT * FROM mission_objective_progress WHERE instance_id = ? AND objective_id = ?',
      )
      .get(instanceRow.id, objective.id) as ObjectiveProgressRow | undefined;

    if (!objRow) {
      throw new MissionEngineError(
        'CHALLENGE_REJECTED',
        `Objective progress row missing for "${objective.id}".`,
      );
    }

    if (objRow.state === 'locked') {
      throw new MissionEngineError(
        'OBJECTIVE_LOCKED',
        `Objective "${objective.title}" is locked until its prerequisite objectives are satisfied.`,
      );
    }

    if (objRow.state === 'completed' || objRow.state === 'failed' || objRow.state === 'skipped') {
      throw new MissionEngineError(
        'CHALLENGE_REJECTED',
        `Objective "${objective.title}" is already in terminal state "${objRow.state}".`,
      );
    }

    const now = new Date().toISOString();
    const labDetail = this.safeGetLabDetail(instanceRow.lab_id);
    const isTrustedLabSubmission =
      input.submission.interactionType === 'lab-state-check' ||
      input.submission.interactionType === 'target-metadata-inspection';
    const isToolOperationSubmission =
      input.submission.interactionType === 'tool-operation-check';
    const isDefensiveStateSubmission =
      input.submission.interactionType === 'defensive-triage-check';

    let operationEvidence: Array<{
      runId: string;
      toolId: string;
      status: string;
      evidenceCount: number;
      discoveredHostsCount: number;
      observedServicesCount: number;
    }> = [];

    if (isToolOperationSubmission && instanceRow.lab_id) {
      const runRows = db
        .prepare(`
          SELECT r.id AS run_id, r.tool_id, r.status,
                 (SELECT COUNT(*) FROM operational_evidence e WHERE e.run_id = r.id) AS ev_cnt,
                 (SELECT COUNT(*) FROM discovered_hosts h WHERE h.lab_id = r.lab_id AND h.reachable = 1) AS h_cnt,
                 (SELECT COUNT(*) FROM observed_services s WHERE s.lab_id = r.lab_id AND s.state = 'open') AS s_cnt
            FROM operational_runs r
           WHERE r.lab_id = ?
           ORDER BY r.created_at DESC
           LIMIT 50
        `)
        .all(instanceRow.lab_id) as Array<{
        run_id: string;
        tool_id: string;
        status: string;
        ev_cnt: number;
        h_cnt: number;
        s_cnt: number;
      }>;
      operationEvidence = runRows.map((r) => ({
        runId: r.run_id,
        toolId: r.tool_id,
        status: r.status,
        evidenceCount: r.ev_cnt,
        discoveredHostsCount: r.h_cnt,
        observedServicesCount: r.s_cnt,
      }));
    }

    let defensiveState: DefensiveStateSnapshot | null = null;
    if (isDefensiveStateSubmission) {
      const labFilter = instanceRow.lab_id;
      const evRow = (
        labFilter
          ? db
              .prepare('SELECT COUNT(*) AS cnt FROM security_events WHERE lab_id = ?')
              .get(labFilter)
          : db.prepare('SELECT COUNT(*) AS cnt FROM security_events').get()
      ) as { cnt: number };

      const alertRows = (
        labFilter
          ? db
              .prepare('SELECT rule_id, status FROM defensive_alerts WHERE lab_id = ?')
              .all(labFilter)
          : db.prepare('SELECT rule_id, status FROM defensive_alerts').all()
      ) as Array<{ rule_id: string; status: string }>;

      const invRows = (
        labFilter
          ? db
              .prepare(
                `SELECT i.id, i.status,
                        (SELECT COUNT(*) FROM investigation_findings f WHERE f.investigation_id = i.id) AS f_cnt
                   FROM investigations i
                  WHERE i.lab_id = ?`,
              )
              .all(labFilter)
          : db
              .prepare(
                `SELECT i.id, i.status,
                        (SELECT COUNT(*) FROM investigation_findings f WHERE f.investigation_id = i.id) AS f_cnt
                   FROM investigations i`,
              )
              .all()
      ) as Array<{ id: string; status: string; f_cnt: number }>;

      const respRows = (
        labFilter
          ? db
              .prepare(
                `SELECT action FROM defensive_response_actions WHERE lab_id = ? AND status = 'completed'`,
              )
              .all(labFilter)
          : db
              .prepare(`SELECT action FROM defensive_response_actions WHERE status = 'completed'`)
              .all()
      ) as Array<{ action: string }>;

      defensiveState = {
        eventsCount: evRow.cnt,
        alerts: alertRows.map((a) => ({ ruleId: a.rule_id, status: a.status })),
        investigations: invRows.map((i) => ({
          id: i.id,
          status: i.status,
          findingCount: i.f_cnt,
        })),
        completedResponseActions: respRows.map((r) => r.action),
      };
    }

    const isForensicSubmission =
      input.submission.interactionType === 'forensic-case-check';
    const isEnvironmentSubmission =
      input.submission.interactionType === 'environment-topology-check';

    let forensicState: ForensicCaseSnapshot | null = null;
    if (isForensicSubmission) {
      const requestedCaseId =
        input.submission.interactionType === 'forensic-case-check'
          ? input.submission.caseId
          : undefined;
      const caseRows = (
        requestedCaseId
          ? db.prepare('SELECT id FROM forensic_cases WHERE id = ?').all(requestedCaseId)
          : instanceRow.lab_id
            ? db
                .prepare('SELECT id FROM forensic_cases WHERE lab_id = ?')
                .all(instanceRow.lab_id)
            : db.prepare('SELECT id FROM forensic_cases').all()
      ) as Array<{ id: string }>;

      const caseIds = caseRows.map((c) => c.id);
      if (caseIds.length > 0) {
        const placeholders = caseIds.map(() => '?').join(',');
        const evCnt = db
          .prepare(`SELECT COUNT(*) AS cnt FROM forensic_evidence WHERE case_id IN (${placeholders})`)
          .get(...caseIds) as { cnt: number };
        const verCnt = db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM forensic_evidence WHERE case_id IN (${placeholders}) AND integrity_status = 'verified'`,
          )
          .get(...caseIds) as { cnt: number };
        const iocCnt = db
          .prepare(`SELECT COUNT(*) AS cnt FROM forensic_ioc_matches WHERE case_id IN (${placeholders})`)
          .get(...caseIds) as { cnt: number };
        const findCnt = db
          .prepare(`SELECT COUNT(*) AS cnt FROM forensic_findings WHERE case_id IN (${placeholders})`)
          .get(...caseIds) as { cnt: number };
        const repCnt = db
          .prepare(`SELECT COUNT(*) AS cnt FROM forensic_reports WHERE case_id IN (${placeholders})`)
          .get(...caseIds) as { cnt: number };
        forensicState = {
          caseCount: caseIds.length,
          totalEvidenceCount: evCnt.cnt,
          verifiedIntegrityCount: verCnt.cnt,
          iocMatchCount: iocCnt.cnt,
          findingCount: findCnt.cnt,
          reportCount: repCnt.cnt,
        };
      } else {
        forensicState = {
          caseCount: 0,
          totalEvidenceCount: 0,
          verifiedIntegrityCount: 0,
          iocMatchCount: 0,
          findingCount: 0,
          reportCount: 0,
        };
      }
    }

    let environmentState: EnvironmentTopologySnapshot | null = null;
    if (isEnvironmentSubmission) {
      const requestedEnvId =
        input.submission.interactionType === 'environment-topology-check'
          ? input.submission.environmentId
          : undefined;
      const envRows = (
        requestedEnvId
          ? db
              .prepare('SELECT id, lab_id, verification_status FROM environments WHERE id = ?')
              .all(requestedEnvId)
          : instanceRow.lab_id
            ? db
                .prepare('SELECT id, lab_id, verification_status FROM environments WHERE lab_id = ?')
                .all(instanceRow.lab_id)
            : db.prepare('SELECT id, lab_id, verification_status FROM environments').all()
      ) as Array<{ id: string; lab_id: string; verification_status: string }>;

      if (envRows.length > 0) {
        const envIds = envRows.map((e) => e.id);
        const labIds = [...new Set(envRows.map((e) => e.lab_id))];
        const envPh = envIds.map(() => '?').join(',');
        const labPh = labIds.map(() => '?').join(',');
        const activeNets = db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM environment_networks WHERE environment_id IN (${envPh}) AND state = 'active'`,
          )
          .get(...envIds) as { cnt: number };
        const runningTargets = db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM targets WHERE lab_id IN (${labPh}) AND lifecycle_state = 'running'`,
          )
          .get(...labIds) as { cnt: number };
        environmentState = {
          environmentCount: envRows.length,
          verifiedTopologyCount: envRows.filter((e) => e.verification_status === 'verified').length,
          activeNetworkCount: activeNets.cnt,
          runningTargetCount: runningTargets.cnt,
        };
      } else {
        environmentState = {
          environmentCount: 0,
          verifiedTopologyCount: 0,
          activeNetworkCount: 0,
          runningTargetCount: 0,
        };
      }
    }

    // Evidence trust class is strictly assigned by the main process — NEVER from the renderer.
    const sourceTrustClass: EvidenceTrustClass = isDefensiveStateSubmission
      ? defensiveState && defensiveState.eventsCount > 0
        ? 'defensive-observation'
        : 'user-submission'
      : isForensicSubmission
        ? forensicState !== null
          ? 'defensive-observation'
          : 'user-submission'
        : isEnvironmentSubmission
          ? environmentState !== null
            ? 'trusted-lab-metadata'
            : 'user-submission'
          : isToolOperationSubmission
            ? operationEvidence.some((o) => o.evidenceCount > 0)
              ? 'tool-observation'
              : 'user-submission'
            : isTrustedLabSubmission
              ? labDetail
                ? 'trusted-lab-metadata'
                : 'user-submission'
              : def.environmentMode === 'fixture-only'
                ? 'controlled-fixture'
                : objective.validation.trustLevel === 'controlled-fixture'
                  ? 'controlled-fixture'
                  : 'user-submission';

    this.emitAudit({
      eventType: 'mission.challenge_submitted',
      actor,
      labId: instanceRow.lab_id,
      outcome: 'submitted',
      message: `Submitted "${input.submission.interactionType}" for objective "${objective.id}" on instance "${instanceRow.id}".`,
      metadata: {
        instanceId: instanceRow.id,
        objectiveId: objective.id,
        interactionType: input.submission.interactionType,
      },
    });

    const evalResult = evaluateObjectiveSubmission({
      objective,
      submission: input.submission,
      sourceTrustClass,
      labDetail,
      operationEvidence,
      defensiveState,
      forensicState,
      environmentState,
    });

    const newAttempts = objRow.attempts + 1;
    let nextObjState: ObjectiveState = 'in-progress';
    let scoreAwarded = 0;
    let objCompletedAt: string | null = null;
    let objFailureReason: string | null = null;

    if (evalResult.verdict === 'verified') {
      assertObjectiveTransition(objRow.state, 'completed');
      nextObjState = 'completed';
      scoreAwarded = objective.points;
      objCompletedAt = now;
    } else if (
      objective.validation.failureBehaviour === 'fail-after-max-attempts' &&
      objective.validation.maxAttempts &&
      newAttempts >= objective.validation.maxAttempts
    ) {
      assertObjectiveTransition(objRow.state, 'failed');
      nextObjState = 'failed';
      objFailureReason = `Exceeded maximum attempts (${objective.validation.maxAttempts}). ${evalResult.reason}`;
    } else {
      assertObjectiveTransition(objRow.state, 'in-progress');
      nextObjState = 'in-progress';
      objFailureReason = evalResult.reason;
    }

    const interactionId = generateSecureId('int');
    const validationId = generateSecureId('val');
    const evidenceIds: string[] = [];
    const unlockedIds: string[] = [];
    const tx = db.transaction((): { finalScoreBreakdown: ScoreBreakdown; nextMissionState: MissionInstanceState } => {
      let nextMissionState: MissionInstanceState = instanceRow.state;
      // Transition ready/recovery-required -> running on active submission.
      if (instanceRow.state === 'ready' || instanceRow.state === 'recovery-required') {
        assertMissionTransition(instanceRow.state, 'running');
        nextMissionState = 'running';
      }

      db.prepare(
        `INSERT INTO mission_interactions (
           id, instance_id, objective_id, interaction_type, payload_json,
           submitted_by, validation_status, submitted_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        interactionId,
        instanceRow.id,
        objective.id,
        input.submission.interactionType,
        JSON.stringify(input.submission),
        actor,
        evalResult.verdict,
        now,
      );

      // Build bounded SHA-256 evidence provenance item(s).
      const primaryEv = buildEvidenceRecord({
        instanceId: instanceRow.id,
        objectiveId: objective.id,
        evidenceType: isTrustedLabSubmission ? 'lab-inspection' : 'challenge-submission',
        source: isTrustedLabSubmission
          ? `range-manager:${instanceRow.lab_id ?? 'unlinked'}`
          : `user-submission:${interactionId}`,
        trustClass: isTrustedLabSubmission
          ? labDetail
            ? 'trusted-lab-metadata'
            : 'user-submission'
          : 'user-submission',
        validationStatus: evalResult.verdict,
        summary: redactString(
          isTrustedLabSubmission && labDetail
            ? `Lab "${labDetail.name}" inspected (${labDetail.lifecycleState}, network=${labDetail.network?.subnetCidr ?? 'none'}).`
            : `Submission recorded for objective "${objective.title}" (${evalResult.verdict}).`,
        ),
        payload:
          isTrustedLabSubmission && labDetail
            ? {
                labId: labDetail.id,
                lifecycleState: labDetail.lifecycleState,
                verificationStatus: labDetail.verificationStatus,
                subnetCidr: labDetail.network?.subnetCidr ?? null,
                isolationMode: labDetail.network?.isolationMode ?? null,
                allowInternet: labDetail.network?.allowInternet ?? null,
                targetHardening: labDetail.targets.map((t) => ({
                  id: t.id,
                  name: t.name,
                  capDropAll: t.hardening.capDropAll,
                  noNewPrivileges: t.hardening.noNewPrivileges,
                  readOnlyRootFs: t.hardening.readOnlyRootFs,
                })),
              }
            : {
                interactionId,
                objectiveId: objective.id,
                interactionType: input.submission.interactionType,
                inputDigest: evalResult.inputDigest,
              },
        createdAt: now,
      });
      this.insertEvidence(db, primaryEv);
      evidenceIds.push(primaryEv.id);

      const validationEv = buildEvidenceRecord({
        instanceId: instanceRow.id,
        objectiveId: objective.id,
        evidenceType: 'validation-result',
        source: `validator:${evalResult.validatorType}@${evalResult.validatorVersion}`,
        trustClass: 'validation-record',
        validationStatus: evalResult.verdict,
        summary: `${evalResult.verdict}: ${evalResult.reason}`,
        payload: {
          validationId,
          verdict: evalResult.verdict,
          validatorType: evalResult.validatorType,
          validatorVersion: evalResult.validatorVersion,
          trustLevel: evalResult.trustLevel,
          inputDigest: evalResult.inputDigest,
        },
        createdAt: now,
      });
      this.insertEvidence(db, validationEv);
      evidenceIds.push(validationEv.id);

      db.prepare(
        `INSERT INTO mission_validations (
           id, instance_id, objective_id, validator_type, validator_version,
           trust_level, verdict, score_awarded, reason, evidence_refs_json,
           input_digest, evaluated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        validationId,
        instanceRow.id,
        objective.id,
        evalResult.validatorType,
        evalResult.validatorVersion,
        evalResult.trustLevel,
        evalResult.verdict,
        scoreAwarded,
        evalResult.reason,
        JSON.stringify(evidenceIds),
        evalResult.inputDigest,
        now,
      );

      db.prepare(
        `UPDATE mission_objective_progress
         SET state = ?, attempts = ?, completed_at = ?, failure_reason = ?,
             last_validation_id = ?, updated_at = ?
         WHERE instance_id = ? AND objective_id = ?`,
      ).run(
        nextObjState,
        newAttempts,
        objCompletedAt,
        objFailureReason,
        validationId,
        now,
        instanceRow.id,
        objective.id,
      );

      // Recompute objective state map to unlock dependents and evaluate mission completion.
      const allObjRows = db
        .prepare('SELECT objective_id, state FROM mission_objective_progress WHERE instance_id = ?')
        .all(instanceRow.id) as Array<{ objective_id: string; state: ObjectiveState }>;
      const stateMap = new Map<string, ObjectiveState>();
      for (const r of allObjRows) {
        stateMap.set(r.objective_id, r.state);
      }

      const newlyUnlocked = computeNewlyUnlockedObjectives(def, stateMap);
      for (const unlockedId of newlyUnlocked) {
        db.prepare(
          `UPDATE mission_objective_progress
           SET state = 'available', updated_at = ?
           WHERE instance_id = ? AND objective_id = ?`,
        ).run(now, instanceRow.id, unlockedId);
        stateMap.set(unlockedId, 'available');
        unlockedIds.push(unlockedId);
      }

      // Deterministic score recalculation from persisted truth.
      const hintRows = db
        .prepare('SELECT score_penalty FROM mission_hint_usage WHERE instance_id = ?')
        .all(instanceRow.id) as Array<{ score_penalty: number }>;
      const verifiedEvRows = db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM mission_evidence
           WHERE instance_id = ? AND validation_status = 'verified'`,
        )
        .get(instanceRow.id) as { cnt: number };

      const primaryAllVerified = def.objectives
        .filter((o) => o.kind === 'primary')
        .every((o) => stateMap.get(o.id) === 'completed');

      const finalScoreBreakdown = calculateMissionScore({
        definition: def,
        objectiveStates: stateMap,
        revealedHintPenalties: hintRows.map((h) => h.score_penalty),
        hasAllVerifiedEvidence: primaryAllVerified && verifiedEvRows.cnt > 0,
        calculatedAt: now,
      });

      const labVerified =
        def.environmentMode === 'fixture-only' ||
        def.objectives.some(
          (o) =>
            o.validation.validatorType === 'lab-hardening-validator' &&
            stateMap.get(o.id) === 'completed',
        ) ||
        (labDetail?.lifecycleState === 'running' &&
          labDetail?.verificationStatus === 'verified' &&
          def.objectives.some(
            (o) =>
              (o.validation.validatorType === 'operation-evidence-validator' ||
                o.validation.validatorType === 'defensive-state-validator' ||
                o.validation.validatorType === 'forensic-case-validator' ||
                o.validation.validatorType === 'environment-topology-validator') &&
              stateMap.get(o.id) === 'completed',
          ));

      const completion = checkMissionCompletionCriteria(
        def,
        stateMap,
        finalScoreBreakdown.finalScore,
        labVerified,
      );

      let completedAt: string | null = null;
      let durationMs: number | null = null;
      let failureReason: string | null = null;

      if (completion.complete) {
        assertMissionTransition(nextMissionState, 'completed');
        nextMissionState = 'completed';
        completedAt = now;
        durationMs = Math.max(
          0,
          new Date(now).getTime() - new Date(instanceRow.started_at).getTime(),
        );
      } else if (completion.failedPrimary) {
        assertMissionTransition(nextMissionState, 'failed');
        nextMissionState = 'failed';
        completedAt = now;
        durationMs = Math.max(
          0,
          new Date(now).getTime() - new Date(instanceRow.started_at).getTime(),
        );
        failureReason = `Primary objective "${objective.title}" failed after max attempts.`;
      }

      db.prepare(
        `UPDATE mission_instances
         SET state = ?, updated_at = ?, completed_at = ?, duration_ms = ?,
             failure_reason = ?, score_json = ?,
             recovery_detail = CASE WHEN ? = 'running' THEN NULL ELSE recovery_detail END
         WHERE id = ?`,
      ).run(
        nextMissionState,
        now,
        completedAt,
        durationMs,
        failureReason,
        JSON.stringify(finalScoreBreakdown),
        nextMissionState,
        instanceRow.id,
      );
      return { finalScoreBreakdown, nextMissionState };
    });
    const { finalScoreBreakdown, nextMissionState } = tx();

    this.emitAudit({
      eventType: 'mission.validation_completed',
      actor: 'mission-engine',
      labId: instanceRow.lab_id,
      decision: evalResult.verdict === 'verified' ? 'allow' : 'deny',
      outcome: evalResult.verdict,
      message: `Validated objective "${objective.id}" (${evalResult.verdict}, +${scoreAwarded} pts).`,
      metadata: {
        instanceId: instanceRow.id,
        objectiveId: objective.id,
        validationId,
        verdict: evalResult.verdict,
        scoreAwarded,
      },
    });

    for (const evId of evidenceIds) {
      this.emitAudit({
        eventType: 'mission.evidence_recorded',
        actor: 'mission-engine',
        labId: instanceRow.lab_id,
        outcome: evalResult.verdict,
        message: `Recorded evidence "${evId}" for objective "${objective.id}".`,
        metadata: { instanceId: instanceRow.id, objectiveId: objective.id, evidenceId: evId },
      });
    }

    for (const unlockedId of unlockedIds) {
      this.emitAudit({
        eventType: 'mission.objective_unlocked',
        actor: 'mission-engine',
        labId: instanceRow.lab_id,
        outcome: 'available',
        message: `Unlocked objective "${unlockedId}" on instance "${instanceRow.id}".`,
        metadata: { instanceId: instanceRow.id, objectiveId: unlockedId },
      });
    }

    if (finalScoreBreakdown) {
      this.emitAudit({
        eventType: 'mission.score_calculated',
        actor: 'mission-engine',
        labId: instanceRow.lab_id,
        outcome: finalScoreBreakdown.passed ? 'passing' : 'below-passing',
        message: `Score recalculated for "${instanceRow.id}": ${finalScoreBreakdown.finalScore}/${finalScoreBreakdown.pointsAvailable}.`,
        metadata: {
          instanceId: instanceRow.id,
          finalScore: finalScoreBreakdown.finalScore,
          hintDeductions: finalScoreBreakdown.hintDeductions,
        },
      });
    }

    if (nextMissionState === 'completed') {
      if (def.campaignId && def.campaignStage) {
        this.recordCampaignProgressLink(db, {
          campaignId: def.campaignId,
          stageOrder: def.campaignStage,
          missionId: def.id,
          missionInstanceId: instanceRow.id,
          labId: instanceRow.lab_id,
        });
      }

      this.emitAudit({
        eventType: 'mission.completed',
        actor,
        labId: instanceRow.lab_id,
        decision: 'allow',
        outcome: 'completed',
        message: `Mission "${def.title}" completed (${instanceRow.id}).`,
        metadata: {
          instanceId: instanceRow.id,
          finalScore: finalScoreBreakdown?.finalScore ?? null,
        },
      });

      try {
        this.onMissionCompletedFn?.(def.id);
      } catch {
        this.logger?.warn('mission', 'achievement-sync-warning', 'Failed to synchronize mission achievements.');
      }
    } else if (nextMissionState === 'failed') {
      this.emitAudit({
        eventType: 'mission.failed',
        actor,
        labId: instanceRow.lab_id,
        decision: 'deny',
        outcome: 'failed',
        message: `Mission "${def.title}" failed (${instanceRow.id}).`,
        metadata: { instanceId: instanceRow.id },
      });
    }

    const updatedInstance = this.getInstanceDetail(instanceRow.id);
    const validationRecord = updatedInstance.validations.find((v) => v.id === validationId)!;

    return {
      validation: validationRecord,
      evidenceIds,
      instance: updatedInstance,
    };
  }

  /**
   * Reveals a contextual hint once per attempt, deducting its declared penalty
   * deterministically in future score breakdowns.
   */
  revealHint(
    input: { instanceId: string; hintId: string },
    actor = 'local-user',
  ): RevealHintOutcome {
    const instanceRow = this.requireInstanceRow(input.instanceId);
    const def = this.requireDefinitionForRow(instanceRow);
    const hint = def.hints.find((h) => h.id === input.hintId);
    if (!hint) {
      throw new MissionEngineError(
        'CHALLENGE_REJECTED',
        `Hint "${input.hintId}" does not exist on mission "${def.id}".`,
      );
    }

    const db = this.database.getConnection();
    const existing = db
      .prepare('SELECT * FROM mission_hint_usage WHERE instance_id = ? AND hint_id = ?')
      .get(instanceRow.id, hint.id) as HintUsageRow | undefined;

    const now = new Date().toISOString();

    if (!existing) {
      const hintUsageId = generateSecureId('hnt');
      const tx = db.transaction(() => {
        db.prepare(
          `INSERT INTO mission_hint_usage (
             id, instance_id, objective_id, hint_id, hint_level, score_penalty, revealed_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          hintUsageId,
          instanceRow.id,
          hint.objectiveId,
          hint.id,
          hint.level,
          hint.scorePenalty,
          now,
        );

        // Immediately recalculate persisted score if one exists or mission is active.
        const allObjRows = db
          .prepare('SELECT objective_id, state FROM mission_objective_progress WHERE instance_id = ?')
          .all(instanceRow.id) as Array<{ objective_id: string; state: ObjectiveState }>;
        const stateMap = new Map<string, ObjectiveState>();
        for (const r of allObjRows) stateMap.set(r.objective_id, r.state);
        const hintRows = db
          .prepare('SELECT score_penalty FROM mission_hint_usage WHERE instance_id = ?')
          .all(instanceRow.id) as Array<{ score_penalty: number }>;
        const updatedScore = calculateMissionScore({
          definition: def,
          objectiveStates: stateMap,
          revealedHintPenalties: hintRows.map((h) => h.score_penalty),
          hasAllVerifiedEvidence: false,
          calculatedAt: now,
        });
        db.prepare('UPDATE mission_instances SET score_json = ?, updated_at = ? WHERE id = ?').run(
          JSON.stringify(updatedScore),
          now,
          instanceRow.id,
        );
      });
      tx();

      this.emitAudit({
        eventType: 'mission.hint_revealed',
        actor,
        labId: instanceRow.lab_id,
        outcome: 'revealed',
        message: `Revealed hint "${hint.id}" (penalty ${hint.scorePenalty}) on instance "${instanceRow.id}".`,
        metadata: { instanceId: instanceRow.id, hintId: hint.id, scorePenalty: hint.scorePenalty },
      });
    }

    const updated = this.getInstanceDetail(instanceRow.id);
    let revealedHint: MissionPublicHint | null = null;
    for (const obj of updated.objectives) {
      const found = obj.hints.find((h) => h.id === hint.id);
      if (found) {
        revealedHint = found;
        break;
      }
    }

    return {
      hint: revealedHint ?? {
        id: hint.id,
        objectiveId: hint.objectiveId,
        level: hint.level,
        title: hint.title,
        scorePenalty: hint.scorePenalty,
        revealed: true,
        content: hint.content,
        revealedAt: existing?.revealed_at ?? now,
      },
      instance: updated,
    };
  }

  /**
   * Explicitly skips a non-primary objective marked `allowSkip: true`.
   */
  skipObjective(
    input: { instanceId: string; objectiveId: string },
    actor = 'local-user',
  ): MissionInstanceDetail {
    const instanceRow = this.requireInstanceRow(input.instanceId);
    const def = this.requireDefinitionForRow(instanceRow);
    const obj = def.objectives.find((o) => o.id === input.objectiveId);
    if (!obj) {
      throw new MissionEngineError('CHALLENGE_REJECTED', `Objective "${input.objectiveId}" not found.`);
    }
    if (obj.kind === 'primary' || !obj.allowSkip) {
      throw new MissionEngineError(
        'CHALLENGE_REJECTED',
        `Objective "${obj.title}" cannot be skipped.`,
      );
    }

    const db = this.database.getConnection();
    const objRow = db
      .prepare('SELECT * FROM mission_objective_progress WHERE instance_id = ? AND objective_id = ?')
      .get(instanceRow.id, obj.id) as ObjectiveProgressRow | undefined;
    if (!objRow || objRow.state === 'locked') {
      throw new MissionEngineError('OBJECTIVE_LOCKED', `Objective "${obj.title}" is locked.`);
    }
    if (objRow.state === 'completed' || objRow.state === 'failed' || objRow.state === 'skipped') {
      return this.getInstanceDetail(instanceRow.id);
    }

    assertObjectiveTransition(objRow.state, 'skipped');
    const now = new Date().toISOString();

    const tx = db.transaction(() => {
      db.prepare(
        `UPDATE mission_objective_progress
         SET state = 'skipped', updated_at = ?
         WHERE instance_id = ? AND objective_id = ?`,
      ).run(now, instanceRow.id, obj.id);

      const allObjRows = db
        .prepare('SELECT objective_id, state FROM mission_objective_progress WHERE instance_id = ?')
        .all(instanceRow.id) as Array<{ objective_id: string; state: ObjectiveState }>;
      const stateMap = new Map<string, ObjectiveState>();
      for (const r of allObjRows) stateMap.set(r.objective_id, r.state);

      for (const unlockedId of computeNewlyUnlockedObjectives(def, stateMap)) {
        db.prepare(
          `UPDATE mission_objective_progress
           SET state = 'available', updated_at = ?
           WHERE instance_id = ? AND objective_id = ?`,
        ).run(now, instanceRow.id, unlockedId);
      }

      db.prepare('UPDATE mission_instances SET updated_at = ? WHERE id = ?').run(now, instanceRow.id);
    });
    tx();

    this.emitAudit({
      eventType: 'mission.objective_unlocked',
      actor,
      labId: instanceRow.lab_id,
      outcome: 'skipped',
      message: `Skipped optional/secondary objective "${obj.id}" on instance "${instanceRow.id}".`,
      metadata: { instanceId: instanceRow.id, objectiveId: obj.id },
    });

    return this.getInstanceDetail(instanceRow.id);
  }

  pauseMission(instanceId: string): MissionInstanceDetail {
    const row = this.requireInstanceRow(instanceId);
    assertMissionTransition(row.state, 'paused');
    const now = new Date().toISOString();
    this.database
      .getConnection()
      .prepare("UPDATE mission_instances SET state = 'paused', updated_at = ? WHERE id = ?")
      .run(now, row.id);
    return this.getInstanceDetail(row.id);
  }

  resumeMission(instanceId: string): MissionInstanceDetail {
    const row = this.requireInstanceRow(instanceId);
    assertMissionTransition(row.state, 'running');
    const now = new Date().toISOString();
    this.database
      .getConnection()
      .prepare(
        "UPDATE mission_instances SET state = 'running', recovery_detail = NULL, updated_at = ? WHERE id = ?",
      )
      .run(now, row.id);
    return this.getInstanceDetail(row.id);
  }

  cancelMission(instanceId: string, reason?: string, actor = 'local-user'): MissionInstanceDetail {
    const row = this.requireInstanceRow(instanceId);
    assertMissionTransition(row.state, 'cancelled');
    const now = new Date().toISOString();
    const safeReason = redactString(reason?.trim() || 'Cancelled by user.').slice(0, 300);
    const durationMs = Math.max(0, new Date(now).getTime() - new Date(row.started_at).getTime());

    this.database
      .getConnection()
      .prepare(
        `UPDATE mission_instances
         SET state = 'cancelled', completed_at = ?, duration_ms = ?, failure_reason = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(now, durationMs, safeReason, now, row.id);

    this.emitAudit({
      eventType: 'mission.cancelled',
      actor,
      labId: row.lab_id,
      decision: 'info',
      outcome: 'cancelled',
      message: `Cancelled mission instance "${row.id}": ${safeReason}`,
      metadata: { instanceId: row.id },
    });

    return this.getInstanceDetail(row.id);
  }

  /**
   * Safely resets a mission attempt by closing the current attempt (if still active)
   * without deleting or overwriting ANY historical records, then optionally starting
   * a fresh attempt. For linked labs, verifies ownership via RangeManagerService and
   * NEVER deletes unrelated Docker resources or triggers unapproved removals.
   */
  resetMission(
    instanceId: string,
    actor = 'local-user',
  ): MissionInstanceDetail {
    const row = this.requireInstanceRow(instanceId);
    const def = this.requireDefinitionForRow(row);
    const db = this.database.getConnection();
    const now = new Date().toISOString();

    let labOwnershipNote = 'No managed lab linked.';
    if (row.lab_id) {
      const labDetail = this.safeGetLabDetail(row.lab_id);
      if (!labDetail) {
        labOwnershipNote = `Linked lab "${row.lab_id}" was missing; no external cleanup attempted.`;
      } else {
        const allResourcesOwned = labDetail.resources.every((r) => r.ownershipVerified);
        if (!allResourcesOwned) {
          throw new MissionEngineError(
            'UNSAFE_CONFIGURATION',
            `Cannot reset mission lab "${row.lab_id}": one or more managed resources lack verified KYJI ownership labels.`,
          );
        }
        labOwnershipNote = `Verified ownership on lab "${labDetail.name}" (${labDetail.resources.length} tracked resource(s)); remove/re-provision via Lab Manager approval flow if desired.`;
      }
    }

    // Preserve completed/failed/cancelled history rows untouched!
    if (ACTIVE_INSTANCE_STATES.includes(row.state)) {
      db.prepare(
        `UPDATE mission_instances
         SET state = 'cancelled', completed_at = ?, failure_reason = 'Superseded by user mission reset.',
             recovery_detail = NULL, updated_at = ?
         WHERE id = ?`,
      ).run(now, now, row.id);
    }

    this.emitAudit({
      eventType: 'mission.reset',
      actor,
      labId: row.lab_id,
      decision: 'allow',
      outcome: 'reset',
      message: `Reset mission "${def.title}" from instance "${row.id}" preserving history. ${labOwnershipNote}`,
      metadata: {
        previousInstanceId: row.id,
        previousState: row.state,
        historyPreserved: true,
      },
    });

    // If docker-lab and Docker is currently unavailable, return the preserved/cancelled instance
    // honestly rather than failing with an unhelpful crash.
    if (def.environmentMode === 'docker-lab' && this.getCurrentDockerAvailability() !== 'available') {
      return this.getInstanceDetail(row.id);
    }

    return this.startMission({ missionId: def.id }, actor);
  }

  listHistory(query?: { missionId?: string; limit?: number }): MissionInstanceSummary[] {
    const db = this.database.getConnection();
    const limit = Math.min(Math.max(query?.limit ?? 50, 1), 100);
    const rows = query?.missionId
      ? (db
          .prepare(
            `SELECT * FROM mission_instances
             WHERE mission_id = ?
             ORDER BY started_at DESC
             LIMIT ?`,
          )
          .all(query.missionId, limit) as MissionInstanceRow[])
      : (db
          .prepare(
            `SELECT * FROM mission_instances
             ORDER BY started_at DESC
             LIMIT ?`,
          )
          .all(limit) as MissionInstanceRow[]);

    return rows.map((r) => this.mapInstanceSummary(r));
  }

  getInstanceDetail(instanceId: string): MissionInstanceDetail {
    const row = this.requireInstanceRow(instanceId);
    const def = this.requireDefinitionForRow(row);
    const summary = this.mapInstanceSummary(row);
    const db = this.database.getConnection();

    const objRows = db
      .prepare('SELECT * FROM mission_objective_progress WHERE instance_id = ?')
      .all(row.id) as ObjectiveProgressRow[];
    const objRowMap = new Map(objRows.map((o) => [o.objective_id, o]));

    const hintRows = db
      .prepare('SELECT * FROM mission_hint_usage WHERE instance_id = ?')
      .all(row.id) as HintUsageRow[];
    const revealedHintMap = new Map(hintRows.map((h) => [h.hint_id, h]));

    const valRows = db
      .prepare(
        'SELECT * FROM mission_validations WHERE instance_id = ? ORDER BY evaluated_at DESC',
      )
      .all(row.id) as ValidationRow[];
    const validations: ValidationRecord[] = valRows.map((v) => ({
      id: v.id,
      instanceId: v.instance_id,
      objectiveId: v.objective_id,
      validatorType: v.validator_type,
      validatorVersion: v.validator_version,
      trustLevel: v.trust_level,
      verdict: v.verdict,
      scoreAwarded: v.score_awarded,
      reason: v.reason,
      evidenceRefs: JSON.parse(v.evidence_refs_json) as string[],
      inputDigest: v.input_digest,
      evaluatedAt: v.evaluated_at,
    }));
    const valMap = new Map(validations.map((v) => [v.id, v]));

    const evRows = db
      .prepare('SELECT * FROM mission_evidence WHERE instance_id = ? ORDER BY created_at DESC')
      .all(row.id) as EvidenceRow[];
    const evidence: EvidenceItem[] = evRows.map((e) => ({
      id: e.id,
      instanceId: e.instance_id,
      objectiveId: e.objective_id,
      evidenceType: e.evidence_type,
      source: e.source,
      trustClass: e.trust_class,
      validationStatus: e.validation_status,
      contentHash: e.content_hash,
      summary: e.summary,
      createdAt: e.created_at,
    }));

    const objectives: ObjectiveProgressView[] = [...def.objectives]
      .sort((a, b) => a.order - b.order)
      .map((objDef) => {
        const pr = objRowMap.get(objDef.id);
        const objHints: MissionPublicHint[] = def.hints
          .filter((h) => h.objectiveId === objDef.id)
          .sort((a, b) => a.level - b.level)
          .map((h) => {
            const usage = revealedHintMap.get(h.id);
            return {
              id: h.id,
              objectiveId: h.objectiveId,
              level: h.level,
              title: h.title,
              scorePenalty: h.scorePenalty,
              revealed: Boolean(usage),
              content: usage ? h.content : null,
              revealedAt: usage?.revealed_at ?? null,
            };
          });

        return {
          objectiveId: objDef.id,
          title: objDef.title,
          description: objDef.description,
          kind: objDef.kind,
          order: objDef.order,
          dependsOn: [...objDef.dependsOn],
          points: objDef.points,
          allowSkip: objDef.allowSkip,
          state: pr?.state ?? 'locked',
          attempts: pr?.attempts ?? 0,
          maxAttempts: objDef.validation.maxAttempts ?? null,
          completedAt: pr?.completed_at ?? null,
          failureReason: pr?.failure_reason ?? null,
          interaction: objDef.interaction,
          lastValidation: pr?.last_validation_id ? (valMap.get(pr.last_validation_id) ?? null) : null,
          hints: objHints,
        };
      });

    const labDetail = this.safeGetLabDetail(row.lab_id);
    const labStatusSummary = labDetail
      ? {
          labId: labDetail.id,
          lifecycleState: labDetail.lifecycleState,
          providerState: labDetail.providerState,
          verificationStatus: labDetail.verificationStatus,
          subnetCidr: labDetail.network?.subnetCidr ?? null,
          openIssueCount: labDetail.openIssueCount,
        }
      : null;

    return {
      ...summary,
      scenarioNarrative: def.scenarioNarrative,
      learningObjectives: [...def.learningObjectives],
      requiredLab: def.requiredLab,
      labStatusSummary,
      objectives,
      evidence,
      validations,
    };
  }

  private mapInstanceSummary(row: MissionInstanceRow): MissionInstanceSummary {
    const def = this.catalogue.getDefinition(row.mission_id);
    const db = this.database.getConnection();

    const completedRow = db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM mission_objective_progress WHERE instance_id = ? AND state = 'completed'",
      )
      .get(row.id) as { cnt: number };
    const hintRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM mission_hint_usage WHERE instance_id = ?')
      .get(row.id) as { cnt: number };

    let score: ScoreBreakdown | null = null;
    if (row.score_json) {
      try {
        score = JSON.parse(row.score_json) as ScoreBreakdown;
      } catch {
        score = null;
      }
    }

    return {
      id: row.id,
      missionId: row.mission_id,
      missionVersion: row.mission_version,
      missionTitle: def?.title ?? row.mission_id,
      category: def?.category ?? 'security-fundamentals',
      difficulty: def?.difficulty ?? 'introductory',
      environmentMode: def?.environmentMode ?? 'fixture-only',
      state: row.state,
      labId: row.lab_id,
      owner: row.owner,
      startedAt: row.started_at,
      updatedAt: row.updated_at,
      completedAt: row.completed_at,
      durationMs: row.duration_ms,
      failureReason: row.failure_reason,
      recoveryDetail: row.recovery_detail,
      score,
      completedObjectives: completedRow.cnt,
      totalObjectives: def?.objectives.length ?? 1,
      hintsUsed: hintRow.cnt,
    };
  }

  private recordCampaignProgressLink(
    db: ReturnType<DatabaseService['getConnection']>,
    input: {
      campaignId: string;
      stageOrder: number;
      missionId: string;
      missionInstanceId: string;
      labId: string | null;
    },
  ): void {
    const existing = db
      .prepare('SELECT id FROM campaign_progress_links WHERE mission_instance_id = ?')
      .get(input.missionInstanceId) as { id: string } | undefined;
    if (existing) return;

    const linkedCase = input.labId
      ? (db
          .prepare('SELECT id FROM forensic_cases WHERE lab_id = ? ORDER BY updated_at DESC LIMIT 1')
          .get(input.labId) as { id: string } | undefined)
      : undefined;
    const linkedInv = input.labId
      ? (db
          .prepare('SELECT id FROM investigations WHERE lab_id = ? ORDER BY updated_at DESC LIMIT 1')
          .get(input.labId) as { id: string } | undefined)
      : undefined;

    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO campaign_progress_links (
         id, campaign_id, stage_order, mission_id, mission_instance_id,
         linked_lab_id, linked_case_id, linked_investigation_id,
         evidence_source_mode, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      generateSecureId('cpl'),
      input.campaignId,
      input.stageOrder,
      input.missionId,
      input.missionInstanceId,
      input.labId,
      linkedCase?.id ?? null,
      linkedInv?.id ?? null,
      input.labId ? 'real-persisted-lab' : 'controlled-dataset',
      now,
    );
  }

  /**
   * Lists connected multi-stage Adversary -> Defender campaigns with real
   * persisted SQLite evidence provenance vs. standalone controlled datasets.
   */
  listCampaigns(): CampaignSummary[] {
    const db = this.database.getConnection();
    const byCampaign = new Map<string, MissionDefinition[]>();
    for (const def of this.catalogue.getAllDefinitions()) {
      if (def.retired || !def.campaignId) continue;
      const list = byCampaign.get(def.campaignId) ?? [];
      list.push(def);
      byCampaign.set(def.campaignId, list);
    }

    const campaigns: CampaignSummary[] = [];
    for (const [campaignId, defs] of byCampaign.entries()) {
      defs.sort((a, b) => (a.campaignStage ?? 1) - (b.campaignStage ?? 1));
      const meta = CAMPAIGN_METADATA[campaignId] ?? {
        codename: campaignId,
        organisation: defs[0]?.organisationName ?? 'Enterprise Target',
        summary: defs[0]?.shortDescription ?? 'Connected Adversary–Defender campaign.',
        recommendedTemplateId: defs[0]?.environmentTemplateId ?? null,
      };

      const labIds = new Set<string>();
      const stages: CampaignStageSummary[] = defs.map((def) => {
        const rows = db
          .prepare(
            `SELECT id, state, lab_id, score_json
             FROM mission_instances
             WHERE mission_id = ?
             ORDER BY started_at DESC`,
          )
          .all(def.id) as Array<{
          id: string;
          state: MissionInstanceState;
          lab_id: string | null;
          score_json: string | null;
        }>;

        const completedRows = rows.filter((r) => r.state === 'completed');
        let bestScore: number | null = null;
        for (const r of completedRows) {
          if (r.score_json) {
            try {
              const s = JSON.parse(r.score_json) as ScoreBreakdown;
              if (bestScore === null || s.finalScore > bestScore) {
                bestScore = s.finalScore;
              }
            } catch {
              // ignore
            }
          }
        }

        const latest = rows[0] ?? null;
        const linkRow = latest
          ? (db
              .prepare(
                'SELECT linked_lab_id, linked_case_id, linked_investigation_id, evidence_source_mode FROM campaign_progress_links WHERE mission_instance_id = ?',
              )
              .get(latest.id) as
              | {
                  linked_lab_id: string | null;
                  linked_case_id: string | null;
                  linked_investigation_id: string | null;
                  evidence_source_mode: 'real-persisted-lab' | 'controlled-dataset';
                }
              | undefined)
          : undefined;

        const linkedLabId = linkRow?.linked_lab_id ?? latest?.lab_id ?? null;
        if (linkedLabId) {
          labIds.add(linkedLabId);
        }

        return {
          stageOrder: def.campaignStage ?? 1,
          missionId: def.id,
          missionTitle: def.title,
          perspective: def.perspective ?? 'adversary',
          difficulty: def.difficulty,
          environmentMode: def.environmentMode,
          completed: completedRows.length > 0,
          bestScore,
          latestInstanceId: latest?.id ?? null,
          linkedLabId,
          linkedCaseId: linkRow?.linked_case_id ?? null,
          linkedInvestigationId: linkRow?.linked_investigation_id ?? null,
          evidenceSourceMode:
            linkRow?.evidence_source_mode ??
            (linkedLabId ? 'real-persisted-lab' : 'controlled-dataset'),
        };
      });

      let persistedEventCount = 0;
      if (labIds.size > 0) {
        const ids = [...labIds];
        const ph = ids.map(() => '?').join(',');
        const cntRow = db
          .prepare(`SELECT COUNT(*) AS cnt FROM security_events WHERE lab_id IN (${ph})`)
          .get(...ids) as { cnt: number };
        persistedEventCount = cntRow.cnt;
      }

      campaigns.push({
        id: campaignId,
        codename: meta.codename,
        organisation: meta.organisation,
        summary: meta.summary,
        recommendedTemplateId: meta.recommendedTemplateId,
        stages,
        completedStages: stages.filter((s) => s.completed).length,
        totalStages: stages.length,
        realPersistedEvidenceAvailable: labIds.size > 0,
        persistedEventCount,
      });
    }

    return campaigns;
  }

  private insertEvidence(
    db: ReturnType<DatabaseService['getConnection']>,
    ev: ReturnType<typeof buildEvidenceRecord>,
  ): void {
    db.prepare(
      `INSERT INTO mission_evidence (
         id, instance_id, objective_id, evidence_type, source, trust_class,
         validation_status, content_hash, summary, payload_json, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      ev.id,
      ev.instanceId,
      ev.objectiveId,
      ev.evidenceType,
      ev.source,
      ev.trustClass,
      ev.validationStatus,
      ev.contentHash,
      ev.summary,
      ev.payloadJson,
      ev.createdAt,
    );
  }
}
