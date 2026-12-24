import type {
  CollectTelemetryInput,
  CollectionRunSummary,
  DefensiveSourceType,
  LoadFixturePackInput,
  SecurityEvent,
} from '@shared/contracts/defensive';
import {
  CollectTelemetryInputSchema,
  LoadFixturePackInputSchema,
} from '@shared/contracts/defensive';
import type { AdapterExecutionContext, AdapterExecutionResult } from '../execution/adapter';
import type { SecurityAuditService } from '../execution/audit.service';
import type { ExecutionBroker } from '../execution/broker.service';
import { generateSecureId, sha256Hex } from '../execution/canonical';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import type { PlatformExecutionAdapter } from '../operations/platform-execution-adapter';
import { verifyContainerIsolatedAttachment, verifyOwnershipLabels } from '../range/policy';
import type { LabProvider } from '../range/provider';
import { redactSecretsText, redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import { DefensiveError } from './errors';
import { normalizeRawTelemetryLine } from './event-normalizer';
import type { SecurityEventStore } from './event-store.service';
import {
  CONTROLLED_FIXTURE_PACKS,
  type ControlledFixturePack,
} from './fixture-packs';
import type { DefensiveSourceRegistryService } from './source-registry.service';

export type FixturePackSummary = Pick<
  ControlledFixturePack,
  'packId' | 'title' | 'description' | 'disclaimer'
> & { readonly lineCount: number };

interface CollectionRunRow {
  id: string;
  job_id: string | null;
  lab_id: string | null;
  target_id: string | null;
  source_type: DefensiveSourceType;
  status: CollectionRunSummary['status'];
  execution_truth: CollectionRunSummary['executionTruth'];
  raw_count: number;
  normalized_count: number;
  deduplicated_count: number;
  redacted_count: number;
  truncated: number;
  failure_reason: string | null;
  started_at: string;
  completed_at: string | null;
}

function mapCollectionRunRow(row: CollectionRunRow): CollectionRunSummary {
  return {
    id: row.id,
    jobId: row.job_id,
    labId: row.lab_id,
    targetId: row.target_id,
    sourceType: row.source_type,
    status: row.status,
    executionTruth: row.execution_truth,
    rawCount: row.raw_count,
    normalizedCount: row.normalized_count,
    deduplicatedCount: row.deduplicated_count,
    redactedCount: row.redacted_count,
    truncated: row.truncated === 1,
    failureReason: row.failure_reason,
    startedAt: row.started_at,
    completedAt: row.completed_at,
  };
}

export interface DefensiveCollectionDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly broker: ExecutionBroker;
  readonly audit: SecurityAuditService;
  readonly provider: LabProvider;
  readonly sourceRegistry: DefensiveSourceRegistryService;
  readonly eventStore: SecurityEventStore;
  readonly adapter: PlatformExecutionAdapter;
  readonly collectionCooldownMs?: number;
}

/**
 * Controlled telemetry ingestion service for Phase 6.
 *
 * Security invariants:
 * - Live container log/state collection routes strictly through `ExecutionBroker`
 *   -> `PlatformExecutionAdapter` -> `LabProvider.runScopedOperation()` on verified
 *   owned containers attached strictly to isolated internal networks.
 * - Zero host OS log reading or shell fallback (Windows Event Log fails closed).
 * - Controlled fixtures are explicitly labeled `controlled-fixture` and
 *   `executionTruth: 'simulated'`, never masquerading as live telemetry.
 * - All collected lines are redacted before storage/hashing and deduplicated.
 */
export class DefensiveCollectionService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly broker: ExecutionBroker;
  private readonly audit: SecurityAuditService;
  private readonly provider: LabProvider;
  private readonly sourceRegistry: DefensiveSourceRegistryService;
  private readonly eventStore: SecurityEventStore;
  private readonly collectionCooldownMs: number;
  private readonly lastCollectionAtByKey = new Map<string, number>();
  private readonly jobStdoutBuffer = new Map<string, string>();

  constructor(deps: DefensiveCollectionDependencies) {
    this.database = deps.database;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.broker = deps.broker;
    this.audit = deps.audit;
    this.provider = deps.provider;
    this.sourceRegistry = deps.sourceRegistry;
    this.eventStore = deps.eventStore;
    this.collectionCooldownMs = deps.collectionCooldownMs ?? 1000;

    deps.adapter.bindDefensiveCollectionHandler(
      (ctx) => this.executeCollectionFromBroker(ctx),
      async () => ({
        verified: true,
        detail: 'Read-only container telemetry query retains no persistent host state.',
      }),
    );
  }

  listFixturePacks(): FixturePackSummary[] {
    return Object.values(CONTROLLED_FIXTURE_PACKS).map((pack) => ({
      packId: pack.packId,
      title: pack.title,
      description: pack.description,
      disclaimer: pack.disclaimer,
      lineCount: pack.lines.length,
    }));
  }

  listCollectionRuns(labId?: string, limit = 30): CollectionRunSummary[] {
    const db = this.database.getConnection();
    const clampedLimit = Math.min(Math.max(limit, 1), 100);
    const rows = labId
      ? (db
          .prepare(
            'SELECT * FROM defensive_collection_runs WHERE lab_id = ? ORDER BY started_at DESC LIMIT ?',
          )
          .all(labId, clampedLimit) as CollectionRunRow[])
      : (db
          .prepare('SELECT * FROM defensive_collection_runs ORDER BY started_at DESC LIMIT ?')
          .all(clampedLimit) as CollectionRunRow[]);
    return rows.map(mapCollectionRunRow);
  }

  private insertCollectionRun(run: CollectionRunSummary): CollectionRunSummary {
    const db = this.database.getConnection();
    db.prepare(`
      INSERT INTO defensive_collection_runs (
        id, job_id, lab_id, target_id, source_type, status, execution_truth,
        raw_count, normalized_count, deduplicated_count, redacted_count,
        truncated, failure_reason, started_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      run.id,
      run.jobId,
      run.labId,
      run.targetId,
      run.sourceType,
      run.status,
      run.executionTruth,
      run.rawCount,
      run.normalizedCount,
      run.deduplicatedCount,
      run.redactedCount,
      run.truncated ? 1 : 0,
      run.failureReason ? redactString(run.failureReason).slice(0, 500) : null,
      run.startedAt,
      run.completedAt,
    );
    return run;
  }

  private persistRunWithEvents(
    run: Omit<CollectionRunSummary, 'normalizedCount' | 'deduplicatedCount' | 'completedAt'>,
    events: readonly SecurityEvent[],
  ): {
    summary: CollectionRunSummary;
    persisted: { insertedCount: number; deduplicatedCount: number; prunedCount: number };
  } {
    const db = this.database.getConnection();
    let result!: {
      summary: CollectionRunSummary;
      persisted: { insertedCount: number; deduplicatedCount: number; prunedCount: number };
    };

    const runTx = db.transaction(() => {
      // Insert the parent collection run before persisting child security_events
      // so the FOREIGN KEY (collection_run_id) REFERENCES defensive_collection_runs(id) holds.
      this.insertCollectionRun({
        ...run,
        status: 'partial',
        normalizedCount: 0,
        deduplicatedCount: 0,
        completedAt: null,
      });

      const persisted = this.eventStore.persistBatch(events);
      const completedAt = new Date().toISOString();

      db.prepare(`
        UPDATE defensive_collection_runs
        SET status = ?, normalized_count = ?, deduplicated_count = ?, completed_at = ?
        WHERE id = ?
      `).run(
        run.status,
        persisted.insertedCount,
        persisted.deduplicatedCount,
        completedAt,
        run.id,
      );

      result = {
        persisted,
        summary: {
          ...run,
          normalizedCount: persisted.insertedCount,
          deduplicatedCount: persisted.deduplicatedCount,
          completedAt,
        },
      };
    });

    runTx();
    return result;
  }

  async collectFromTarget(rawInput: CollectTelemetryInput): Promise<CollectionRunSummary> {
    const input = CollectTelemetryInputSchema.parse(rawInput);
    const spec = this.sourceRegistry.getSpec(input.sourceType);
    if (!spec) {
      throw new DefensiveError(
        'DEFENSIVE_SOURCE_UNAVAILABLE',
        `Unknown defensive telemetry source "${input.sourceType}".`,
      );
    }

    if (spec.definition.scopeKind === 'kyji-local-sqlite') {
      return this.collectKyjiTelemetry({ labId: input.labId });
    }

    const runId = generateSecureId('dcol');
    const startedAt = new Date().toISOString();

    if (spec.definition.scopeKind === 'unsupported-os' || !spec.definition.supportedInPhase6) {
      const reason =
        'Windows Event Log collection is unsupported in Phase 6 (reserved for future isolated Windows VMs; host OS logs are never read).';
      this.insertCollectionRun({
        id: runId,
        jobId: null,
        labId: input.labId,
        targetId: input.targetId,
        sourceType: input.sourceType,
        status: 'unsupported',
        executionTruth: 'not-executed',
        rawCount: 0,
        normalizedCount: 0,
        deduplicatedCount: 0,
        redactedCount: 0,
        truncated: false,
        failureReason: reason,
        startedAt,
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'defensive.collection_failed',
        actor: 'local-user',
        labId: input.labId,
        targetId: input.targetId,
        operation: 'defensive-query',
        decision: 'deny',
        outcome: 'unsupported',
        errorCode: 'DEFENSIVE_SOURCE_UNAVAILABLE',
        message: reason,
      });
      throw new DefensiveError('DEFENSIVE_SOURCE_UNAVAILABLE', reason);
    }

    const lab = this.identity.getLab(input.labId);
    if (!lab) {
      throw new DefensiveError('LAB_NOT_FOUND', `Lab "${input.labId}" was not found.`);
    }
    const target = this.identity.getTarget(input.targetId);
    if (!target || target.labId !== lab.id) {
      throw new DefensiveError(
        'TARGET_NOT_FOUND',
        `Target "${input.targetId}" does not belong to lab "${lab.id}".`,
      );
    }

    if (this.collectionCooldownMs > 0) {
      const cooldownKey = `${lab.id}:${target.id}:${input.sourceType}`;
      const lastMs = this.lastCollectionAtByKey.get(cooldownKey) ?? 0;
      const nowMs = Date.now();
      if (nowMs - lastMs < this.collectionCooldownMs) {
        throw new DefensiveError(
          'RESOURCE_LIMIT_EXCEEDED',
          `Rate limit active for "${input.sourceType}" on target "${target.name}". Wait briefly before re-collecting.`,
        );
      }
      this.lastCollectionAtByKey.set(cooldownKey, nowMs);
    }

    if (lab.lifecycleState !== 'running' || target.lifecycleState !== 'ready' || !target.providerRef) {
      const reason = `Live collection requires running lab "${lab.name}" and ready target "${target.name}".`;
      this.insertCollectionRun({
        id: runId,
        jobId: null,
        labId: lab.id,
        targetId: target.id,
        sourceType: input.sourceType,
        status: 'unavailable',
        executionTruth: 'not-executed',
        rawCount: 0,
        normalizedCount: 0,
        deduplicatedCount: 0,
        redactedCount: 0,
        truncated: false,
        failureReason: reason,
        startedAt,
        completedAt: new Date().toISOString(),
      });
      throw new DefensiveError('DEFENSIVE_SOURCE_UNAVAILABLE', reason);
    }

    const maxLines = input.maxLines ?? 100;
    this.audit.record({
      eventType: 'defensive.collection_requested',
      actor: 'local-user',
      labId: lab.id,
      targetId: target.id,
      operation: 'defensive-query',
      decision: 'info',
      outcome: 'requested',
      message: `Requested brokered telemetry collection for "${input.sourceType}" on "${target.name}".`,
    });

    const submitted = await this.broker.submitJob({
      labId: lab.id,
      targetId: target.id,
      operation: 'defensive-query',
      parameters: {
        defensiveAction: 'collect-telemetry',
        sourceType: input.sourceType,
        maxLines,
      },
      initiatedBy: 'user',
      expectedEffect: `Collect up to ${maxLines} bounded lines from "${input.sourceType}" on target "${target.name}".`,
      riskLevel: 'low',
      reversible: 'yes',
      resourcePolicy: {
        timeoutMs: 10_000,
        maxOutputBytes: 64 * 1024,
        maxEvents: maxLines + 20,
      },
      requiresApproval: false,
    });

    const execResult = await this.broker.executeReadOnlyDefensiveQuery(submitted.job.id);
    const stdout = this.jobStdoutBuffer.get(submitted.job.id) ?? execResult.output ?? '';
    this.jobStdoutBuffer.delete(submitted.job.id);

    const lines = stdout
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter((l) => l.trim().length > 0);

    const missingMarker = lines.find((l) => l.startsWith('KYJI_SOURCE_MISSING|'));
    if (missingMarker) {
      const missingPath = missingMarker.slice('KYJI_SOURCE_MISSING|'.length).trim() || input.sourceType;
      const reason = `Telemetry source "${missingPath}" was not present or readable inside target "${target.name}".`;
      const summary = this.insertCollectionRun({
        id: runId,
        jobId: submitted.job.id,
        labId: lab.id,
        targetId: target.id,
        sourceType: input.sourceType,
        status: 'unavailable',
        executionTruth: execResult.job.executionTruth,
        rawCount: 0,
        normalizedCount: 0,
        deduplicatedCount: 0,
        redactedCount: 0,
        truncated: execResult.outputTruncated,
        failureReason: reason,
        startedAt,
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'defensive.collection_failed',
        actor: 'execution-broker',
        jobId: submitted.job.id,
        labId: lab.id,
        targetId: target.id,
        operation: 'defensive-query',
        decision: 'info',
        outcome: 'unavailable',
        message: reason,
      });
      return summary;
    }

    if (execResult.job.state !== 'completed' || execResult.job.executionTruth === 'not-executed') {
      const reason = execResult.job.failureReason ?? 'Brokered container telemetry query did not complete.';
      const summary = this.insertCollectionRun({
        id: runId,
        jobId: submitted.job.id,
        labId: lab.id,
        targetId: target.id,
        sourceType: input.sourceType,
        status: 'failed',
        executionTruth: execResult.job.executionTruth,
        rawCount: 0,
        normalizedCount: 0,
        deduplicatedCount: 0,
        redactedCount: 0,
        truncated: execResult.outputTruncated,
        failureReason: reason,
        startedAt,
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'defensive.collection_failed',
        actor: 'execution-broker',
        jobId: submitted.job.id,
        labId: lab.id,
        targetId: target.id,
        operation: 'defensive-query',
        decision: 'error',
        outcome: 'failed',
        message: reason,
      });
      return summary;
    }

    let resolvedSourceRef = `container:${target.name}:${input.sourceType}`;
    const payloadLines: string[] = [];
    for (const line of lines) {
      if (line.startsWith('KYJI_SRC|')) {
        resolvedSourceRef = line.slice('KYJI_SRC|'.length).trim() || resolvedSourceRef;
        continue;
      }
      payloadLines.push(line);
    }

    const trustClassification: SecurityEvent['trustClassification'] =
      execResult.job.executionTruth === 'real' ? 'real-lab-telemetry' : 'kyji-tool-observation';
    const ingestedAt = new Date().toISOString();
    const events: SecurityEvent[] = [];
    let redactedCount = 0;

    for (const rawLine of payloadLines.slice(0, maxLines)) {
      const normalized = normalizeRawTelemetryLine({
        scopeKey: lab.id,
        labId: lab.id,
        targetId: target.id,
        collectionRunId: runId,
        sourceType: input.sourceType,
        sourceRef: resolvedSourceRef,
        rawLine,
        trustClassification,
        ingestedAt,
      });
      if (normalized) {
        if (normalized.redacted) redactedCount += 1;
        events.push(normalized);
      }
    }

    const { summary, persisted } = this.persistRunWithEvents(
      {
        id: runId,
        jobId: submitted.job.id,
        labId: lab.id,
        targetId: target.id,
        sourceType: input.sourceType,
        status: execResult.outputTruncated ? 'partial' : 'completed',
        executionTruth: execResult.job.executionTruth,
        rawCount: payloadLines.length,
        redactedCount,
        truncated: execResult.outputTruncated,
        failureReason: null,
        startedAt,
      },
      events,
    );

    this.audit.record({
      eventType: 'defensive.collection_completed',
      actor: 'execution-broker',
      jobId: submitted.job.id,
      labId: lab.id,
      targetId: target.id,
      operation: 'defensive-query',
      decision: 'allow',
      outcome: summary.status,
      message: `Collected ${persisted.insertedCount} new event(s) (${persisted.deduplicatedCount} deduplicated) from "${input.sourceType}".`,
      metadata: {
        runId,
        rawCount: payloadLines.length,
        insertedCount: persisted.insertedCount,
        deduplicatedCount: persisted.deduplicatedCount,
        redactedCount,
      },
    });

    return summary;
  }

  private async executeCollectionFromBroker(
    context: AdapterExecutionContext,
  ): Promise<AdapterExecutionResult> {
    if (typeof this.provider.runScopedOperation !== 'function') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Configured lab provider does not support scoped defensive operations.',
      };
    }

    const sourceType = context.parameters['sourceType'];
    const maxLinesRaw = context.parameters['maxLines'];
    if (typeof sourceType !== 'string' || typeof maxLinesRaw !== 'number') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Invalid telemetry collection parameters.',
      };
    }

    const parsedSource = this.sourceRegistry.getSpec(sourceType as DefensiveSourceType);
    if (!parsedSource || !parsedSource.buildContainerArgv || !parsedSource.definition.supportedInPhase6) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Source "${sourceType}" is not executable inside containers.`,
      };
    }

    const db = this.database.getConnection();
    const netRow = db
      .prepare('SELECT provider_network_id, name, isolation_mode, state FROM lab_networks WHERE lab_id = ?')
      .get(context.lab.id) as
      | { provider_network_id: string | null; name: string; isolation_mode: string; state: string }
      | undefined;

    if (!netRow || netRow.isolation_mode !== 'isolated-internal' || netRow.state !== 'active') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Lab internal isolated network is missing or inactive.',
      };
    }

    const liveNetwork = await this.provider
      .inspectNetwork(netRow.provider_network_id ?? netRow.name)
      .catch(() => null);
    if (
      !liveNetwork ||
      !liveNetwork.internal ||
      !verifyOwnershipLabels(liveNetwork.labels, { labId: context.lab.id, resourceType: 'network' })
    ) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Internal isolated lab network verification failed.',
      };
    }

    if (!context.target.providerRef) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Target has no managed container reference.',
      };
    }

    const inspectedTarget = await this.provider
      .inspectTarget(context.target.providerRef)
      .catch(() => null);
    if (
      !inspectedTarget ||
      inspectedTarget.state !== 'running' ||
      !verifyOwnershipLabels(inspectedTarget.labels, {
        labId: context.lab.id,
        targetId: context.target.id,
        resourceType: 'container',
      })
    ) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Target container is not running or failed ownership verification.',
      };
    }

    const attachmentCheck = verifyContainerIsolatedAttachment(
      inspectedTarget,
      liveNetwork,
      context.lab.id,
    );
    if (!attachmentCheck.ok) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: attachmentCheck.reason,
      };
    }

    const maxLines = Math.min(Math.max(Math.trunc(maxLinesRaw), 10), 200);
    const argv = parsedSource.buildContainerArgv(maxLines);
    const result = await this.provider.runScopedOperation({
      labId: context.lab.id,
      targetId: context.target.id,
      providerResourceId: context.target.providerRef,
      networkIdOrName: liveNetwork.providerNetworkId,
      argv,
      timeoutMs: context.resourcePolicy.timeoutMs,
      maxOutputBytes: context.resourcePolicy.maxOutputBytes,
      signal: context.signal,
    });

    if (result.stdout) {
      context.onOutput(result.stdout);
      this.jobStdoutBuffer.set(context.jobId, result.stdout);
    }

    return {
      success: result.ok,
      executionTruth: result.executionTruth,
      exitCode: result.exitCode,
      failureReason: result.failureReason,
    };
  }

  collectKyjiTelemetry(options?: { labId?: string }): CollectionRunSummary {
    const db = this.database.getConnection();
    const labId = options?.labId ?? null;

    if (labId) {
      const lab = this.identity.getLab(labId);
      if (!lab) {
        throw new DefensiveError('LAB_NOT_FOUND', `Lab "${labId}" was not found.`);
      }
      const targets = this.identity.listTargetsForLab(labId);
      if (targets.length > 0) {
        const policy = this.scopePolicy.evaluate({
          labId: lab.id,
          targetId: targets[0]!.id,
          operation: 'defensive-query',
          expectedTopologyRevision: lab.topologyRevision,
        });
        if (!policy.allowed) {
          throw new DefensiveError('POLICY_DENIED', policy.explanation);
        }
      }
    }

    const runId = generateSecureId('dcol');
    const startedAt = new Date().toISOString();
    const events: SecurityEvent[] = [];
    let redactedCount = 0;

    // 1. Operational tool runs
    const opRows = (
      labId
        ? db
            .prepare(
              'SELECT id, lab_id, target_id, tool_id, status, summary, execution_truth, created_at FROM operational_runs WHERE lab_id = ? ORDER BY created_at DESC LIMIT 60',
            )
            .all(labId)
        : db
            .prepare(
              'SELECT id, lab_id, target_id, tool_id, status, summary, execution_truth, created_at FROM operational_runs ORDER BY created_at DESC LIMIT 60',
            )
            .all()
    ) as Array<{
      id: string;
      lab_id: string;
      target_id: string;
      tool_id: string;
      status: string;
      summary: string | null;
      execution_truth: string;
      created_at: string;
    }>;

    for (const row of opRows) {
      const rawText = `operational-run=${row.id} tool=${row.tool_id} status=${row.status} truth=${row.execution_truth} summary=${row.summary ?? 'n/a'}`;
      const redText = redactSecretsText(redactString(rawText));
      const isRed = redText !== rawText;
      if (isRed) redactedCount += 1;
      const contentHash = sha256Hex(redText);
      const fingerprint = sha256Hex(`kyji-op:${row.id}:${row.status}`);
      events.push({
        id: generateSecureId('ev'),
        labId: row.lab_id,
        targetId: row.target_id,
        collectionRunId: runId,
        sourceType: 'kyji-operational-telemetry',
        sourceRef: `sqlite:operational_runs:${row.id}`,
        eventTimestamp: row.created_at,
        timestampValid: true,
        ingestedAt: startedAt,
        severity: row.status === 'failed' || row.status === 'blocked' ? 'medium' : 'info',
        category: 'operational-telemetry',
        actorUser: null,
        sourceIp: null,
        destinationIp: null,
        destinationPort: null,
        protocol: null,
        processName: row.tool_id,
        httpMethod: null,
        httpPath: null,
        httpStatus: null,
        dnsQuery: null,
        actionOutcome: row.status,
        message: redText.slice(0, 900),
        rawExcerpt: redText.slice(0, 2000),
        normalizedAttributes: {
          recordType: 'operational_run',
          toolId: row.tool_id,
          executionTruth: row.execution_truth,
        },
        trustClassification: 'kyji-tool-observation',
        contentHash,
        fingerprint,
        redacted: isRed,
        pinnedForInvestigation: false,
      });
    }

    // 2. Security audit records
    const auditRows = (
      labId
        ? db
            .prepare(
              'SELECT id, timestamp, event_type, actor, lab_id, target_id, operation, decision, outcome, message FROM security_audit_events WHERE lab_id = ? ORDER BY timestamp DESC LIMIT 80',
            )
            .all(labId)
        : db
            .prepare(
              'SELECT id, timestamp, event_type, actor, lab_id, target_id, operation, decision, outcome, message FROM security_audit_events ORDER BY timestamp DESC LIMIT 80',
            )
            .all()
    ) as Array<{
      id: string;
      timestamp: string;
      event_type: string;
      actor: string;
      lab_id: string | null;
      target_id: string | null;
      operation: string | null;
      decision: string | null;
      outcome: string | null;
      message: string;
    }>;

    for (const row of auditRows) {
      const rawText = `audit=${row.event_type} actor=${row.actor} decision=${row.decision ?? 'n/a'} outcome=${row.outcome ?? 'n/a'} msg=${row.message}`;
      const redText = redactSecretsText(redactString(rawText));
      const isRed = redText !== rawText;
      if (isRed) redactedCount += 1;
      const contentHash = sha256Hex(redText);
      const fingerprint = sha256Hex(`kyji-audit:${row.id}`);
      const severity: SecurityEvent['severity'] =
        row.decision === 'deny' || row.decision === 'error' ? 'medium' : 'info';

      events.push({
        id: generateSecureId('ev'),
        labId: row.lab_id,
        targetId: row.target_id,
        collectionRunId: runId,
        sourceType: 'kyji-operational-telemetry',
        sourceRef: `sqlite:security_audit_events:${row.id}`,
        eventTimestamp: row.timestamp,
        timestampValid: true,
        ingestedAt: startedAt,
        severity,
        category: 'audit-event',
        actorUser: row.actor.slice(0, 128),
        sourceIp: null,
        destinationIp: null,
        destinationPort: null,
        protocol: null,
        processName: row.operation,
        httpMethod: null,
        httpPath: null,
        httpStatus: null,
        dnsQuery: null,
        actionOutcome: row.outcome,
        message: redText.slice(0, 900),
        rawExcerpt: redText.slice(0, 2000),
        normalizedAttributes: {
          recordType: 'security_audit_event',
          eventType: row.event_type,
          decision: row.decision,
        },
        trustClassification: 'kyji-audit-record',
        contentHash,
        fingerprint,
        redacted: isRed,
        pinnedForInvestigation: false,
      });
    }

    const { summary, persisted } = this.persistRunWithEvents(
      {
        id: runId,
        jobId: null,
        labId,
        targetId: null,
        sourceType: 'kyji-operational-telemetry',
        status: 'completed',
        executionTruth: 'real',
        rawCount: events.length,
        redactedCount,
        truncated: false,
        failureReason: null,
        startedAt,
      },
      events,
    );

    this.audit.record({
      eventType: 'defensive.collection_completed',
      actor: 'local-user',
      labId,
      operation: 'defensive-query',
      decision: 'allow',
      outcome: 'completed',
      message: `Normalized ${persisted.insertedCount} KYJI telemetry/audit event(s) (${persisted.deduplicatedCount} deduplicated).`,
    });

    return summary;
  }

  loadFixturePack(rawInput: LoadFixturePackInput): CollectionRunSummary {
    const input = LoadFixturePackInputSchema.parse(rawInput);
    const labId = input.labId ?? null;
    let defaultTargetId: string | null = null;

    if (labId) {
      const lab = this.identity.getLab(labId);
      if (!lab) {
        throw new DefensiveError('LAB_NOT_FOUND', `Lab "${labId}" was not found.`);
      }
      defaultTargetId = this.identity.listTargetsForLab(labId)[0]?.id ?? null;
    }

    const pack = CONTROLLED_FIXTURE_PACKS[input.packId];
    const runId = generateSecureId('dcol');
    const startedAt = new Date().toISOString();
    const events: SecurityEvent[] = [];
    let redactedCount = 0;

    const scopeKey = labId ?? 'fixture-workspace';
    for (const entry of pack.lines) {
      const normalized = normalizeRawTelemetryLine({
        scopeKey,
        labId,
        targetId: defaultTargetId,
        collectionRunId: runId,
        sourceType: entry.sourceType,
        sourceRef: entry.sourceRef,
        rawLine: entry.rawLine,
        trustClassification: 'controlled-fixture',
        ingestedAt: startedAt,
      });
      if (normalized) {
        if (normalized.redacted) redactedCount += 1;
        events.push(normalized);
      }
    }

    const { summary, persisted } = this.persistRunWithEvents(
      {
        id: runId,
        jobId: null,
        labId,
        targetId: defaultTargetId,
        sourceType: pack.lines[0]!.sourceType,
        status: 'completed',
        executionTruth: 'simulated',
        rawCount: pack.lines.length,
        redactedCount,
        truncated: false,
        failureReason: null,
        startedAt,
      },
      events,
    );

    this.audit.record({
      eventType: 'defensive.fixture_loaded',
      actor: 'local-user',
      labId,
      targetId: defaultTargetId,
      decision: 'info',
      outcome: 'loaded',
      message: `Loaded controlled fixture pack "${pack.title}" (${persisted.insertedCount} new, ${persisted.deduplicatedCount} deduplicated).`,
      metadata: { packId: pack.packId, trustClassification: 'controlled-fixture' },
    });

    return summary;
  }
}
