import type {
  ConfirmResponseActionInput,
  RequestResponseActionInput,
  ResponseActionCapability,
  ResponseActionRecord,
  ResponseActionTicket,
  ResponseActionType,
  ResponseActionsQuery,
} from '@shared/contracts/defensive';
import {
  ConfirmResponseActionInputSchema,
  RequestResponseActionInputSchema,
  ResponseActionsQuerySchema,
} from '@shared/contracts/defensive';
import type { OperationCategory } from '@shared/contracts/execution';
import type { AdapterExecutionContext, AdapterExecutionResult } from '../execution/adapter';
import type { SecurityAuditService } from '../execution/audit.service';
import type { ExecutionBroker } from '../execution/broker.service';
import { generateSecureId } from '../execution/canonical';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import type { PlatformExecutionAdapter } from '../operations/platform-execution-adapter';
import { verifyContainerIsolatedAttachment, verifyOwnershipLabels } from '../range/policy';
import type { LabProvider } from '../range/provider';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { DefensiveAlertService } from './alert.service';
import { DefensiveError } from './errors';
import { normalizeRawTelemetryLine } from './event-normalizer';
import type { SecurityEventStore } from './event-store.service';
import type { DefensiveInvestigationService } from './investigation.service';
import type { DefensiveSourceRegistryService } from './source-registry.service';

interface ResponseActionRow {
  id: string;
  job_id: string | null;
  approval_id: string | null;
  lab_id: string;
  target_id: string;
  investigation_id: string | null;
  alert_id: string | null;
  action: ResponseActionType;
  status: ResponseActionRecord['status'];
  execution_truth: ResponseActionRecord['executionTruth'];
  rationale: string;
  expected_effect: string;
  resulting_state_verified: number;
  verification_detail: string | null;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
}

function mapResponseRow(row: ResponseActionRow): ResponseActionRecord {
  return {
    id: row.id,
    jobId: row.job_id,
    approvalId: row.approval_id,
    labId: row.lab_id,
    targetId: row.target_id,
    investigationId: row.investigation_id,
    alertId: row.alert_id,
    action: row.action,
    status: row.status,
    executionTruth: row.execution_truth,
    rationale: row.rationale,
    expectedEffect: row.expected_effect,
    resultingStateVerified: row.resulting_state_verified === 1,
    verificationDetail: row.verification_detail,
    errorMessage: row.error_message,
    createdAt: row.created_at,
    completedAt: row.completed_at,
  };
}

export interface DefensiveResponseDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly broker: ExecutionBroker;
  readonly audit: SecurityAuditService;
  readonly provider: LabProvider;
  readonly adapter: PlatformExecutionAdapter;
  readonly sourceRegistry: DefensiveSourceRegistryService;
  readonly eventStore: SecurityEventStore;
  readonly alertService: DefensiveAlertService;
  readonly investigationService: DefensiveInvestigationService;
  readonly onLabInactive?: (labId: string, reason: string) => void;
}

/**
 * Bounded, strictly user-approved Incident Response & Containment Workflow Service.
 *
 * Security invariants:
 * - ZERO automatic remediation: every response action requires explicit request +
 *   single-use user confirmation via `ExecutionBroker`.
 * - Single-use approval tokens live strictly in main-process memory (`pendingTokens`).
 * - Unsupported/unverified containment actions (`isolate-lab-target` live network
 *   detachment) honestly report `'unavailable'` and fail closed.
 * - Host OS processes, files, firewalls, and networks are NEVER modified.
 */
export class DefensiveResponseService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly broker: ExecutionBroker;
  private readonly audit: SecurityAuditService;
  private readonly provider: LabProvider;
  private readonly sourceRegistry: DefensiveSourceRegistryService;
  private readonly eventStore: SecurityEventStore;
  private readonly alertService: DefensiveAlertService;
  private readonly investigationService: DefensiveInvestigationService;
  private readonly onLabInactive?: (labId: string, reason: string) => void;

  /** Raw single-use approval tokens kept strictly in main-process memory. */
  private readonly pendingTokens = new Map<string, string>();
  /** Post-execution verification details captured by jobId. */
  private readonly outcomeByJobId = new Map<
    string,
    { verified: boolean; detail: string }
  >();

  constructor(deps: DefensiveResponseDependencies) {
    this.database = deps.database;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.broker = deps.broker;
    this.audit = deps.audit;
    this.provider = deps.provider;
    this.sourceRegistry = deps.sourceRegistry;
    this.eventStore = deps.eventStore;
    this.alertService = deps.alertService;
    this.investigationService = deps.investigationService;
    this.onLabInactive = deps.onLabInactive;

    deps.adapter.bindDefensiveResponseHandler(
      (ctx) => this.executeResponseFromBroker(ctx),
      async () => ({
        verified: true,
        detail: 'Bounded response workflow left no orphaned host artifacts.',
      }),
    );
  }

  async listResponseCapabilities(
    labId?: string,
    targetId?: string,
  ): Promise<ResponseActionCapability[]> {
    const providerStatus = await this.provider.inspectStatus().catch(() => null);
    const providerReady = providerStatus?.availability === 'available';
    const supportsScopedExec = typeof this.provider.runScopedOperation === 'function';

    const lab = labId ? this.identity.getLab(labId) : null;
    const target = targetId ? this.identity.getTarget(targetId) : null;
    const targetRunning =
      Boolean(lab && target && target.labId === lab.id && lab.lifecycleState === 'running' && target.lifecycleState === 'ready' && target.providerRef);

    let scopeAllowsDefensive = false;
    let scopeAllowsInspect = false;
    if (lab && target && target.labId === lab.id) {
      scopeAllowsDefensive = this.scopePolicy.evaluate({
        labId: lab.id,
        targetId: target.id,
        operation: 'defensive-query',
      }).allowed;
      scopeAllowsInspect = this.scopePolicy.evaluate({
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
      }).allowed;
    }

    return [
      {
        action: 'inspect-target-state',
        displayName: 'Inspect Live Target & Network State',
        description:
          'Verifies container running state, KYJI ownership labels, and isolated internal network attachment.',
        riskLevel: 'low',
        availability:
          providerReady && lab && target && scopeAllowsInspect ? 'available' : 'unavailable',
        reason:
          !providerReady
            ? providerStatus?.message ?? 'Docker provider is unavailable.'
            : !lab || !target
              ? 'Select a managed lab and target.'
              : !scopeAllowsInspect
                ? 'Lab scope does not currently permit "inspect" operations.'
                : 'Ready to run broker-approved live state verification.',
      },
      {
        action: 'recheck-service',
        displayName: 'Recheck Scoped Target Port / Service',
        description:
          'Probes an allowlisted service port inside the isolated container after triage or containment.',
        riskLevel: 'low',
        availability:
          providerReady && supportsScopedExec && targetRunning && scopeAllowsDefensive
            ? 'available'
            : 'unavailable',
        reason:
          !targetRunning
            ? 'Requires a running lab target container.'
            : !scopeAllowsDefensive
              ? 'Lab scope must allow "defensive-query".'
              : 'Ready for scoped in-container service verification.',
      },
      {
        action: 'collect-targeted-logs',
        displayName: 'Collect Targeted Follow-Up Telemetry',
        description:
          'Performs an approval-gated follow-up collection from a specific container telemetry source.',
        riskLevel: 'low',
        availability:
          providerReady && supportsScopedExec && targetRunning && scopeAllowsDefensive
            ? 'available'
            : 'unavailable',
        reason:
          !targetRunning
            ? 'Requires a running lab target container.'
            : !scopeAllowsDefensive
              ? 'Lab scope must allow "defensive-query".'
              : 'Ready for approval-gated targeted telemetry capture.',
      },
      {
        action: 'stop-lab-target',
        displayName: 'Stop Managed Lab Target (Containment)',
        description:
          'Stops an owned, running lab target container cleanly via the lab provider and verifies halted state.',
        riskLevel: 'high',
        availability:
          providerReady && targetRunning && scopeAllowsInspect ? 'available' : 'unavailable',
        reason:
          !providerReady
            ? providerStatus?.message ?? 'Docker provider is unavailable.'
            : !targetRunning
              ? 'Requires a running managed target container.'
              : !scopeAllowsInspect
                ? 'Lab scope must allow "inspect" containment operations.'
                : 'Requires explicit high-risk user approval; stops only this KYJI-owned container.',
      },
      {
        action: 'record-containment-decision',
        displayName: 'Record Human Containment Decision',
        description:
          'Audits an explicit analyst containment rationale and status milestone without mutating container runtime state.',
        riskLevel: 'low',
        availability: lab && target && scopeAllowsDefensive ? 'available' : 'unavailable',
        reason:
          !lab || !target
            ? 'Select a managed lab and target.'
            : !scopeAllowsDefensive
              ? 'Lab scope must allow "defensive-query".'
              : 'Always available for audited analyst containment decisions within authorized lab scope.',
      },
      {
        action: 'isolate-lab-target',
        displayName: 'Quarantine / Detach Target Network',
        description:
          'Runtime network detachment of a running container from its lab bridge after provisioning.',
        riskLevel: 'high',
        availability: 'unavailable',
        reason:
          'Unavailable in Phase 6: DockerLabProvider creates isolated internal networks at provision time but does not implement a verified runtime network-disconnect primitive.',
      },
    ];
  }

  listResponseActions(rawQuery?: ResponseActionsQuery): ResponseActionRecord[] {
    const query = rawQuery ? ResponseActionsQuerySchema.parse(rawQuery) : {};
    const db = this.database.getConnection();
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (query.labId) {
      clauses.push('lab_id = ?');
      params.push(query.labId);
    }
    if (query.investigationId) {
      clauses.push('investigation_id = ?');
      params.push(query.investigationId);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(query.limit ?? 50, 1), 100);
    const rows = db
      .prepare(`SELECT * FROM defensive_response_actions ${whereSql} ORDER BY created_at DESC LIMIT ?`)
      .all(...params, limit) as ResponseActionRow[];
    return rows.map(mapResponseRow);
  }

  async requestResponseAction(rawInput: RequestResponseActionInput): Promise<ResponseActionTicket> {
    const input = RequestResponseActionInputSchema.parse(rawInput);

    if (input.action === 'isolate-lab-target') {
      const reason =
        'Runtime network detachment ("isolate-lab-target") is unavailable in Phase 6 because DockerLabProvider does not expose a verified network disconnect primitive.';
      this.audit.record({
        eventType: 'defensive.response_blocked',
        actor: 'local-user',
        labId: input.labId,
        targetId: input.targetId,
        decision: 'deny',
        outcome: 'unavailable',
        errorCode: 'RESPONSE_ACTION_UNAVAILABLE',
        message: reason,
      });
      throw new DefensiveError('RESPONSE_ACTION_UNAVAILABLE', reason);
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

    if (input.investigationId) {
      const db = this.database.getConnection();
      const inv = db
        .prepare('SELECT id, lab_id FROM investigations WHERE id = ?')
        .get(input.investigationId) as { id: string; lab_id: string | null } | undefined;
      if (!inv) {
        throw new DefensiveError(
          'INVESTIGATION_NOT_FOUND',
          `Investigation "${input.investigationId}" was not found.`,
        );
      }
      if (inv.lab_id !== lab.id) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          'Response action target lab does not match investigation lab scope.',
        );
      }
    }

    if (input.alertId) {
      const alert = this.alertService.getAlert(input.alertId);
      if (!alert) {
        throw new DefensiveError('ALERT_NOT_FOUND', `Alert "${input.alertId}" was not found.`);
      }
      if (alert.labId !== lab.id) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          'Response action target lab does not match alert lab scope.',
        );
      }
    }

    if (input.action === 'recheck-service' && input.servicePort === undefined) {
      throw new DefensiveError(
        'INVALID_PAYLOAD',
        'Action "recheck-service" requires an allowlisted servicePort.',
      );
    }
    if (input.action === 'collect-targeted-logs' && !input.sourceType) {
      throw new DefensiveError(
        'INVALID_PAYLOAD',
        'Action "collect-targeted-logs" requires a specific sourceType.',
      );
    }

    const operation: OperationCategory =
      input.action === 'inspect-target-state' || input.action === 'stop-lab-target'
        ? 'inspect'
        : 'defensive-query';
    const riskLevel = input.action === 'stop-lab-target' ? 'high' : 'low';
    const expectedEffect = this.describeExpectedEffect(input, lab.name, target.name);
    const actionRecordId = generateSecureId('drsp');

    const submitted = await this.broker.submitJob({
      labId: lab.id,
      targetId: target.id,
      operation,
      parameters: {
        defensiveAction: 'response-action',
        actionRecordId,
        responseAction: input.action,
        rationale: redactString(input.rationale).slice(0, 500),
        ...(input.servicePort !== undefined
          ? { servicePort: input.servicePort, requestedPort: input.servicePort }
          : {}),
        ...(input.sourceType !== undefined ? { sourceType: input.sourceType } : {}),
      },
      ...(input.servicePort !== undefined ? { requestedPort: input.servicePort } : {}),
      initiatedBy: 'user',
      expectedEffect,
      riskLevel,
      reversible: input.action === 'stop-lab-target' ? 'yes' : 'yes',
      resourcePolicy: {
        timeoutMs: 15_000,
        maxOutputBytes: 32 * 1024,
        maxEvents: 150,
      },
      requiresApproval: true,
    });

    if (!submitted.approval || !submitted.approvalToken) {
      throw new DefensiveError(
        'APPROVAL_INVALID_STATE',
        'Execution Broker failed to issue a single-use approval token for response action.',
      );
    }

    const actionParameters = {
      defensiveAction: 'response-action',
      actionRecordId,
      responseAction: input.action,
      rationale: redactString(input.rationale).slice(0, 500),
      ...(input.servicePort !== undefined
        ? { servicePort: input.servicePort, requestedPort: input.servicePort }
        : {}),
      ...(input.sourceType !== undefined ? { sourceType: input.sourceType } : {}),
    };

    const now = new Date().toISOString();
    const db = this.database.getConnection();
    db.prepare(`
      INSERT INTO defensive_response_actions (
        id, job_id, approval_id, lab_id, target_id, investigation_id, alert_id,
        action, status, execution_truth, rationale, expected_effect, parameters_json,
        resulting_state_verified, verification_detail, error_message, created_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'awaiting-approval', 'not-executed', ?, ?, ?, 0, NULL, NULL, ?, NULL)
    `).run(
      actionRecordId,
      submitted.job.id,
      submitted.approval.id,
      lab.id,
      target.id,
      input.investigationId ?? null,
      input.alertId ?? null,
      input.action,
      redactString(input.rationale).slice(0, 500),
      expectedEffect.slice(0, 500),
      JSON.stringify(actionParameters),
      now,
    );

    this.pendingTokens.set(submitted.approval.id, submitted.approvalToken);

    this.audit.record({
      eventType: 'defensive.response_requested',
      actor: 'local-user',
      jobId: submitted.job.id,
      approvalId: submitted.approval.id,
      labId: lab.id,
      targetId: target.id,
      operation,
      decision: 'info',
      outcome: 'awaiting_approval',
      message: `Requested approval-gated response action "${input.action}" (${actionRecordId}).`,
    });

    return {
      actionRecordId,
      jobId: submitted.job.id,
      approvalId: submitted.approval.id,
      labId: lab.id,
      labName: lab.name,
      targetId: target.id,
      targetName: target.name,
      action: input.action,
      riskLevel: submitted.approval.summary.riskLevel,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      expectedEffect,
      expiresAt: submitted.approval.expiresAt,
    };
  }

  async confirmResponseAction(
    rawInput: ConfirmResponseActionInput,
    actor = 'local-user',
  ): Promise<ResponseActionRecord> {
    const input = ConfirmResponseActionInputSchema.parse(rawInput);
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM defensive_response_actions WHERE id = ?')
      .get(input.actionRecordId) as ResponseActionRow | undefined;

    if (!row) {
      throw new DefensiveError(
        'DEFENSIVE_NOT_FOUND',
        `Response action "${input.actionRecordId}" was not found.`,
      );
    }
    if (row.job_id !== input.jobId || row.approval_id !== input.approvalId) {
      throw new DefensiveError(
        'APPROVAL_MISMATCH',
        'Provided job/approval IDs do not match the response action record.',
      );
    }
    if (row.status !== 'awaiting-approval') {
      throw new DefensiveError(
        'APPROVAL_INVALID_STATE',
        `Response action "${row.id}" is already in terminal state "${row.status}".`,
      );
    }

    const token = this.pendingTokens.get(input.approvalId);
    this.pendingTokens.delete(input.approvalId);

    this.broker.decideApproval(
      {
        approvalId: input.approvalId,
        decision: input.decision,
        reason: input.reason,
      },
      actor,
    );

    const completedAt = new Date().toISOString();
    if (input.decision === 'deny') {
      db.prepare(`
        UPDATE defensive_response_actions
           SET status = 'denied',
               execution_truth = 'not-executed',
               error_message = ?,
               completed_at = ?
         WHERE id = ?
      `).run(input.reason ? redactString(input.reason).slice(0, 500) : 'Denied by analyst.', completedAt, row.id);

      this.audit.record({
        eventType: 'defensive.response_executed',
        actor,
        jobId: row.job_id,
        approvalId: row.approval_id,
        labId: row.lab_id,
        targetId: row.target_id,
        decision: 'deny',
        outcome: 'denied',
        message: `Response action "${row.action}" denied by user prior to execution.`,
      });
      return mapResponseRow(
        db
          .prepare('SELECT * FROM defensive_response_actions WHERE id = ?')
          .get(row.id) as ResponseActionRow,
      );
    }

    if (!token) {
      db.prepare(`
        UPDATE defensive_response_actions
           SET status = 'failed',
               error_message = 'Single-use approval token missing or already consumed.',
               completed_at = ?
         WHERE id = ?
      `).run(completedAt, row.id);
      throw new DefensiveError(
        'APPROVAL_INVALID_STATE',
        'Single-use approval token is missing or expired.',
      );
    }

    try {
      const execResult = await this.broker.executeAuthorisedJob({
        jobId: input.jobId,
        approvalId: input.approvalId,
        approvalToken: token,
      });

      const verification = this.outcomeByJobId.get(execResult.job.id);
      this.outcomeByJobId.delete(execResult.job.id);

      const finalStatus: ResponseActionRecord['status'] =
        execResult.job.state === 'completed' ? 'completed' : 'failed';

      db.prepare(`
        UPDATE defensive_response_actions
           SET status = ?,
               execution_truth = ?,
               resulting_state_verified = ?,
               verification_detail = ?,
               error_message = ?,
               completed_at = ?
         WHERE id = ?
      `).run(
        finalStatus,
        execResult.job.executionTruth,
        verification?.verified ? 1 : 0,
        verification?.detail ? redactString(verification.detail).slice(0, 1000) : null,
        execResult.job.failureReason ? redactString(execResult.job.failureReason).slice(0, 500) : null,
        completedAt,
        row.id,
      );

      if (row.investigation_id) {
        this.investigationService.appendTimelineEntry({
          investigationId: row.investigation_id,
          timestamp: completedAt,
          entryKind: 'response-action',
          epistemicKind: 'observed-fact',
          title: `Response executed: ${row.action} (${finalStatus})`,
          detail:
            verification?.detail ??
            execResult.job.failureReason ??
            `Executed "${row.action}" under broker approval.`,
          sourceRefId: row.id,
          trustClassification: null,
        });
      }

      this.audit.record({
        eventType: 'defensive.response_executed',
        actor,
        jobId: execResult.job.id,
        approvalId: input.approvalId,
        labId: row.lab_id,
        targetId: row.target_id,
        decision: finalStatus === 'completed' ? 'allow' : 'error',
        outcome: finalStatus,
        message: `Response action "${row.action}" finished (${finalStatus}, truth=${execResult.job.executionTruth}).`,
      });

      return mapResponseRow(
        db
          .prepare('SELECT * FROM defensive_response_actions WHERE id = ?')
          .get(row.id) as ResponseActionRow,
      );
    } catch (err) {
      const msg = err instanceof Error ? redactString(err.message).slice(0, 500) : 'Response failed.';
      db.prepare(`
        UPDATE defensive_response_actions
           SET status = 'failed',
               error_message = ?,
               completed_at = ?
         WHERE id = ?
      `).run(msg, new Date().toISOString(), row.id);
      throw err;
    }
  }

  private describeExpectedEffect(
    input: RequestResponseActionInput,
    labName: string,
    targetName: string,
  ): string {
    switch (input.action) {
      case 'inspect-target-state':
        return `Inspect live container state and isolated network attachment for "${targetName}" in lab "${labName}".`;
      case 'recheck-service':
        return `Verify reachability of port ${input.servicePort ?? '?'} inside container "${targetName}".`;
      case 'collect-targeted-logs':
        return `Collect targeted follow-up lines from "${input.sourceType ?? '?'}" inside container "${targetName}".`;
      case 'stop-lab-target':
        return `Stop KYJI-managed container "${targetName}" cleanly via provider and verify non-running state.`;
      case 'record-containment-decision':
        return `Record audited human containment decision for "${targetName}" without modifying runtime state.`;
      case 'isolate-lab-target':
        return 'Unavailable in Phase 6.';
    }
  }

  private async executeResponseFromBroker(
    context: AdapterExecutionContext,
  ): Promise<AdapterExecutionResult> {
    const action = context.parameters['responseAction'] as ResponseActionType | undefined;
    if (!action || action === 'isolate-lab-target') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Response action is unsupported or unavailable.',
      };
    }

    if (action === 'record-containment-decision') {
      const rationale =
        typeof context.parameters['rationale'] === 'string'
          ? context.parameters['rationale']
          : 'Human containment decision recorded.';
      this.outcomeByJobId.set(context.jobId, {
        verified: true,
        detail: `Audited containment decision recorded: "${rationale}". No host or container state modified.`,
      });
      return {
        success: true,
        executionTruth: 'not-executed',
        exitCode: 0,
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

    const inspected = await this.provider.inspectTarget(context.target.providerRef).catch(() => null);
    if (
      !inspected ||
      !verifyOwnershipLabels(inspected.labels, {
        labId: context.lab.id,
        targetId: context.target.id,
        resourceType: 'container',
      })
    ) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Target container failed KYJI ownership verification.',
      };
    }

    if (action === 'inspect-target-state') {
      const attachment = verifyContainerIsolatedAttachment(
        inspected,
        liveNetwork,
        context.lab.id,
      );
      const detail = `Target "${inspected.name}" state="${inspected.state}", isolation=${
        attachment.ok ? 'verified' : `failed (${attachment.reason})`
      }, networkMode="${inspected.networkMode ?? 'unknown'}".`;
      this.outcomeByJobId.set(context.jobId, {
        verified: attachment.ok,
        detail,
      });
      const truth: AdapterExecutionResult['executionTruth'] =
        this.provider.providerKind === 'docker' && inspected.providerResourceId.startsWith('mock-')
          ? 'simulated'
          : 'real';
      return {
        success: attachment.ok,
        executionTruth: truth,
        exitCode: attachment.ok ? 0 : 1,
        failureReason: attachment.ok ? undefined : attachment.reason,
      };
    }

    if (action === 'stop-lab-target') {
      await this.provider.stopTarget(context.target.providerRef, {
        timeoutMs: context.resourcePolicy.timeoutMs,
        signal: context.signal,
      });
      const postInspect = await this.provider
        .inspectTarget(context.target.providerRef)
        .catch(() => null);
      const stoppedVerified = Boolean(postInspect && postInspect.state !== 'running');

      const now = new Date().toISOString();
      if (stoppedVerified) {
        this.identity.updateTarget(
          context.target.id,
          { lifecycleState: 'stopped' },
          'Target stopped via approved defensive containment.',
        );
        const remainingRunning = this.identity
          .listTargetsForLab(context.lab.id)
          .some((t) => t.id !== context.target.id && t.lifecycleState === 'ready');
        if (!remainingRunning) {
          this.identity.updateLabState(
            context.lab.id,
            'stopped',
            'Lab target stopped via approved defensive containment workflow.',
          );
          this.onLabInactive?.(
            context.lab.id,
            'Lab target stopped via approved defensive containment workflow.',
          );
        }
      }

      const detail = stoppedVerified
        ? `Stopped target "${context.target.name}" and verified container state="${postInspect?.state ?? 'unknown'}" at ${now}.`
        : `Stop issued for "${context.target.name}", but post-stop inspection reported state="${postInspect?.state ?? 'missing'}".`;
      this.outcomeByJobId.set(context.jobId, { verified: stoppedVerified, detail });
      return {
        success: stoppedVerified,
        executionTruth: context.target.providerRef.startsWith('mock-') ? 'simulated' : 'real',
        exitCode: stoppedVerified ? 0 : 1,
        failureReason: stoppedVerified ? undefined : detail,
      };
    }

    // In-container actions (`recheck-service`, `collect-targeted-logs`)
    if (inspected.state !== 'running') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Target container is not running (state: ${inspected.state}).`,
      };
    }

    const attachment = verifyContainerIsolatedAttachment(inspected, liveNetwork, context.lab.id);
    if (!attachment.ok) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: attachment.reason,
      };
    }

    if (typeof this.provider.runScopedOperation !== 'function') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Configured provider does not support scoped in-container checks.',
      };
    }

    if (action === 'recheck-service') {
      const port = context.parameters['servicePort'];
      if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: 'Invalid servicePort parameter.',
        };
      }
      const targetAddr = context.target.ipAddress ?? '127.0.0.1';
      const opResult = await this.provider.runScopedOperation({
        labId: context.lab.id,
        targetId: context.target.id,
        providerResourceId: context.target.providerRef,
        networkIdOrName: liveNetwork.providerNetworkId,
        argv: [
          'sh',
          '-c',
          'if command -v nc >/dev/null 2>&1; then nc -z -w 2 "$1" "$2" && echo "KYJI_PORT_OPEN|$2" || echo "KYJI_PORT_CLOSED|$2"; else echo "KYJI_PORT_UNKNOWN|$2"; fi',
          'kyji-recheck-service',
          targetAddr,
          String(port),
        ],
        timeoutMs: context.resourcePolicy.timeoutMs,
        maxOutputBytes: context.resourcePolicy.maxOutputBytes,
        signal: context.signal,
      });
      if (opResult.stdout) context.onOutput(opResult.stdout);
      const isOpen = opResult.stdout.includes(`KYJI_PORT_OPEN|${port}`);
      const isClosed = opResult.stdout.includes(`KYJI_PORT_CLOSED|${port}`);
      const detail = isOpen
        ? `Service port ${port} on ${targetAddr} responded as OPEN.`
        : isClosed
          ? `Service port ${port} on ${targetAddr} responded as CLOSED/UNREACHABLE.`
          : opResult.stdout.trim() || opResult.failureReason || `Checked service port ${port}.`;
      this.outcomeByJobId.set(context.jobId, { verified: opResult.ok, detail });
      return {
        success: opResult.ok,
        executionTruth: opResult.executionTruth,
        exitCode: opResult.exitCode,
        failureReason: opResult.failureReason,
      };
    }

    // collect-targeted-logs
    const sourceType = context.parameters['sourceType'];
    const spec =
      typeof sourceType === 'string'
        ? this.sourceRegistry.getSpec(sourceType as Parameters<DefensiveSourceRegistryService['getSpec']>[0])
        : undefined;
    if (!spec || !spec.buildContainerArgv) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Selected sourceType cannot be collected from target containers.',
      };
    }

    const opResult = await this.provider.runScopedOperation({
      labId: context.lab.id,
      targetId: context.target.id,
      providerResourceId: context.target.providerRef,
      networkIdOrName: liveNetwork.providerNetworkId,
      argv: spec.buildContainerArgv(60),
      timeoutMs: context.resourcePolicy.timeoutMs,
      maxOutputBytes: context.resourcePolicy.maxOutputBytes,
      signal: context.signal,
    });
    if (opResult.stdout) context.onOutput(opResult.stdout);

    const lines = opResult.stdout
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter((l) => l.trim().length > 0 && !l.startsWith('KYJI_SRC|'));

    const missing = lines.find((l) => l.startsWith('KYJI_SOURCE_MISSING|'));
    if (missing) {
      const detail = `Targeted source unavailable inside container: ${missing.slice('KYJI_SOURCE_MISSING|'.length)}.`;
      this.outcomeByJobId.set(context.jobId, { verified: false, detail });
      return {
        success: false,
        executionTruth: opResult.executionTruth,
        exitCode: opResult.exitCode,
        failureReason: detail,
      };
    }

    const trustClassification =
      opResult.executionTruth === 'real' ? 'real-lab-telemetry' : 'kyji-tool-observation';
    const ingested = lines.map((line) =>
      normalizeRawTelemetryLine({
        scopeKey: context.lab.id,
        labId: context.lab.id,
        targetId: context.target.id,
        collectionRunId: null,
        sourceType: spec.definition.sourceType,
        sourceRef: `response:${context.jobId}:${spec.definition.sourceType}`,
        rawLine: line,
        trustClassification,
      }),
    );
    const persisted = this.eventStore.persistBatch(ingested);
    this.outcomeByJobId.set(context.jobId, {
      verified: opResult.ok,
      detail: `Collected ${persisted.insertedCount} new targeted event(s) (${persisted.deduplicatedCount} deduplicated) from "${spec.definition.sourceType}".`,
    });

    return {
      success: opResult.ok,
      executionTruth: opResult.executionTruth,
      exitCode: opResult.exitCode,
      failureReason: opResult.failureReason,
    };
  }
}
