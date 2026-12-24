import type { IpcErrorCode } from '@shared/contracts/errors';
import type {
  CancelOperationInput,
  ConfirmOperationInput,
  DiscoveriesQuery,
  FindingConfidence,
  LabDiscoveriesReport,
  OperationApprovalTicket,
  OperationEvidenceQuery,
  OperationEvidenceRecord,
  OperationStatus,
  OperationalRunDetail,
  OperationalRunSummary,
  OperationsQuery,
  ProbeOutcome,
  RequestOperationInput,
  StructuredToolResult,
  ToolId,
} from '@shared/contracts/operations';
import type { AdapterExecutionContext, AdapterExecutionResult } from '../execution/adapter';
import type { SecurityAuditService } from '../execution/audit.service';
import type { ExecutionBroker } from '../execution/broker.service';
import { generateSecureId } from '../execution/canonical';
import type { IdentityService } from '../execution/identity.service';
import { isCidrSubsetOf } from '../execution/network-matcher';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import type { LabProvider } from '../range/provider';
import { redactSecretsText, redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { ToolCapabilityService } from './capability.service';
import { OperationEvidenceStore } from './evidence-store';
import type { PlatformExecutionAdapter } from './platform-execution-adapter';
import type { ToolRegistry } from './tool-registry';
import { buildToolInvocation } from './tool-runners';

export class OperationsManagerError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'OperationsManagerError';
    this.code = code;
  }
}

interface OperationalRunRow {
  id: string;
  job_id: string | null;
  approval_id: string | null;
  lab_id: string;
  target_id: string;
  tool_id: ToolId;
  operation_category: OperationalRunSummary['operationCategory'];
  parameters_json: string;
  status: OperationStatus;
  confidence: FindingConfidence;
  execution_truth: OperationalRunSummary['executionTruth'];
  topology_revision: number;
  target_identity_revision: number;
  structured_result_json: string | null;
  raw_output: string;
  output_truncated: number;
  summary: string | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface OperationsManagerDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly broker: ExecutionBroker;
  readonly audit: SecurityAuditService;
  readonly provider: LabProvider;
  readonly registry: ToolRegistry;
  readonly capabilities: ToolCapabilityService;
  readonly adapter: PlatformExecutionAdapter;
}

function evidenceTypeForTool(toolId: ToolId): OperationEvidenceRecord['evidenceType'] {
  switch (toolId) {
    case 'network-discovery':
      return 'network-discovery-result';
    case 'service-enumeration':
      return 'service-enumeration-result';
    case 'http-inspection':
      return 'http-inspection-result';
    case 'dns-inspection':
      return 'dns-inspection-result';
    case 'web-security-check':
      return 'web-security-result';
  }
}

/**
 * Sole orchestrator for Phase 5 First Real Operations.
 *
 * Security invariants:
 * - Every operational tool routes strictly through `ExecutionBroker` with single-use,
 *   request-bound user approval. Raw approval tokens remain ONLY in main-process memory.
 * - Independent revalidation checks lab, target, ownership, topology/target revision,
 *   active scope policy, allowed ports/CIDRs, isolation, and tool capability.
 * - All execution runs inside owned, running, internally isolated lab containers;
 *   zero host fallback exists.
 * - Structured results, redacted evidence (SHA-256), discovered hosts, and observed
 *   services are persisted in SQLite with honest confidence/trust classes.
 */
export class OperationsManagerService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly broker: ExecutionBroker;
  private readonly audit: SecurityAuditService;
  private readonly provider: LabProvider;
  private readonly registry: ToolRegistry;
  private readonly capabilities: ToolCapabilityService;
  private readonly evidenceStore: OperationEvidenceStore;

  /** Raw single-use approval tokens strictly in main-process memory. */
  private readonly pendingTokens = new Map<string, string>();
  /** Tracks run IDs keyed by broker job ID for adapter dispatch. */
  private readonly runIdByJobId = new Map<string, string>();

  constructor(deps: OperationsManagerDependencies) {
    this.database = deps.database;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.broker = deps.broker;
    this.audit = deps.audit;
    this.provider = deps.provider;
    this.registry = deps.registry;
    this.capabilities = deps.capabilities;
    this.evidenceStore = new OperationEvidenceStore(deps.database);

    deps.adapter.bindOperationalHandler(
      (ctx) => this.executeToolFromBroker(ctx),
      async () => ({
        verified: true,
        detail: 'Scoped container operation holds no persistent host-side resources.',
      }),
    );
  }

  reconcileOnStartup(): number {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const staleRows = db
      .prepare("SELECT id, lab_id, target_id, tool_id FROM operational_runs WHERE status IN ('queued', 'running')")
      .all() as Array<{ id: string; lab_id: string; target_id: string; tool_id: ToolId }>;

    for (const row of staleRows) {
      db.prepare(`
        UPDATE operational_runs
           SET status = 'failed',
               error_message = 'Operation interrupted by application restart.',
               completed_at = ?,
               updated_at = ?
         WHERE id = ?
      `).run(now, now, row.id);

      this.audit.record({
        eventType: 'tool.failed',
        actor: 'operations-manager',
        labId: row.lab_id,
        targetId: row.target_id,
        decision: 'error',
        outcome: 'interrupted',
        message: `Marked interrupted operational run "${row.id}" (${row.tool_id}) failed during startup reconciliation.`,
      });
    }
    return staleRows.length;
  }

  async requestOperation(input: RequestOperationInput): Promise<OperationApprovalTicket> {
    const tool = this.registry.getTool(input.toolId);
    if (!tool) {
      throw new OperationsManagerError('TOOL_NOT_FOUND', `Tool "${input.toolId}" is not registered.`);
    }

    const validatedParams = this.registry.validateParameters(input.toolId, input.params);
    if (!validatedParams.ok) {
      throw new OperationsManagerError('INVALID_PAYLOAD', validatedParams.error);
    }

    const lab = this.identity.getLab(input.labId);
    if (!lab) {
      throw new OperationsManagerError('LAB_NOT_FOUND', `Lab "${input.labId}" was not found.`);
    }
    const target = this.identity.getTarget(input.targetId);
    if (!target || target.labId !== lab.id) {
      throw new OperationsManagerError(
        'TARGET_NOT_FOUND',
        `Target "${input.targetId}" does not belong to lab "${lab.id}".`,
      );
    }

    const capReport = await this.capabilities.checkTool(input.toolId, {
      labId: lab.id,
      targetId: target.id,
    });
    if (capReport.availability !== 'available' && capReport.availability !== 'unknown') {
      this.audit.record({
        eventType: 'tool.blocked',
        actor: 'operations-manager',
        labId: lab.id,
        targetId: target.id,
        operation: tool.operationCategory,
        decision: 'deny',
        reasonCode: capReport.availability,
        outcome: 'blocked',
        message: `Tool "${tool.id}" blocked: ${capReport.reason}`,
      });
      throw new OperationsManagerError(
        capReport.availability === 'dependency-missing'
          ? 'TOOL_DEPENDENCY_MISSING'
          : capReport.availability === 'policy-blocked'
            ? 'POLICY_DENIED'
            : capReport.availability === 'isolation-unverified'
              ? 'ISOLATION_VERIFICATION_FAILED'
              : 'TOOL_UNAVAILABLE',
        capReport.reason,
      );
    }

    const db = this.database.getConnection();
    const networkRow = db
      .prepare('SELECT provider_network_id, name, subnet_cidr, isolation_mode, state FROM lab_networks WHERE lab_id = ?')
      .get(lab.id) as
      | {
          provider_network_id: string | null;
          name: string;
          subnet_cidr: string;
          isolation_mode: string;
          state: string;
        }
      | undefined;

    if (
      !networkRow ||
      networkRow.isolation_mode !== 'isolated-internal' ||
      networkRow.state !== 'active'
    ) {
      throw new OperationsManagerError(
        'ISOLATION_VERIFICATION_FAILED',
        'Lab internal isolated network is missing or inactive.',
      );
    }

    const scope = this.scopePolicy.getScopeForLab(lab.id);
    if (!scope || scope.status !== 'active') {
      throw new OperationsManagerError(
        'POLICY_DENIED',
        `No active scope policy exists for lab "${lab.name}".`,
      );
    }

    const requestedPort = this.extractPrimaryPort(input.toolId, validatedParams.data);
    const requestedSubnetCidr =
      input.toolId === 'network-discovery'
        ? typeof validatedParams.data['subnetCidr'] === 'string'
          ? validatedParams.data['subnetCidr']
          : networkRow.subnet_cidr
        : undefined;

    if (requestedSubnetCidr !== undefined && !isCidrSubsetOf(requestedSubnetCidr, networkRow.subnet_cidr)) {
      const msg = `Discovery subnet CIDR "${requestedSubnetCidr}" exceeds the lab's isolated subnet "${networkRow.subnet_cidr}".`;
      this.audit.record({
        eventType: 'tool.blocked',
        actor: 'operations-manager',
        labId: lab.id,
        targetId: target.id,
        operation: tool.operationCategory,
        decision: 'deny',
        reasonCode: 'DENY_NETWORK_OUT_OF_SCOPE',
        outcome: 'blocked',
        message: msg,
      });
      throw new OperationsManagerError('SCOPE_VIOLATION', msg);
    }

    const scopeCheck = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: tool.operationCategory,
      expectedTopologyRevision: lab.topologyRevision,
      expectedTargetIdentityRevision: target.identityRevision,
      requestedPort,
      requestedSubnetCidr,
    });
    if (!scopeCheck.allowed) {
      this.audit.record({
        eventType: 'tool.blocked',
        actor: 'operations-manager',
        labId: lab.id,
        targetId: target.id,
        operation: tool.operationCategory,
        decision: 'deny',
        reasonCode: scopeCheck.reasonCode,
        outcome: 'blocked',
        message: scopeCheck.explanation,
      });
      throw new OperationsManagerError('SCOPE_VIOLATION', scopeCheck.explanation);
    }

    // Double-check every port for service-enumeration against scope & target allowlists.
    if (input.toolId === 'service-enumeration') {
      const ports = validatedParams.data['ports'] as number[];
      for (const port of ports) {
        const portCheck = this.scopePolicy.evaluate({
          labId: lab.id,
          targetId: target.id,
          operation: tool.operationCategory,
          expectedTopologyRevision: lab.topologyRevision,
          expectedTargetIdentityRevision: target.identityRevision,
          requestedPort: port,
        });
        if (!portCheck.allowed) {
          throw new OperationsManagerError('SCOPE_VIOLATION', portCheck.explanation);
        }
      }
    }

    const expectedEffect = `Run bounded "${tool.displayName}" strictly inside owned lab "${lab.name}" targeting "${target.name}" (${target.ipAddress ?? target.hostname ?? target.id}).`;
    const submitted = await this.broker.submitJob({
      labId: lab.id,
      targetId: target.id,
      operation: tool.operationCategory,
      parameters: {
        toolId: tool.id,
        params: validatedParams.data,
        ...(requestedPort !== undefined ? { requestedPort } : {}),
        ...(requestedSubnetCidr !== undefined ? { requestedSubnetCidr } : {}),
      },
      ...(requestedPort !== undefined ? { requestedPort } : {}),
      ...(requestedSubnetCidr !== undefined ? { requestedSubnetCidr } : {}),
      initiatedBy: 'user',
      expectedEffect,
      riskLevel: tool.defaultRiskLevel,
      reversible: 'yes',
      resourcePolicy: {
        timeoutMs: tool.maxTimeoutMs,
        maxOutputBytes: tool.maxOutputBytes,
      },
      requiresApproval: true,
    });

    if (!submitted.approval || !submitted.approvalToken) {
      throw new OperationsManagerError(
        'APPROVAL_INVALID_STATE',
        'Execution Broker did not issue a single-use approval ticket.',
      );
    }

    const runId = generateSecureId('opr');
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO operational_runs (
        id, job_id, approval_id, lab_id, target_id, tool_id, operation_category,
        parameters_json, status, confidence, execution_truth,
        topology_revision, target_identity_revision, structured_result_json,
        raw_output, output_truncated, summary, error_message,
        started_at, completed_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ready', 'inconclusive', 'not-executed', ?, ?, NULL, '', 0, NULL, NULL, NULL, NULL, ?, ?)
    `).run(
      runId,
      submitted.job.id,
      submitted.approval.id,
      lab.id,
      target.id,
      tool.id,
      tool.operationCategory,
      JSON.stringify(validatedParams.data),
      lab.topologyRevision,
      target.identityRevision,
      now,
      now,
    );

    this.pendingTokens.set(submitted.approval.id, submitted.approvalToken);
    this.runIdByJobId.set(submitted.job.id, runId);

    this.audit.record({
      eventType: 'tool.requested',
      actor: 'local-user',
      jobId: submitted.job.id,
      approvalId: submitted.approval.id,
      labId: lab.id,
      targetId: target.id,
      operation: tool.operationCategory,
      decision: 'info',
      outcome: 'awaiting_approval',
      message: `Requested approval-gated "${tool.displayName}" run "${runId}".`,
    });

    const scopeSummary = `Lab ${lab.name} | CIDR: ${scope.allowedCidrs.join(', ')} | Ports: ${
      scope.allowedPorts.length > 0 ? scope.allowedPorts.join(', ') : 'target-scoped'
    }`;

    return {
      runId,
      jobId: submitted.job.id,
      approvalId: submitted.approval.id,
      labId: lab.id,
      labName: lab.name,
      targetId: target.id,
      targetName: target.name,
      toolId: tool.id,
      toolDisplayName: tool.displayName,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      riskLevel: submitted.approval.summary.riskLevel,
      expectedEffect,
      scopeSummary: scopeSummary.slice(0, 500),
      expiresAt: submitted.approval.expiresAt,
    };
  }

  async confirmOperation(
    input: ConfirmOperationInput,
    actor = 'local-user',
  ): Promise<OperationalRunDetail> {
    const row = this.getRunRow(input.runId);
    if (!row) {
      throw new OperationsManagerError('OPERATION_NOT_FOUND', `Operational run "${input.runId}" not found.`);
    }
    if (row.job_id !== input.jobId || row.approval_id !== input.approvalId) {
      throw new OperationsManagerError(
        'APPROVAL_MISMATCH',
        'Approval or job identifier does not match this operational run.',
      );
    }

    if (input.decision === 'deny') {
      this.pendingTokens.delete(input.approvalId);
      this.runIdByJobId.delete(input.jobId);
      this.broker.decideApproval(
        {
          approvalId: input.approvalId,
          decision: 'deny',
          reason: input.reason ?? 'User denied operational tool request.',
        },
        actor,
      );
      this.updateRunStatus(row.id, 'cancelled', {
        errorMessage: input.reason ?? 'Denied by user before execution.',
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'tool.cancelled',
        actor,
        jobId: input.jobId,
        approvalId: input.approvalId,
        labId: row.lab_id,
        targetId: row.target_id,
        operation: row.operation_category,
        decision: 'deny',
        outcome: 'denied',
        message: `User denied operational run "${row.id}" (${row.tool_id}).`,
      });
      return this.getOperation(row.id);
    }

    const rawToken = this.pendingTokens.get(input.approvalId);
    if (!rawToken) {
      throw new OperationsManagerError(
        'APPROVAL_EXPIRED',
        'Single-use approval token is unavailable (expired, consumed, or app restarted).',
      );
    }
    this.pendingTokens.delete(input.approvalId);

    // Revalidate that revisions did not drift between request and confirmation.
    const lab = this.identity.getLab(row.lab_id);
    const target = this.identity.getTarget(row.target_id);
    if (
      !lab ||
      !target ||
      lab.topologyRevision !== row.topology_revision ||
      target.identityRevision !== row.target_identity_revision
    ) {
      this.runIdByJobId.delete(input.jobId);
      this.updateRunStatus(row.id, 'blocked', {
        errorMessage: 'Lab topology or target revision changed after approval was requested.',
        completedAt: new Date().toISOString(),
      });
      throw new OperationsManagerError(
        'APPROVAL_MISMATCH',
        'Lab topology or target revision changed after request. Submit a fresh operation.',
      );
    }

    this.broker.decideApproval({ approvalId: input.approvalId, decision: 'grant' }, actor);
    this.updateRunStatus(row.id, 'queued');

    let result;
    try {
      result = await this.broker.executeAuthorisedJob({
        jobId: input.jobId,
        approvalId: input.approvalId,
        approvalToken: rawToken,
      });
    } catch (err) {
      this.runIdByJobId.delete(input.jobId);
      const errMsg = err instanceof Error ? err.message : 'Execution rejected by broker.';
      this.updateRunStatus(row.id, 'blocked', {
        errorMessage: errMsg,
        completedAt: new Date().toISOString(),
      });
      throw err;
    }

    this.runIdByJobId.delete(input.jobId);

    const updated = this.getRunRow(row.id);
    if (updated && (updated.status === 'queued' || updated.status === 'running')) {
      const mappedStatus: OperationStatus =
        result.job.state === 'cancelled'
          ? 'cancelled'
          : result.job.state === 'timed_out'
            ? 'timed-out'
            : result.job.state === 'completed'
              ? 'completed'
              : 'failed';
      this.updateRunStatus(row.id, mappedStatus, {
        errorMessage: result.job.failureReason,
        completedAt: new Date().toISOString(),
      });
    }

    return this.getOperation(row.id);
  }

  async cancelOperation(
    input: CancelOperationInput,
    actor = 'local-user',
  ): Promise<OperationalRunSummary> {
    const row = this.getRunRow(input.runId);
    if (!row) {
      throw new OperationsManagerError('OPERATION_NOT_FOUND', `Operational run "${input.runId}" not found.`);
    }
    if (row.approval_id) {
      this.pendingTokens.delete(row.approval_id);
    }
    if (row.job_id) {
      try {
        await this.broker.cancelJob(
          row.job_id,
          input.reason ?? 'Cancelled by user.',
          actor,
        );
      } catch {
        // Job may already be in terminal state; run row check handles honestly below.
      }
    }
    if (row.status === 'ready' || row.status === 'queued' || row.status === 'running') {
      this.updateRunStatus(row.id, 'cancelled', {
        errorMessage: input.reason ?? 'Cancelled by user.',
        completedAt: new Date().toISOString(),
      });
      this.audit.record({
        eventType: 'tool.cancelled',
        actor,
        jobId: row.job_id,
        labId: row.lab_id,
        targetId: row.target_id,
        operation: row.operation_category,
        decision: 'info',
        outcome: 'cancelled',
        message: `Cancelled operational run "${row.id}" (${row.tool_id}).`,
      });
    }
    return this.getOperationSummary(row.id);
  }

  private async executeToolFromBroker(
    ctx: AdapterExecutionContext,
  ): Promise<AdapterExecutionResult> {
    const runId = this.runIdByJobId.get(ctx.jobId);
    const toolId = ctx.parameters['toolId'] as ToolId | undefined;
    const rawParams = (ctx.parameters['params'] as Record<string, unknown> | undefined) ?? {};

    if (!runId || !toolId || !this.registry.hasTool(toolId)) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Missing or unregistered operational tool descriptor.',
      };
    }

    const row = this.getRunRow(runId);
    if (!row) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Operational run "${runId}" missing from database.`,
      };
    }

    const startedAt = new Date().toISOString();
    this.updateRunStatus(runId, 'running', { startedAt });
    this.audit.record({
      eventType: 'tool.started',
      actor: 'operations-manager',
      jobId: ctx.jobId,
      labId: ctx.lab.id,
      targetId: ctx.target.id,
      operation: ctx.operation,
      decision: 'allow',
      outcome: 'running',
      message: `Started bounded operational tool "${toolId}" (run "${runId}").`,
    });

    const db = this.database.getConnection();
    const networkRow = db
      .prepare('SELECT provider_network_id, name, subnet_cidr, isolation_mode, state FROM lab_networks WHERE lab_id = ?')
      .get(ctx.lab.id) as
      | {
          provider_network_id: string | null;
          name: string;
          subnet_cidr: string;
          isolation_mode: string;
          state: string;
        }
      | undefined;

    if (
      !networkRow ||
      networkRow.isolation_mode !== 'isolated-internal' ||
      networkRow.state !== 'active'
    ) {
      const reason = 'Lab internal isolated network could not be verified.';
      this.updateRunStatus(runId, 'blocked', {
        errorMessage: reason,
        completedAt: new Date().toISOString(),
      });
      return { success: false, executionTruth: 'not-executed', exitCode: null, failureReason: reason };
    }

    if (!ctx.target.providerRef || typeof this.provider.runScopedOperation !== 'function') {
      const reason = 'Target container reference or scoped provider capability is unavailable.';
      this.updateRunStatus(runId, 'unavailable', {
        confidence: 'unavailable',
        errorMessage: reason,
        completedAt: new Date().toISOString(),
      });
      return { success: false, executionTruth: 'not-executed', exitCode: null, failureReason: reason };
    }

    const scope = this.scopePolicy.getScopeForLab(ctx.lab.id);
    if (!scope || scope.status !== 'active') {
      const reason = 'Lab scope policy is no longer active.';
      this.updateRunStatus(runId, 'blocked', {
        errorMessage: reason,
        completedAt: new Date().toISOString(),
      });
      return { success: false, executionTruth: 'not-executed', exitCode: null, failureReason: reason };
    }

    const requestedPort =
      typeof ctx.parameters['requestedPort'] === 'number'
        ? ctx.parameters['requestedPort']
        : this.extractPrimaryPort(toolId, rawParams);
    const requestedSubnetCidr =
      toolId === 'network-discovery'
        ? typeof ctx.parameters['requestedSubnetCidr'] === 'string'
          ? ctx.parameters['requestedSubnetCidr']
          : typeof rawParams['subnetCidr'] === 'string'
            ? rawParams['subnetCidr']
            : networkRow.subnet_cidr
        : undefined;

    if (
      requestedSubnetCidr !== undefined &&
      !isCidrSubsetOf(requestedSubnetCidr, networkRow.subnet_cidr)
    ) {
      const reason = `Discovery subnet CIDR "${requestedSubnetCidr}" exceeds lab isolated subnet "${networkRow.subnet_cidr}".`;
      this.updateRunStatus(runId, 'blocked', {
        errorMessage: reason,
        completedAt: new Date().toISOString(),
      });
      return { success: false, executionTruth: 'not-executed', exitCode: null, failureReason: reason };
    }

    const policyCheck = this.scopePolicy.evaluate({
      labId: ctx.lab.id,
      targetId: ctx.target.id,
      operation: ctx.operation,
      expectedTopologyRevision: row.topology_revision,
      expectedTargetIdentityRevision: row.target_identity_revision,
      requestedPort,
      requestedSubnetCidr,
    });
    if (!policyCheck.allowed) {
      this.updateRunStatus(runId, 'blocked', {
        errorMessage: policyCheck.explanation,
        completedAt: new Date().toISOString(),
      });
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: policyCheck.explanation,
      };
    }

    if (toolId === 'service-enumeration') {
      const ports = Array.isArray(rawParams['ports']) ? rawParams['ports'] : [];
      for (const port of ports) {
        if (typeof port !== 'number') continue;
        const portCheck = this.scopePolicy.evaluate({
          labId: ctx.lab.id,
          targetId: ctx.target.id,
          operation: ctx.operation,
          expectedTopologyRevision: row.topology_revision,
          expectedTargetIdentityRevision: row.target_identity_revision,
          requestedPort: port,
        });
        if (!portCheck.allowed) {
          this.updateRunStatus(runId, 'blocked', {
            errorMessage: portCheck.explanation,
            completedAt: new Date().toISOString(),
          });
          return {
            success: false,
            executionTruth: 'not-executed',
            exitCode: null,
            failureReason: portCheck.explanation,
          };
        }
      }
    }

    const targetIp = ctx.target.ipAddress;
    if (!targetIp) {
      const reason = 'Target has no assigned private lab IP address.';
      this.updateRunStatus(runId, 'blocked', {
        errorMessage: reason,
        completedAt: new Date().toISOString(),
      });
      return { success: false, executionTruth: 'not-executed', exitCode: null, failureReason: reason };
    }

    let invocation;
    try {
      invocation = buildToolInvocation({
        toolId,
        params: rawParams,
        targetIp,
        targetHostname: ctx.target.hostname,
        labSubnetCidr: networkRow.subnet_cidr,
        allowedCidrs: scope.allowedCidrs,
        allowedHostnames: scope.allowedHostnames,
        allowedPorts:
          scope.allowedPorts.length > 0 ? scope.allowedPorts : ctx.target.allowedPorts,
      });
    } catch (err) {
      const reason = err instanceof Error ? redactString(err.message) : 'Invalid tool invocation.';
      this.updateRunStatus(runId, 'blocked', {
        errorMessage: reason,
        completedAt: new Date().toISOString(),
      });
      return { success: false, executionTruth: 'not-executed', exitCode: null, failureReason: reason };
    }

    const execResult = await this.provider.runScopedOperation({
      labId: ctx.lab.id,
      targetId: ctx.target.id,
      providerResourceId: ctx.target.providerRef,
      networkIdOrName: networkRow.provider_network_id ?? networkRow.name,
      argv: invocation.argv,
      timeoutMs: Math.min(invocation.timeoutMs, ctx.resourcePolicy.timeoutMs),
      maxOutputBytes: Math.min(invocation.maxOutputBytes, ctx.resourcePolicy.maxOutputBytes),
      signal: ctx.signal,
    });

    const completedAt = new Date().toISOString();
    const rawCombined = redactSecretsText(
      [execResult.stdout, execResult.stderr].filter((s) => s.length > 0).join('\n--- stderr ---\n'),
    ).slice(0, 32_768);

    if (execResult.cancelled) {
      this.updateRunStatus(runId, 'cancelled', {
        executionTruth: execResult.executionTruth,
        rawOutput: rawCombined,
        outputTruncated: execResult.truncated,
        errorMessage: 'Operation cancelled.',
        completedAt,
      });
      this.audit.record({
        eventType: 'tool.cancelled',
        actor: 'operations-manager',
        jobId: ctx.jobId,
        labId: ctx.lab.id,
        targetId: ctx.target.id,
        operation: ctx.operation,
        decision: 'info',
        outcome: 'cancelled',
        message: `Cancelled "${toolId}" run "${runId}".`,
      });
      return {
        success: false,
        executionTruth: execResult.executionTruth,
        exitCode: execResult.exitCode,
        failureReason: 'Operation cancelled.',
      };
    }

    if (execResult.timedOut) {
      this.updateRunStatus(runId, 'timed-out', {
        executionTruth: execResult.executionTruth,
        rawOutput: rawCombined,
        outputTruncated: execResult.truncated,
        errorMessage: 'Operation exceeded bounded timeout.',
        completedAt,
      });
      this.audit.record({
        eventType: 'tool.timed_out',
        actor: 'operations-manager',
        jobId: ctx.jobId,
        labId: ctx.lab.id,
        targetId: ctx.target.id,
        operation: ctx.operation,
        decision: 'error',
        outcome: 'timed-out',
        message: `Timed out "${toolId}" run "${runId}".`,
      });
      return {
        success: false,
        executionTruth: execResult.executionTruth,
        exitCode: execResult.exitCode,
        failureReason: 'Operation exceeded bounded timeout.',
      };
    }

    if (execResult.missingExecutable) {
      const reason = `Required in-container tool "${execResult.missingExecutable}" is missing. KYJI never auto-installs packages inside containers.`;
      this.updateRunStatus(runId, 'unavailable', {
        confidence: 'unavailable',
        executionTruth: execResult.executionTruth,
        rawOutput: rawCombined,
        outputTruncated: execResult.truncated,
        summary: reason,
        errorMessage: reason,
        completedAt,
      });
      this.audit.record({
        eventType: 'tool.failed',
        actor: 'operations-manager',
        jobId: ctx.jobId,
        labId: ctx.lab.id,
        targetId: ctx.target.id,
        operation: ctx.operation,
        decision: 'error',
        reasonCode: 'dependency-missing',
        outcome: 'unavailable',
        message: reason,
        metadata: { missingDependency: execResult.missingExecutable },
      });
      return {
        success: false,
        executionTruth: execResult.executionTruth,
        exitCode: execResult.exitCode,
        failureReason: reason,
      };
    }

    const parsed = invocation.parse(execResult);

    if (parsed.missingDependency) {
      const reason = `Required in-container tool "${parsed.missingDependency}" is missing. KYJI never auto-installs packages inside containers.`;
      this.updateRunStatus(runId, 'unavailable', {
        confidence: 'unavailable',
        executionTruth: execResult.executionTruth,
        structuredResultJson: JSON.stringify(parsed.structured),
        rawOutput: rawCombined,
        outputTruncated: execResult.truncated,
        summary: parsed.summary,
        errorMessage: reason,
        completedAt,
      });
      this.audit.record({
        eventType: 'tool.failed',
        actor: 'operations-manager',
        jobId: ctx.jobId,
        labId: ctx.lab.id,
        targetId: ctx.target.id,
        operation: ctx.operation,
        decision: 'error',
        reasonCode: 'dependency-missing',
        outcome: 'unavailable',
        message: reason,
        metadata: { missingDependency: parsed.missingDependency },
      });
      return {
        success: false,
        executionTruth: execResult.executionTruth,
        exitCode: execResult.exitCode,
        failureReason: reason,
      };
    }

    const isTlsNegotiationFailureObservation =
      !execResult.ok &&
      (parsed.structured.kind === 'http-inspection' ||
        parsed.structured.kind === 'web-security-check') &&
      parsed.structured.tlsStatus === 'negotiation-failed';

    if (!execResult.ok && !isTlsNegotiationFailureObservation) {
      const reason = execResult.failureReason ?? `Tool "${toolId}" exited with error.`;
      this.updateRunStatus(runId, 'failed', {
        confidence: 'inconclusive',
        executionTruth: execResult.executionTruth,
        rawOutput: rawCombined,
        outputTruncated: execResult.truncated,
        errorMessage: reason,
        completedAt,
      });
      this.audit.record({
        eventType: 'tool.failed',
        actor: 'operations-manager',
        jobId: ctx.jobId,
        labId: ctx.lab.id,
        targetId: ctx.target.id,
        operation: ctx.operation,
        decision: 'error',
        outcome: 'failed',
        message: `Tool "${toolId}" run "${runId}" failed: ${reason}`,
      });
      return {
        success: false,
        executionTruth: execResult.executionTruth,
        exitCode: execResult.exitCode,
        failureReason: reason,
      };
    }

    this.persistDiscoveries(ctx.lab.id, ctx.target.id, runId, parsed.structured, completedAt);

    const evidence = this.evidenceStore.record({
      runId,
      labId: ctx.lab.id,
      targetId: ctx.target.id,
      toolId,
      evidenceType: evidenceTypeForTool(toolId),
      confidence: parsed.confidence,
      summary: parsed.summary,
      payload: parsed.structured,
    });

    this.audit.record({
      eventType: 'tool.evidence_created',
      actor: 'operations-manager',
      jobId: ctx.jobId,
      labId: ctx.lab.id,
      targetId: ctx.target.id,
      operation: ctx.operation,
      decision: 'info',
      outcome: 'recorded',
      message: `Recorded redacted evidence "${evidence.id}" (${evidence.contentHash.slice(0, 12)}…) for "${toolId}".`,
    });

    const finalStatus: OperationStatus =
      parsed.confidence === 'inconclusive' ? 'inconclusive' : 'completed';

    this.updateRunStatus(runId, finalStatus, {
      confidence: parsed.confidence,
      executionTruth: execResult.executionTruth,
      structuredResultJson: JSON.stringify(parsed.structured),
      rawOutput: rawCombined,
      outputTruncated: execResult.truncated,
      summary: parsed.summary,
      errorMessage: null,
      completedAt,
    });

    this.audit.record({
      eventType: 'tool.completed',
      actor: 'operations-manager',
      jobId: ctx.jobId,
      labId: ctx.lab.id,
      targetId: ctx.target.id,
      operation: ctx.operation,
      decision: 'allow',
      outcome: finalStatus,
      message: parsed.summary,
    });

    return {
      success: true,
      executionTruth: execResult.executionTruth,
      exitCode: execResult.exitCode ?? 0,
    };
  }

  private persistDiscoveries(
    labId: string,
    targetId: string,
    runId: string,
    structured: StructuredToolResult,
    observedAt: string,
  ): void {
    const db = this.database.getConnection();
    if (structured.kind === 'network-discovery') {
      const stmt = db.prepare(`
        INSERT INTO discovered_hosts (
          id, lab_id, run_id, ip_address, hostname, reachable, probe_outcome, latency_ms, method, observed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(lab_id, ip_address) DO UPDATE SET
          run_id = excluded.run_id,
          hostname = COALESCE(excluded.hostname, discovered_hosts.hostname),
          reachable = excluded.reachable,
          probe_outcome = excluded.probe_outcome,
          latency_ms = excluded.latency_ms,
          method = excluded.method,
          observed_at = excluded.observed_at
      `);
      for (const host of structured.hosts) {
        stmt.run(
          generateSecureId('hst'),
          labId,
          runId,
          host.ipAddress,
          host.hostname,
          host.reachable ? 1 : 0,
          host.probeOutcome,
          host.latencyMs,
          host.method,
          observedAt,
        );
      }
    } else if (structured.kind === 'service-enumeration') {
      const stmt = db.prepare(`
        INSERT INTO observed_services (
          id, lab_id, target_id, run_id, ip_address, port, protocol, state, service_name, banner, observed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(lab_id, ip_address, port, protocol) DO UPDATE SET
          run_id = excluded.run_id,
          target_id = excluded.target_id,
          state = excluded.state,
          service_name = COALESCE(excluded.service_name, observed_services.service_name),
          banner = COALESCE(excluded.banner, observed_services.banner),
          observed_at = excluded.observed_at
      `);
      for (const svc of structured.services) {
        stmt.run(
          generateSecureId('svc'),
          labId,
          targetId,
          runId,
          svc.ipAddress,
          svc.port,
          svc.protocol,
          svc.state,
          svc.serviceName,
          svc.banner,
          observedAt,
        );
      }
    }
  }

  listOperations(query?: OperationsQuery): OperationalRunSummary[] {
    const db = this.database.getConnection();
    const clauses: string[] = [];
    const params: Array<string | number> = [];
    if (query?.labId) {
      clauses.push('r.lab_id = ?');
      params.push(query.labId);
    }
    if (query?.toolId) {
      clauses.push('r.tool_id = ?');
      params.push(query.toolId);
    }
    if (query?.status) {
      clauses.push('r.status = ?');
      params.push(query.status);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(query?.limit ?? 50, 1), 100);
    params.push(limit);

    const rows = db
      .prepare(`
        SELECT r.*, (SELECT COUNT(*) FROM operational_evidence e WHERE e.run_id = r.id) AS evidence_count
          FROM operational_runs r
         ${where}
         ORDER BY r.created_at DESC
         LIMIT ?
      `)
      .all(...params) as Array<OperationalRunRow & { evidence_count: number }>;

    return rows.map((row) => this.mapSummaryRow(row, row.evidence_count));
  }

  getOperation(runId: string): OperationalRunDetail {
    const row = this.getRunRow(runId);
    if (!row) {
      throw new OperationsManagerError('OPERATION_NOT_FOUND', `Operational run "${runId}" not found.`);
    }
    const evidence = this.evidenceStore.list({ runId });
    let structuredResult: StructuredToolResult | null = null;
    if (row.structured_result_json) {
      try {
        structuredResult = JSON.parse(row.structured_result_json) as StructuredToolResult;
      } catch {
        structuredResult = null;
      }
    }
    return {
      ...this.mapSummaryRow(row, evidence.length),
      parametersJson: row.parameters_json,
      structuredResult,
      rawOutput: row.raw_output,
      evidence,
    };
  }

  getOperationSummary(runId: string): OperationalRunSummary {
    const row = this.getRunRow(runId);
    if (!row) {
      throw new OperationsManagerError('OPERATION_NOT_FOUND', `Operational run "${runId}" not found.`);
    }
    const evidence = this.evidenceStore.list({ runId });
    return this.mapSummaryRow(row, evidence.length);
  }

  listEvidence(query?: OperationEvidenceQuery): OperationEvidenceRecord[] {
    return this.evidenceStore.list(query);
  }

  listDiscoveries(query?: DiscoveriesQuery): LabDiscoveriesReport {
    const db = this.database.getConnection();
    const labId = query?.labId ?? null;
    const hostsRows = labId
      ? (db
          .prepare('SELECT * FROM discovered_hosts WHERE lab_id = ? ORDER BY observed_at DESC')
          .all(labId) as Array<{
          id: string;
          lab_id: string;
          run_id: string;
          ip_address: string;
          hostname: string | null;
          reachable: number;
          probe_outcome: ProbeOutcome;
          latency_ms: number | null;
          method: string;
          observed_at: string;
        }>)
      : (db
          .prepare('SELECT * FROM discovered_hosts ORDER BY observed_at DESC LIMIT 200')
          .all() as Array<{
          id: string;
          lab_id: string;
          run_id: string;
          ip_address: string;
          hostname: string | null;
          reachable: number;
          probe_outcome: ProbeOutcome;
          latency_ms: number | null;
          method: string;
          observed_at: string;
        }>);

    const servicesRows = labId
      ? (db
          .prepare('SELECT * FROM observed_services WHERE lab_id = ? ORDER BY observed_at DESC')
          .all(labId) as Array<{
          id: string;
          lab_id: string;
          target_id: string | null;
          run_id: string;
          ip_address: string;
          port: number;
          protocol: 'tcp' | 'udp';
          state: 'open' | 'closed' | 'filtered' | 'unknown';
          service_name: string | null;
          banner: string | null;
          observed_at: string;
        }>)
      : (db
          .prepare('SELECT * FROM observed_services ORDER BY observed_at DESC LIMIT 200')
          .all() as Array<{
          id: string;
          lab_id: string;
          target_id: string | null;
          run_id: string;
          ip_address: string;
          port: number;
          protocol: 'tcp' | 'udp';
          state: 'open' | 'closed' | 'filtered' | 'unknown';
          service_name: string | null;
          banner: string | null;
          observed_at: string;
        }>);

    return {
      labId,
      hosts: hostsRows.map((h) => ({
        id: h.id,
        labId: h.lab_id,
        runId: h.run_id,
        ipAddress: h.ip_address,
        hostname: h.hostname,
        reachable: h.reachable === 1,
        probeOutcome:
          h.probe_outcome ?? (h.reachable === 1 ? 'icmp-response-received' : 'no-icmp-response'),
        latencyMs: h.latency_ms,
        method: h.method,
        observedAt: h.observed_at,
      })),
      services: servicesRows.map((s) => ({
        id: s.id,
        labId: s.lab_id,
        targetId: s.target_id,
        runId: s.run_id,
        ipAddress: s.ip_address,
        port: s.port,
        protocol: s.protocol,
        state: s.state,
        serviceName: s.service_name,
        banner: s.banner,
        observedAt: s.observed_at,
      })),
      note: 'All entries originate solely from persisted operational tool runs in SQLite. Packet capture / PCAP analysis remains scheduled for Phase 8.',
    };
  }

  private extractPrimaryPort(toolId: ToolId, params: Record<string, unknown>): number | undefined {
    if (toolId === 'http-inspection' || toolId === 'web-security-check') {
      return typeof params['port'] === 'number' ? params['port'] : undefined;
    }
    if (toolId === 'dns-inspection') {
      return typeof params['resolverPort'] === 'number' ? params['resolverPort'] : undefined;
    }
    if (toolId === 'service-enumeration') {
      const ports = params['ports'];
      return Array.isArray(ports) && typeof ports[0] === 'number' ? ports[0] : undefined;
    }
    return undefined;
  }

  private getRunRow(id: string): OperationalRunRow | undefined {
    const db = this.database.getConnection();
    return db.prepare('SELECT * FROM operational_runs WHERE id = ?').get(id) as
      | OperationalRunRow
      | undefined;
  }

  private updateRunStatus(
    runId: string,
    status: OperationStatus,
    patch: {
      confidence?: FindingConfidence;
      executionTruth?: OperationalRunSummary['executionTruth'];
      structuredResultJson?: string | null;
      rawOutput?: string;
      outputTruncated?: boolean;
      summary?: string | null;
      errorMessage?: string | null;
      startedAt?: string | null;
      completedAt?: string | null;
    } = {},
  ): void {
    const db = this.database.getConnection();
    const sets: string[] = ['status = ?', 'updated_at = ?'];
    const values: Array<string | number | null> = [status, new Date().toISOString()];

    if (patch.confidence !== undefined) {
      sets.push('confidence = ?');
      values.push(patch.confidence);
    }
    if (patch.executionTruth !== undefined) {
      sets.push('execution_truth = ?');
      values.push(patch.executionTruth);
    }
    if (patch.structuredResultJson !== undefined) {
      sets.push('structured_result_json = ?');
      values.push(patch.structuredResultJson);
    }
    if (patch.rawOutput !== undefined) {
      sets.push('raw_output = ?');
      values.push(patch.rawOutput);
    }
    if (patch.outputTruncated !== undefined) {
      sets.push('output_truncated = ?');
      values.push(patch.outputTruncated ? 1 : 0);
    }
    if (patch.summary !== undefined) {
      sets.push('summary = ?');
      values.push(patch.summary);
    }
    if (patch.errorMessage !== undefined) {
      sets.push('error_message = ?');
      values.push(patch.errorMessage);
    }
    if (patch.startedAt !== undefined) {
      sets.push('started_at = ?');
      values.push(patch.startedAt);
    }
    if (patch.completedAt !== undefined) {
      sets.push('completed_at = ?');
      values.push(patch.completedAt);
    }

    values.push(runId);
    db.prepare(`UPDATE operational_runs SET ${sets.join(', ')} WHERE id = ?`).run(...values);
  }

  private mapSummaryRow(row: OperationalRunRow, evidenceCount: number): OperationalRunSummary {
    return {
      id: row.id,
      jobId: row.job_id,
      approvalId: row.approval_id,
      labId: row.lab_id,
      targetId: row.target_id,
      toolId: row.tool_id,
      operationCategory: row.operation_category,
      status: row.status,
      confidence: row.confidence,
      executionTruth: row.execution_truth,
      topologyRevision: row.topology_revision,
      targetIdentityRevision: row.target_identity_revision,
      outputTruncated: row.output_truncated === 1,
      summary: row.summary,
      errorMessage: row.error_message,
      evidenceCount,
      startedAt: row.started_at,
      completedAt: row.completed_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }
}
