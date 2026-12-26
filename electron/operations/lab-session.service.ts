import type { IpcErrorCode } from '@shared/contracts/errors';
import type {
  CloseLabSessionInput,
  ConfirmSessionCommandInput,
  ConfirmSessionCommandResult,
  ConfirmSessionOpenInput,
  ConfirmSessionOpenResult,
  LabSessionEvent,
  LabSessionSummary,
  ListLabSessionsQuery,
  RequestSessionCommandInput,
  RequestSessionCommandResult,
  RequestSessionOpenInput,
  SessionOpenApprovalTicket,
} from '@shared/contracts/operations';
import type { AdapterExecutionContext, AdapterExecutionResult } from '../execution/adapter';
import type { SecurityAuditService } from '../execution/audit.service';
import { BrokerError, type ExecutionBroker } from '../execution/broker.service';
import { generateSecureId } from '../execution/canonical';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import {
  verifyContainerIsolatedAttachment,
  verifyOwnershipLabels,
} from '../range/policy';
import type { LabProvider } from '../range/provider';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { PlatformExecutionAdapter } from './platform-execution-adapter';

export const SESSION_MAX_CONCURRENT = 2;
export const SESSION_LIFETIME_MS = 10 * 60 * 1000; // 10 minutes
export const SESSION_MAX_OUTPUT_BYTES = 65_536; // 64 KB per session

/**
 * Strictly allowlisted read-only diagnostic commands permitted inside an isolated
 * lab container session.
 *
 * Security invariants:
 * - This is NOT a Windows host shell or generic PTY.
 * - Arbitrary binaries, shell metacharacters, piping, redirection, and mutating
 *   commands are explicitly rejected.
 * - Every session open AND every command executes strictly through `ExecutionBroker`
 *   with active `ScopePolicyService` enforcement and single-use request-bound approvals.
 */
export const ALLOWED_SESSION_COMMANDS: Readonly<Record<string, readonly string[]>> = {
  whoami: ['whoami'],
  id: ['id'],
  pwd: ['pwd'],
  hostname: ['hostname'],
  uname: ['uname', '-a'],
  date: ['date', '-u'],
  ps: ['ps', '-ef'],
  ip: ['ip', 'addr'],
  ss: ['ss', '-tuln'],
  ls: ['ls', '-la', '/'],
};

export const ALLOWED_SESSION_COMMAND_NAMES: readonly string[] = Object.keys(ALLOWED_SESSION_COMMANDS);

export class LabSessionError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'LabSessionError';
    this.code = code;
  }
}

interface SessionRow {
  id: string;
  lab_id: string;
  target_id: string;
  target_name: string;
  container_ref: string;
  provider_id: string;
  state: LabSessionSummary['state'];
  topology_revision: number;
  output_bytes_used: number;
  max_output_bytes: number;
  expires_at: string;
  close_reason: string | null;
  created_at: string;
  closed_at: string | null;
}

function mapSessionRow(row: SessionRow): LabSessionSummary {
  return {
    id: row.id,
    labId: row.lab_id,
    targetId: row.target_id,
    targetName: row.target_name,
    containerRef: row.container_ref,
    providerId: row.provider_id,
    state: row.state,
    topologyRevision: row.topology_revision,
    outputBytesUsed: row.output_bytes_used,
    maxOutputBytes: row.max_output_bytes,
    expiresAt: row.expires_at,
    closeReason: row.close_reason,
    createdAt: row.created_at,
    closedAt: row.closed_at,
    allowedCommands: [...ALLOWED_SESSION_COMMAND_NAMES],
  };
}

export interface LabSessionDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly broker: ExecutionBroker;
  readonly provider: LabProvider;
  readonly audit: SecurityAuditService;
  readonly adapter: PlatformExecutionAdapter;
}

type PendingSessionOpenToken = {
  readonly approvalToken: string;
  readonly jobId: string;
  readonly labId: string;
  readonly targetId: string;
};

type PendingSessionCommandToken = {
  readonly approvalToken: string;
  readonly jobId: string;
  readonly sessionId: string;
  readonly command: string;
};

type BrokerSessionOutcome =
  | { readonly kind: 'opened'; readonly session: LabSessionSummary }
  | { readonly kind: 'command'; readonly session: LabSessionSummary; readonly event: LabSessionEvent };

/**
 * Isolated Lab Diagnostic Session Service (Phase 5 + Phase 5.1 Remediation).
 *
 * Security invariants:
 * - Zero unbrokered provider calls: EVERY session open and EVERY command must be
 *   authorized via `ScopePolicyService` (`operation: 'inspect'`) and executed
 *   strictly through `ExecutionBroker` with single-use request-bound approvals.
 * - Raw single-use approval tokens remain strictly in main-process memory.
 * - Verifies container ownership, running state, live single-network internal
 *   isolation, and topology/target identity revisions.
 * - Automatically invalidates/closes sessions on lab stop, restart, remove,
 *   expiry, scope revocation, or topology/target drift.
 * - Bounds lifetime (10 min), concurrency (2 active), and total output (64 KB).
 */
export class LabSessionService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly broker: ExecutionBroker;
  private readonly provider: LabProvider;
  private readonly audit: SecurityAuditService;

  private readonly pendingOpenTokens = new Map<string, PendingSessionOpenToken>();
  private readonly pendingCommandTokens = new Map<string, PendingSessionCommandToken>();
  private readonly brokerOutcomes = new Map<string, BrokerSessionOutcome>();

  constructor(deps: LabSessionDependencies) {
    this.database = deps.database;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.broker = deps.broker;
    this.provider = deps.provider;
    this.audit = deps.audit;

    deps.adapter.bindSessionHandler(
      (ctx) => this.executeSessionFromBroker(ctx),
      async () => ({
        verified: true,
        detail: 'Isolated diagnostic session executes bounded allowlisted commands inside owned containers.',
      }),
    );
  }

  reconcileOnStartup(): number {
    const db = this.database.getConnection();
    const activeRows = db
      .prepare("SELECT id, lab_id, target_id FROM lab_sessions WHERE state = 'active'")
      .all() as Array<{ id: string; lab_id: string; target_id: string }>;

    for (const row of activeRows) {
      this.markSessionClosed(row.id, 'invalidated', 'Session invalidated after application restart.');
      this.audit.record({
        eventType: 'session.invalidated',
        actor: 'session-service',
        labId: row.lab_id,
        targetId: row.target_id,
        decision: 'info',
        outcome: 'invalidated',
        message: `Invalidated stale lab session "${row.id}" during startup reconciliation.`,
      });
    }
    return activeRows.length;
  }

  invalidateForLab(labId: string, reason: string): number {
    const db = this.database.getConnection();
    const rows = db
      .prepare("SELECT id, target_id FROM lab_sessions WHERE lab_id = ? AND state = 'active'")
      .all(labId) as Array<{ id: string; target_id: string }>;

    for (const row of rows) {
      this.markSessionClosed(row.id, 'invalidated', reason);
      this.audit.record({
        eventType: 'session.invalidated',
        actor: 'session-service',
        labId,
        targetId: row.target_id,
        decision: 'info',
        outcome: 'invalidated',
        message: `Closed isolated lab session "${row.id}": ${reason}`,
      });
    }

    for (const [approvalId, pending] of this.pendingOpenTokens.entries()) {
      if (pending.labId === labId) {
        this.pendingOpenTokens.delete(approvalId);
      }
    }
    for (const [approvalId, pending] of this.pendingCommandTokens.entries()) {
      if (rows.some((r) => r.id === pending.sessionId)) {
        this.pendingCommandTokens.delete(approvalId);
      }
    }

    return rows.length;
  }

  invalidateAllOnShutdown(reason = 'Application shutting down.'): number {
    const db = this.database.getConnection();
    const rows = db
      .prepare("SELECT id, lab_id, target_id FROM lab_sessions WHERE state = 'active'")
      .all() as Array<{ id: string; lab_id: string; target_id: string }>;

    for (const row of rows) {
      this.markSessionClosed(row.id, 'invalidated', reason);
      this.audit.record({
        eventType: 'session.invalidated',
        actor: 'session-service',
        labId: row.lab_id,
        targetId: row.target_id,
        decision: 'info',
        outcome: 'invalidated',
        message: `Closed isolated lab session "${row.id}" on shutdown: ${reason}`,
      });
    }
    this.pendingOpenTokens.clear();
    this.pendingCommandTokens.clear();
    return rows.length;
  }

  private async verifyLiveIsolationAndOwnership(
    labId: string,
    targetId: string,
    providerRef: string,
  ): Promise<{ networkIdOrName: string }> {
    if (typeof this.provider.runScopedOperation !== 'function') {
      throw new LabSessionError(
        'PROVIDER_UNAVAILABLE',
        `Provider "${this.provider.displayName}" does not support isolated container sessions.`,
      );
    }

    const db = this.database.getConnection();
    const networkRow = db
      .prepare('SELECT provider_network_id, name, isolation_mode, state FROM lab_networks WHERE lab_id = ?')
      .get(labId) as
      | { provider_network_id: string | null; name: string; isolation_mode: string; state: string }
      | undefined;

    if (!networkRow || networkRow.isolation_mode !== 'isolated-internal' || networkRow.state !== 'active') {
      throw new LabSessionError(
        'ISOLATION_VERIFICATION_FAILED',
        'Cannot authorise session because lab internal network isolation is unverified or inactive.',
      );
    }

    const networkIdOrName = networkRow.provider_network_id ?? networkRow.name;
    const liveNetwork = await this.provider.inspectNetwork(networkIdOrName).catch(() => null);
    if (
      !liveNetwork ||
      !liveNetwork.internal ||
      !verifyOwnershipLabels(liveNetwork.labels, { labId, resourceType: 'network' })
    ) {
      throw new LabSessionError(
        'ISOLATION_VERIFICATION_FAILED',
        'Live provider inspection could not confirm owned internal network isolation.',
      );
    }

    const inspected = await this.provider.inspectTarget(providerRef).catch(() => null);
    if (!inspected || inspected.state !== 'running') {
      throw new LabSessionError(
        'TOOL_UNAVAILABLE',
        `Container "${providerRef}" is not running (reported: ${inspected?.state ?? 'missing'}).`,
      );
    }

    if (
      !verifyOwnershipLabels(inspected.labels, {
        labId,
        targetId,
        resourceType: 'container',
      })
    ) {
      throw new LabSessionError(
        'OWNERSHIP_UNVERIFIED',
        `Container "${inspected.name}" failed KYJI ownership verification.`,
      );
    }

    const attachmentCheck = verifyContainerIsolatedAttachment(inspected, liveNetwork, labId);
    if (!attachmentCheck.ok) {
      throw new LabSessionError('ISOLATION_VERIFICATION_FAILED', attachmentCheck.reason);
    }

    return { networkIdOrName };
  }

  async requestSessionOpen(
    input: RequestSessionOpenInput,
  ): Promise<SessionOpenApprovalTicket> {
    if (typeof this.provider.runScopedOperation !== 'function') {
      throw new LabSessionError(
        'PROVIDER_UNAVAILABLE',
        `Provider "${this.provider.displayName}" does not support isolated container sessions.`,
      );
    }

    const lab = this.identity.getLab(input.labId);
    if (!lab) {
      throw new LabSessionError('LAB_NOT_FOUND', `Lab "${input.labId}" was not found.`);
    }
    if (lab.lifecycleState !== 'running') {
      throw new LabSessionError(
        'TOOL_UNAVAILABLE',
        `Lab "${lab.name}" is in state "${lab.lifecycleState}". Sessions require a running isolated lab.`,
      );
    }

    const target = this.identity.getTarget(input.targetId);
    if (!target || target.labId !== lab.id) {
      throw new LabSessionError(
        'TARGET_NOT_FOUND',
        `Target "${input.targetId}" does not belong to lab "${lab.id}".`,
      );
    }
    if (!target.providerRef || target.lifecycleState !== 'ready') {
      throw new LabSessionError(
        'TOOL_UNAVAILABLE',
        `Target "${target.name}" is not ready for isolated session access.`,
      );
    }

    const db = this.database.getConnection();
    const activeCountRow = db
      .prepare("SELECT COUNT(*) as cnt FROM lab_sessions WHERE state = 'active'")
      .get() as { cnt: number };
    if (activeCountRow.cnt >= SESSION_MAX_CONCURRENT) {
      throw new LabSessionError(
        'SESSION_LIMIT_EXCEEDED',
        `Maximum concurrent isolated lab sessions (${SESSION_MAX_CONCURRENT}) reached. Close an existing session first.`,
      );
    }

    const policyDecision = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: 'inspect',
      expectedTopologyRevision: lab.topologyRevision,
      expectedTargetIdentityRevision: target.identityRevision,
    });
    if (!policyDecision.allowed) {
      this.audit.record({
        eventType: 'scope.denied',
        actor: 'session-service',
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        decision: 'deny',
        reasonCode: policyDecision.reasonCode,
        outcome: 'blocked',
        message: policyDecision.explanation,
      });
      throw new LabSessionError('POLICY_DENIED', policyDecision.explanation);
    }

    await this.verifyLiveIsolationAndOwnership(lab.id, target.id, target.providerRef);

    const expectedEffect = `Open bounded read-only diagnostic session inside owned lab container "${target.name}" (max 10 min, max 64 KB output).`;
    let submitted;
    try {
      submitted = await this.broker.submitJob({
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        parameters: {
          sessionAction: 'open-session',
        },
        initiatedBy: 'user',
        expectedEffect,
        riskLevel: 'low',
        reversible: 'yes',
        resourcePolicy: {
          timeoutMs: 8_000,
          maxOutputBytes: 4096,
        },
        requiresApproval: true,
      });
    } catch (error) {
      if (error instanceof BrokerError) {
        throw new LabSessionError(error.code, error.message);
      }
      throw error;
    }

    if (!submitted.approval || !submitted.approvalToken) {
      throw new LabSessionError(
        'APPROVAL_INVALID_STATE',
        'Execution Broker did not issue a single-use approval ticket for session open.',
      );
    }

    this.pendingOpenTokens.set(submitted.approval.id, {
      approvalToken: submitted.approvalToken,
      jobId: submitted.job.id,
      labId: lab.id,
      targetId: target.id,
    });

    const scope = this.scopePolicy.getScopeForLab(lab.id);
    const scopeSummary = scope
      ? `Lab ${lab.name} | CIDR: ${scope.allowedCidrs.join(', ')} | Op: inspect`
      : `Lab ${lab.name}`;

    return {
      jobId: submitted.job.id,
      approvalId: submitted.approval.id,
      labId: lab.id,
      labName: lab.name,
      targetId: target.id,
      targetName: target.name,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      riskLevel: submitted.approval.summary.riskLevel,
      expectedEffect,
      scopeSummary: scopeSummary.slice(0, 500),
      expiresAt: submitted.approval.expiresAt,
    };
  }

  async confirmSessionOpen(
    input: ConfirmSessionOpenInput,
    actor = 'local-user',
  ): Promise<ConfirmSessionOpenResult> {
    const pending = this.pendingOpenTokens.get(input.approvalId);
    if (!pending) {
      throw new LabSessionError(
        'APPROVAL_EXPIRED',
        'Single-use session open approval token is unavailable (expired, consumed, or app restarted).',
      );
    }
    if (pending.jobId !== input.jobId) {
      throw new LabSessionError(
        'APPROVAL_MISMATCH',
        'Job identifier does not match this session open approval.',
      );
    }

    if (input.decision === 'deny') {
      this.pendingOpenTokens.delete(input.approvalId);
      try {
        this.broker.decideApproval(
          {
            approvalId: input.approvalId,
            decision: 'deny',
            reason: input.reason ?? 'User denied diagnostic session request.',
          },
          actor,
        );
      } catch (error) {
        if (error instanceof BrokerError) {
          throw new LabSessionError(error.code, error.message);
        }
        throw error;
      }
      return {
        decision: 'denied',
        session: null,
        message: input.reason ?? 'Diagnostic session request denied by user.',
      };
    }

    this.pendingOpenTokens.delete(input.approvalId);

    const db = this.database.getConnection();
    const activeCountRow = db
      .prepare("SELECT COUNT(*) as cnt FROM lab_sessions WHERE state = 'active'")
      .get() as { cnt: number };
    if (activeCountRow.cnt >= SESSION_MAX_CONCURRENT) {
      throw new LabSessionError(
        'SESSION_LIMIT_EXCEEDED',
        `Maximum concurrent isolated lab sessions (${SESSION_MAX_CONCURRENT}) reached.`,
      );
    }

    try {
      this.broker.decideApproval({ approvalId: input.approvalId, decision: 'grant' }, actor);
      const execResult = await this.broker.executeAuthorisedJob({
        jobId: input.jobId,
        approvalId: input.approvalId,
        approvalToken: pending.approvalToken,
      });

      const outcome = this.brokerOutcomes.get(input.jobId);
      this.brokerOutcomes.delete(input.jobId);

      if (execResult.job.state !== 'completed' || !outcome || outcome.kind !== 'opened') {
        throw new LabSessionError(
          'TOOL_UNAVAILABLE',
          execResult.job.failureReason ?? 'Isolated lab session could not be opened.',
        );
      }

      return {
        decision: 'granted',
        session: outcome.session,
        message: `Opened isolated diagnostic session bound to ${outcome.session.targetName}.`,
      };
    } catch (error) {
      this.brokerOutcomes.delete(input.jobId);
      if (error instanceof LabSessionError) throw error;
      if (error instanceof BrokerError) {
        throw new LabSessionError(error.code, error.message);
      }
      throw new LabSessionError(
        'APPROVAL_INVALID_STATE',
        error instanceof Error ? error.message : 'Session open approval failed.',
      );
    }
  }

  async requestSessionCommand(
    input: RequestSessionCommandInput,
    actor = 'local-user',
  ): Promise<RequestSessionCommandResult> {
    const row = this.getSessionRow(input.sessionId);
    if (!row) {
      throw new LabSessionError('SESSION_NOT_FOUND', `Session "${input.sessionId}" was not found.`);
    }
    if (row.state !== 'active') {
      throw new LabSessionError(
        'SESSION_CLOSED',
        `Session "${row.id}" is no longer active (state: ${row.state}).`,
      );
    }

    if (Date.parse(row.expires_at) <= Date.now()) {
      this.markSessionClosed(row.id, 'expired', 'Session lifetime expired (10 min limit).');
      throw new LabSessionError('SESSION_CLOSED', 'Session lifetime expired. Open a new session.');
    }

    const lab = this.identity.getLab(row.lab_id);
    if (!lab || lab.lifecycleState !== 'running') {
      this.markSessionClosed(row.id, 'invalidated', 'Lab stopped or became unavailable.');
      throw new LabSessionError(
        'SESSION_CLOSED',
        'Session invalidated because the lab is no longer running.',
      );
    }

    if (lab.topologyRevision !== row.topology_revision) {
      this.markSessionClosed(row.id, 'invalidated', 'Lab topology or scope revision changed.');
      throw new LabSessionError(
        'SESSION_CLOSED',
        'Session invalidated because the lab topology or scope changed.',
      );
    }

    const target = this.identity.getTarget(row.target_id);
    if (!target || target.labId !== lab.id || !target.providerRef || target.lifecycleState !== 'ready') {
      this.markSessionClosed(row.id, 'invalidated', 'Target became unavailable or changed.');
      throw new LabSessionError(
        'SESSION_CLOSED',
        'Session invalidated because target is no longer ready.',
      );
    }

    const policyDecision = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: 'inspect',
      expectedTopologyRevision: row.topology_revision,
      expectedTargetIdentityRevision: target.identityRevision,
    });
    if (!policyDecision.allowed) {
      this.markSessionClosed(row.id, 'invalidated', policyDecision.explanation);
      this.audit.record({
        eventType: 'scope.denied',
        actor,
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        decision: 'deny',
        reasonCode: policyDecision.reasonCode,
        outcome: 'invalidated',
        message: policyDecision.explanation,
      });
      throw new LabSessionError('POLICY_DENIED', policyDecision.explanation);
    }

    const remainingBytes = Math.max(0, row.max_output_bytes - row.output_bytes_used);
    if (remainingBytes === 0) {
      this.markSessionClosed(row.id, 'closed', 'Session output ceiling (64 KB) reached.');
      throw new LabSessionError('SESSION_CLOSED', 'Session output ceiling reached.');
    }

    const normalized = input.command.trim();
    if (/[\0\r\n;|&$`<>\\]/.test(normalized)) {
      const evt = this.insertEvent(
        row.id,
        'rejected',
        normalized.slice(0, 200),
        'Rejected command containing shell metacharacters or control bytes.',
        null,
        false,
      );
      this.audit.record({
        eventType: 'session.command_submitted',
        actor,
        labId: row.lab_id,
        targetId: row.target_id,
        providerId: row.provider_id,
        decision: 'deny',
        outcome: 'rejected',
        message: `Rejected diagnostic session command containing metacharacters in "${row.id}".`,
      });
      return {
        status: 'rejected',
        session: this.getSessionOrThrow(row.id),
        ticket: null,
        event: evt,
      };
    }

    const argv = ALLOWED_SESSION_COMMANDS[normalized];
    if (!argv) {
      const evt = this.insertEvent(
        row.id,
        'rejected',
        normalized.slice(0, 200),
        `Command "${normalized}" is not in the isolated read-only allowlist (${ALLOWED_SESSION_COMMAND_NAMES.join(', ')}).`,
        null,
        false,
      );
      this.audit.record({
        eventType: 'session.command_submitted',
        actor,
        labId: row.lab_id,
        targetId: row.target_id,
        providerId: row.provider_id,
        decision: 'deny',
        outcome: 'rejected',
        message: `Rejected non-allowlisted diagnostic session command "${normalized}" in "${row.id}".`,
      });
      return {
        status: 'rejected',
        session: this.getSessionOrThrow(row.id),
        ticket: null,
        event: evt,
      };
    }

    await this.verifyLiveIsolationAndOwnership(lab.id, target.id, row.container_ref);

    const maxCommandBytes = Math.min(8192, Math.max(4096, remainingBytes));
    const expectedEffect = `Run allowlisted read-only command "${normalized}" inside owned lab container "${target.name}".`;
    let submitted;
    try {
      submitted = await this.broker.submitJob({
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        parameters: {
          sessionAction: 'command',
          sessionId: row.id,
          command: normalized,
        },
        initiatedBy: 'user',
        expectedEffect,
        riskLevel: 'low',
        reversible: 'yes',
        resourcePolicy: {
          timeoutMs: 8_000,
          maxOutputBytes: maxCommandBytes,
        },
        requiresApproval: true,
      });
    } catch (error) {
      if (error instanceof BrokerError) {
        throw new LabSessionError(error.code, error.message);
      }
      throw error;
    }

    if (!submitted.approval || !submitted.approvalToken) {
      throw new LabSessionError(
        'APPROVAL_INVALID_STATE',
        'Execution Broker did not issue a single-use approval ticket for session command.',
      );
    }

    this.pendingCommandTokens.set(submitted.approval.id, {
      approvalToken: submitted.approvalToken,
      jobId: submitted.job.id,
      sessionId: row.id,
      command: normalized,
    });

    const scope = this.scopePolicy.getScopeForLab(lab.id);
    const scopeSummary = scope
      ? `Lab ${lab.name} | CIDR: ${scope.allowedCidrs.join(', ')} | Session ${row.id}`
      : `Lab ${lab.name} | Session ${row.id}`;

    return {
      status: 'awaiting_approval',
      session: this.getSessionOrThrow(row.id),
      ticket: {
        sessionId: row.id,
        command: normalized,
        jobId: submitted.job.id,
        approvalId: submitted.approval.id,
        labId: lab.id,
        targetId: target.id,
        targetName: target.name,
        topologyRevision: lab.topologyRevision,
        targetIdentityRevision: target.identityRevision,
        riskLevel: submitted.approval.summary.riskLevel,
        expectedEffect,
        scopeSummary: scopeSummary.slice(0, 500),
        expiresAt: submitted.approval.expiresAt,
      },
      event: null,
    };
  }

  async confirmSessionCommand(
    input: ConfirmSessionCommandInput,
    actor = 'local-user',
  ): Promise<ConfirmSessionCommandResult> {
    const row = this.getSessionRow(input.sessionId);
    if (!row) {
      throw new LabSessionError('SESSION_NOT_FOUND', `Session "${input.sessionId}" was not found.`);
    }

    const pending = this.pendingCommandTokens.get(input.approvalId);
    if (!pending) {
      throw new LabSessionError(
        'APPROVAL_EXPIRED',
        'Single-use session command approval token is unavailable (expired, consumed, or app restarted).',
      );
    }
    if (pending.jobId !== input.jobId || pending.sessionId !== input.sessionId) {
      throw new LabSessionError(
        'APPROVAL_MISMATCH',
        'Job or session identifier does not match this command approval.',
      );
    }

    if (input.decision === 'deny') {
      this.pendingCommandTokens.delete(input.approvalId);
      try {
        this.broker.decideApproval(
          {
            approvalId: input.approvalId,
            decision: 'deny',
            reason: input.reason ?? 'User denied diagnostic session command.',
          },
          actor,
        );
      } catch (error) {
        if (error instanceof BrokerError) {
          throw new LabSessionError(error.code, error.message);
        }
        throw error;
      }
      const evt = this.insertEvent(
        row.id,
        'rejected',
        pending.command,
        input.reason ?? 'Command denied by user before execution.',
        null,
        false,
      );
      return {
        decision: 'denied',
        session: this.getSessionOrThrow(row.id),
        event: evt,
      };
    }

    this.pendingCommandTokens.delete(input.approvalId);

    if (row.state !== 'active') {
      throw new LabSessionError(
        'SESSION_CLOSED',
        `Session "${row.id}" is no longer active (state: ${row.state}).`,
      );
    }

    if (Date.parse(row.expires_at) <= Date.now()) {
      this.markSessionClosed(row.id, 'expired', 'Session lifetime expired (10 min limit).');
      throw new LabSessionError('SESSION_CLOSED', 'Session lifetime expired. Open a new session.');
    }

    const lab = this.identity.getLab(row.lab_id);
    if (!lab || lab.lifecycleState !== 'running' || lab.topologyRevision !== row.topology_revision) {
      this.markSessionClosed(
        row.id,
        'invalidated',
        'Lab stopped or topology/scope revision changed before command confirmation.',
      );
      throw new LabSessionError(
        'SESSION_CLOSED',
        'Session invalidated because lab state or topology revision changed.',
      );
    }

    const target = this.identity.getTarget(row.target_id);
    if (!target || target.lifecycleState !== 'ready' || !target.providerRef) {
      this.markSessionClosed(row.id, 'invalidated', 'Target became unavailable.');
      throw new LabSessionError('SESSION_CLOSED', 'Session invalidated because target is no longer ready.');
    }

    const policyDecision = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: 'inspect',
      expectedTopologyRevision: row.topology_revision,
      expectedTargetIdentityRevision: target.identityRevision,
    });
    if (!policyDecision.allowed) {
      this.markSessionClosed(row.id, 'invalidated', policyDecision.explanation);
      throw new LabSessionError('POLICY_DENIED', policyDecision.explanation);
    }

    try {
      this.broker.decideApproval({ approvalId: input.approvalId, decision: 'grant' }, actor);
      const execResult = await this.broker.executeAuthorisedJob({
        jobId: input.jobId,
        approvalId: input.approvalId,
        approvalToken: pending.approvalToken,
      });

      const outcome = this.brokerOutcomes.get(input.jobId);
      this.brokerOutcomes.delete(input.jobId);

      if (execResult.job.state !== 'completed' || !outcome || outcome.kind !== 'command') {
        throw new LabSessionError(
          'TOOL_UNAVAILABLE',
          execResult.job.failureReason ?? 'Session command execution failed.',
        );
      }

      return {
        decision: 'granted',
        session: outcome.session,
        event: outcome.event,
      };
    } catch (error) {
      this.brokerOutcomes.delete(input.jobId);
      if (error instanceof LabSessionError) throw error;
      if (error instanceof BrokerError) {
        throw new LabSessionError(error.code, error.message);
      }
      throw new LabSessionError(
        'APPROVAL_INVALID_STATE',
        error instanceof Error ? error.message : 'Session command approval failed.',
      );
    }
  }

  private async executeSessionFromBroker(
    ctx: AdapterExecutionContext,
  ): Promise<AdapterExecutionResult> {
    const action = ctx.parameters['sessionAction'];
    if (ctx.operation !== 'inspect' || (action !== 'open-session' && action !== 'command')) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Unauthorised session broker action descriptor.',
      };
    }

    if (!ctx.target.providerRef || ctx.target.lifecycleState !== 'ready' || ctx.lab.lifecycleState !== 'running') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Lab or target container is not running.',
      };
    }

    let networkIdOrName: string;
    try {
      const verified = await this.verifyLiveIsolationAndOwnership(
        ctx.lab.id,
        ctx.target.id,
        ctx.target.providerRef,
      );
      networkIdOrName = verified.networkIdOrName;
    } catch (err) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: err instanceof Error ? err.message : 'Isolation verification failed.',
      };
    }

    const db = this.database.getConnection();

    if (action === 'open-session') {
      const activeCountRow = db
        .prepare("SELECT COUNT(*) as cnt FROM lab_sessions WHERE state = 'active'")
        .get() as { cnt: number };
      if (activeCountRow.cnt >= SESSION_MAX_CONCURRENT) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: `Maximum concurrent isolated lab sessions (${SESSION_MAX_CONCURRENT}) reached.`,
        };
      }

      const id = generateSecureId('ses');
      const now = new Date();
      const createdAt = now.toISOString();
      const expiresAt = new Date(now.getTime() + SESSION_LIFETIME_MS).toISOString();

      db.prepare(`
        INSERT INTO lab_sessions (
          id, lab_id, target_id, target_name, container_ref, provider_id,
          state, topology_revision, output_bytes_used, max_output_bytes,
          expires_at, close_reason, created_at, closed_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, 0, ?, ?, NULL, ?, NULL)
      `).run(
        id,
        ctx.lab.id,
        ctx.target.id,
        ctx.target.name,
        ctx.target.providerRef,
        this.provider.providerId,
        ctx.lab.topologyRevision,
        SESSION_MAX_OUTPUT_BYTES,
        expiresAt,
        createdAt,
      );

      this.insertEvent(
        id,
        'opened',
        null,
        `Opened isolated diagnostic session bound to ${ctx.target.name}.`,
        0,
        false,
      );

      this.audit.record({
        eventType: 'session.opened',
        actor: 'session-service',
        jobId: ctx.jobId,
        labId: ctx.lab.id,
        targetId: ctx.target.id,
        providerId: this.provider.providerId,
        operation: 'inspect',
        decision: 'allow',
        outcome: 'opened',
        message: `Opened broker-gated isolated lab session "${id}" on target "${ctx.target.name}".`,
      });

      const session = this.getSessionOrThrow(id);
      this.brokerOutcomes.set(ctx.jobId, { kind: 'opened', session });

      return {
        success: true,
        executionTruth: 'real',
        exitCode: 0,
      };
    }

    // action === 'command'
    const sessionId = ctx.parameters['sessionId'];
    const command = ctx.parameters['command'];
    if (typeof sessionId !== 'string' || typeof command !== 'string') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Missing sessionId or command parameter in broker context.',
      };
    }

    const row = this.getSessionRow(sessionId);
    if (!row || row.state !== 'active') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Diagnostic session is missing or no longer active.',
      };
    }

    if (Date.parse(row.expires_at) <= Date.now()) {
      this.markSessionClosed(row.id, 'expired', 'Session lifetime expired (10 min limit).');
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Diagnostic session expired.',
      };
    }

    if (row.topology_revision !== ctx.lab.topologyRevision) {
      this.markSessionClosed(row.id, 'invalidated', 'Lab topology revision changed.');
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Lab topology revision changed; session invalidated.',
      };
    }

    const argv = ALLOWED_SESSION_COMMANDS[command];
    if (!argv) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Command "${command}" is not allowlisted.`,
      };
    }

    const remainingBytes = Math.max(0, row.max_output_bytes - row.output_bytes_used);
    if (remainingBytes === 0) {
      this.markSessionClosed(row.id, 'closed', 'Session output ceiling (64 KB) reached.');
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Session output ceiling (64 KB) reached.',
      };
    }

    const result = await this.provider.runScopedOperation!({
      labId: row.lab_id,
      targetId: row.target_id,
      providerResourceId: row.container_ref,
      networkIdOrName,
      argv,
      timeoutMs: Math.min(8_000, ctx.resourcePolicy.timeoutMs),
      maxOutputBytes: Math.min(8192, Math.max(4096, remainingBytes), ctx.resourcePolicy.maxOutputBytes),
      signal: ctx.signal,
    });

    if (result.executionTruth === 'not-executed' || result.timedOut || result.cancelled) {
      return {
        success: false,
        executionTruth: result.executionTruth,
        exitCode: result.exitCode,
        failureReason: result.failureReason ?? 'Scoped session command did not complete.',
      };
    }

    const combined = redactString(
      [result.stdout.trim(), result.stderr.trim()].filter(Boolean).join('\n') ||
        result.failureReason ||
        '(no output)',
    );
    const outBuf = Buffer.from(combined, 'utf8');
    const capped = outBuf.byteLength > Math.min(8192, remainingBytes);
    const boundedText = capped
      ? outBuf.subarray(0, Math.min(8192, remainingBytes)).toString('utf8')
      : combined;
    const usedNow = row.output_bytes_used + Buffer.byteLength(boundedText, 'utf8');

    db.prepare('UPDATE lab_sessions SET output_bytes_used = ? WHERE id = ?').run(usedNow, row.id);

    const evt = this.insertEvent(
      row.id,
      'output',
      command,
      boundedText,
      result.exitCode,
      result.truncated || capped,
    );

    this.audit.record({
      eventType: 'session.command_submitted',
      actor: 'session-service',
      jobId: ctx.jobId,
      labId: row.lab_id,
      targetId: row.target_id,
      providerId: row.provider_id,
      operation: 'inspect',
      decision: result.ok ? 'allow' : 'error',
      outcome: result.ok ? 'completed' : 'failed',
      message: `Executed broker-gated diagnostic command "${command}" in isolated session "${row.id}".`,
    });

    const updatedSession = this.getSessionOrThrow(row.id);
    this.brokerOutcomes.set(ctx.jobId, {
      kind: 'command',
      session: updatedSession,
      event: evt,
    });

    return {
      success: true,
      executionTruth: result.executionTruth,
      exitCode: result.exitCode ?? 0,
    };
  }

  closeSession(input: CloseLabSessionInput, actor = 'local-user'): LabSessionSummary {
    const row = this.getSessionRow(input.sessionId);
    if (!row) {
      throw new LabSessionError('SESSION_NOT_FOUND', `Session "${input.sessionId}" was not found.`);
    }
    if (row.state === 'active') {
      const reason = input.reason ?? 'Closed by user.';
      this.markSessionClosed(row.id, 'closed', reason);
      this.audit.record({
        eventType: 'session.closed',
        actor,
        labId: row.lab_id,
        targetId: row.target_id,
        providerId: row.provider_id,
        decision: 'info',
        outcome: 'closed',
        message: `Closed isolated lab session "${row.id}": ${reason}`,
      });
    }
    for (const [approvalId, pending] of this.pendingCommandTokens.entries()) {
      if (pending.sessionId === row.id) {
        this.pendingCommandTokens.delete(approvalId);
      }
    }
    return this.getSessionOrThrow(row.id);
  }

  listSessions(query?: ListLabSessionsQuery): LabSessionSummary[] {
    const db = this.database.getConnection();
    const clauses: string[] = [];
    const params: string[] = [];
    if (query?.labId) {
      clauses.push('lab_id = ?');
      params.push(query.labId);
    }
    if (!query?.includeClosed) {
      clauses.push("state = 'active'");
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db
      .prepare(`SELECT * FROM lab_sessions ${where} ORDER BY created_at DESC LIMIT 50`)
      .all(...params) as SessionRow[];
    return rows.map(mapSessionRow);
  }

  private getSessionRow(id: string): SessionRow | undefined {
    const db = this.database.getConnection();
    return db.prepare('SELECT * FROM lab_sessions WHERE id = ?').get(id) as SessionRow | undefined;
  }

  private getSessionOrThrow(id: string): LabSessionSummary {
    const row = this.getSessionRow(id);
    if (!row) {
      throw new LabSessionError('SESSION_NOT_FOUND', `Session "${id}" was not found.`);
    }
    return mapSessionRow(row);
  }

  private markSessionClosed(
    sessionId: string,
    state: 'closed' | 'expired' | 'invalidated',
    reason: string,
  ): void {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    db.prepare(
      'UPDATE lab_sessions SET state = ?, close_reason = ?, closed_at = ? WHERE id = ?',
    ).run(state, reason.slice(0, 300), now, sessionId);
    this.insertEvent(
      sessionId,
      state === 'invalidated' ? 'invalidated' : 'closed',
      null,
      reason.slice(0, 300),
      null,
      false,
    );
  }

  private insertEvent(
    sessionId: string,
    eventKind: LabSessionEvent['eventKind'],
    commandText: string | null,
    outputText: string | null,
    exitCode: number | null,
    truncated: boolean,
  ): LabSessionEvent {
    const id = generateSecureId('sev');
    const createdAt = new Date().toISOString();
    const db = this.database.getConnection();
    db.prepare(`
      INSERT INTO lab_session_events (
        id, session_id, event_kind, command_text, output_text, exit_code, truncated, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      sessionId,
      eventKind,
      commandText,
      outputText,
      exitCode,
      truncated ? 1 : 0,
      createdAt,
    );
    return {
      id,
      sessionId,
      eventKind,
      commandText,
      outputText,
      exitCode,
      truncated,
      createdAt,
    };
  }
}
