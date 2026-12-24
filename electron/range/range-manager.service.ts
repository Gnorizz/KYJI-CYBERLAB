import {
  CreateManagedLabInputSchema,
  DEFAULT_CONTAINER_HARDENING,
  DEFAULT_LAB_RESOURCE_LIMITS,
  DEFAULT_TARGET_RESOURCE_LIMITS,
  KYJI_OWNERSHIP_LABELS,
  LabActionOutcomeSchema,
  canTransitionLab,
  type ConfirmLabActionInput,
  type ContainerHardeningSpec,
  type CreateManagedLabInput,
  type LabActionApprovalTicket,
  type LabActionOutcome,
  type LabImageRecord,
  type LabLifecycleAction,
  type LabNetworkRecord,
  type LabResourceLimits,
  type ManagedLabDetail,
  type ManagedLabSummary,
  type ManagedResourceRecord,
  type ManagedTargetDetail,
  type ProviderStatus,
  type PublishedPortSpec,
  type ReconciliationIssue,
  type ReconciliationReport,
  type ResourceEnforcementReport,
  type TargetHealthMetrics,
  type TargetResourceLimits,
} from '@shared/contracts/range';
import type { IpcErrorCode } from '@shared/contracts/errors';
import type { LabLifecycleState, RiskLevel } from '@shared/contracts/execution';
import type { AdapterExecutionContext, AdapterExecutionResult } from '../execution/adapter';
import type { SecurityAuditService } from '../execution/audit.service';
import { BrokerError, type ExecutionBroker } from '../execution/broker.service';
import { generateSecureId } from '../execution/canonical';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { LoggerService } from '../services/logger.service';
import {
  RangePolicyError,
  assertIsolationCapabilitiesEnforceable,
  buildOwnershipLabels,
  buildResourceEnforcementReport,
  sanitizeDockerResourceName,
  validateHardeningSpec,
  validateImageReference,
  validateLabNetworkPolicy,
  validateLabResourceLimits,
  verifyOwnershipLabels,
} from './policy';
import { ProviderError, type LabProvider } from './provider';
import type { RangeLifecycleExecutionAdapter } from './range-execution-adapter';

export class RangeManagerError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'RangeManagerError';
    this.code = code;
  }
}

interface ManagedLabConfigRow {
  lab_id: string;
  description: string;
  config_revision: number;
  requested_state: string | null;
  provider_state: string;
  last_known_state: string;
  verification_status: 'verified' | 'stale' | 'mismatch' | 'unknown' | 'unverified';
  cleanup_status: 'not-needed' | 'pending' | 'verified' | 'failed';
  cleanup_detail: string | null;
  last_error: string | null;
  last_inspected_at: string | null;
  lab_limits_json: string;
  resource_enforcement_json: string;
  created_at: string;
  updated_at: string;
}

interface ManagedTargetConfigRow {
  target_id: string;
  lab_id: string;
  image_id: string;
  resource_limits_json: string;
  hardening_json: string;
  last_health_json: string | null;
  created_at: string;
  updated_at: string;
}

interface LabNetworkRow {
  id: string;
  lab_id: string;
  name: string;
  provider_network_id: string | null;
  subnet_cidr: string;
  gateway_ip: string | null;
  isolation_mode: 'isolated-internal';
  allow_internet: number;
  allow_host_network: number;
  allow_cross_lab: number;
  published_ports_json: string;
  state: LabNetworkRecord['state'];
  enforcement_status: LabNetworkRecord['enforcementStatus'];
  created_at: string;
  updated_at: string;
}

interface LabImageRow {
  id: string;
  lab_id: string;
  reference: string;
  source: string;
  digest: string | null;
  version_tag: string;
  trust_class: LabImageRecord['trustClass'];
  purpose: string;
  pull_policy: 'never-pull';
  present_locally: number | null;
  last_checked_at: string | null;
}

interface ManagedResourceRow {
  id: string;
  lab_id: string;
  target_id: string | null;
  provider_id: string;
  provider_resource_id: string;
  resource_type: ManagedResourceRecord['resourceType'];
  resource_name: string;
  config_revision: number;
  ownership_verified: number;
  provider_state: string;
  cleanup_status: ManagedResourceRecord['cleanupStatus'];
  created_at: string;
  updated_at: string;
}

interface ReconciliationIssueRow {
  id: string;
  kind: ReconciliationIssue['kind'];
  severity: ReconciliationIssue['severity'];
  lab_id: string | null;
  resource_id: string | null;
  resource_type: ReconciliationIssue['resourceType'];
  resource_name: string | null;
  ownership_verified: number;
  summary: string;
  recommended_action: string;
  detected_at: string;
  resolved_at: string | null;
}

const UNKNOWN_ENFORCEMENT: ResourceEnforcementReport = {
  cpu: 'unknown',
  memory: 'unknown',
  pids: 'unknown',
  storage: 'unknown',
};

function mapNetworkRow(row: LabNetworkRow): LabNetworkRecord {
  return {
    id: row.id,
    labId: row.lab_id,
    name: row.name,
    providerNetworkId: row.provider_network_id,
    subnetCidr: row.subnet_cidr,
    gatewayIp: row.gateway_ip,
    isolationMode: row.isolation_mode,
    allowInternet: row.allow_internet === 1,
    allowHostNetwork: false,
    allowCrossLab: false,
    publishedPorts: JSON.parse(row.published_ports_json) as PublishedPortSpec[],
    state: row.state,
    enforcementStatus: row.enforcement_status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapImageRow(row: LabImageRow): LabImageRecord {
  return {
    id: row.id,
    labId: row.lab_id,
    reference: row.reference,
    source: row.source,
    digest: row.digest,
    versionTag: row.version_tag,
    trustClass: row.trust_class,
    purpose: row.purpose,
    pullPolicy: row.pull_policy,
    presentLocally: row.present_locally === null ? null : row.present_locally === 1,
    lastCheckedAt: row.last_checked_at,
  };
}

function mapResourceRow(row: ManagedResourceRow): ManagedResourceRecord {
  return {
    id: row.id,
    labId: row.lab_id,
    targetId: row.target_id,
    providerId: row.provider_id,
    providerResourceId: row.provider_resource_id,
    resourceType: row.resource_type,
    resourceName: row.resource_name,
    configRevision: row.config_revision,
    ownershipVerified: row.ownership_verified === 1,
    providerState: row.provider_state,
    cleanupStatus: row.cleanup_status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapIssueRow(row: ReconciliationIssueRow): ReconciliationIssue {
  return {
    id: row.id,
    kind: row.kind,
    severity: row.severity,
    labId: row.lab_id,
    resourceId: row.resource_id,
    resourceType: row.resource_type,
    resourceName: row.resource_name,
    ownershipVerified: row.ownership_verified === 1,
    summary: row.summary,
    recommendedAction: row.recommended_action,
    detectedAt: row.detected_at,
    resolvedAt: row.resolved_at,
  };
}

function actionRiskLevel(action: LabLifecycleAction): RiskLevel {
  switch (action) {
    case 'stop':
      return 'low';
    case 'start':
    case 'restart':
      return 'medium';
    case 'provision':
    case 'remove':
      return 'high';
  }
}

function actionExpectedEffect(action: LabLifecycleAction, labName: string): string {
  switch (action) {
    case 'provision':
      return `Create isolated internal network and hardened target container(s) for "${labName}" using local images only.`;
    case 'start':
      return `Start verified KYJI-owned container(s) for "${labName}" on its isolated network.`;
    case 'stop':
      return `Gracefully stop verified KYJI-owned container(s) for "${labName}".`;
    case 'restart':
      return `Restart verified KYJI-owned container(s) for "${labName}" and re-verify state.`;
    case 'remove':
      return `Stop and remove ONLY verified KYJI-owned container(s) and isolated network belonging to "${labName}".`;
  }
}

function validateActionForState(action: LabLifecycleAction, state: LabLifecycleState): void {
  const allowed: Record<LabLifecycleAction, readonly LabLifecycleState[]> = {
    provision: ['draft', 'stopped', 'error'],
    start: ['ready', 'stopped', 'error'],
    stop: ['ready', 'running', 'error'],
    restart: ['ready', 'running', 'stopped', 'error'],
    remove: ['draft', 'ready', 'stopped', 'error'],
  };
  if (!allowed[action].includes(state)) {
    throw new RangeManagerError(
      'INVALID_STATE_TRANSITION',
      `Action "${action}" is not allowed while lab is in state "${state}".`,
    );
  }
}

export interface RangeManagerDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly broker: ExecutionBroker;
  readonly audit: SecurityAuditService;
  readonly provider: LabProvider;
  readonly adapter: RangeLifecycleExecutionAdapter;
  readonly logger?: LoggerService;
}

/**
 * Phase 3 Cyber Range Engine orchestrator.
 *
 * Security invariants:
 * - All consequential provider mutations pass through Phase 2's ExecutionBroker with
 *   single-use, operation-bound approvals and immediate revalidation.
 * - Raw approval tokens stay STRICTLY in main-process memory (`pendingTokens`);
 *   never sent to the renderer, SQLite, logs, or audit tables.
 * - Never auto-starts containers, never auto-pulls images, never deletes unverified
 *   or non-KYJI Docker resources.
 * - Distinguishes requested state, provider state, last-known state, and verification status.
 */
export class RangeManagerService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly broker: ExecutionBroker;
  private readonly audit: SecurityAuditService;
  private readonly provider: LabProvider;
  private readonly logger?: LoggerService;

  /** Ephemeral in-memory storage of raw single-use tokens indexed by approvalId. */
  private readonly pendingTokens = new Map<string, string>();
  /** Tracks jobs whose provider cleanup/rollback failed so broker cleanup callback reports honestly. */
  private readonly failedCleanupJobs = new Map<string, string>();
  private lastProviderStatus: ProviderStatus | null = null;
  private onLabInactive?: (labId: string, reason: string) => void;

  setLabInactiveListener(listener: (labId: string, reason: string) => void): void {
    this.onLabInactive = listener;
  }

  constructor(deps: RangeManagerDependencies) {
    this.database = deps.database;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.broker = deps.broker;
    this.audit = deps.audit;
    this.provider = deps.provider;
    this.logger = deps.logger;

    deps.adapter.bindLifecycleHandler(
      (ctx) => this.executeLifecycleFromBroker(ctx),
      async (jobId) => {
        const failureDetail = this.failedCleanupJobs.get(jobId);
        if (failureDetail) {
          this.failedCleanupJobs.delete(jobId);
          return {
            verified: false,
            detail: failureDetail,
          };
        }
        return {
          verified: true,
          detail: `Job "${jobId}" lifecycle state tracked in SQLite; run reconciliation to inspect provider resources.`,
        };
      },
    );
  }

  async getProviderStatus(forceRefresh = false): Promise<ProviderStatus> {
    if (forceRefresh) {
      // Pass a fresh AbortController signal to bypass short TTL cache cleanly.
      const status = await this.provider.inspectStatus({ signal: new AbortController().signal });
      this.lastProviderStatus = status;
      this.recordProviderAudit(status);
      return status;
    }
    const status = await this.provider.inspectStatus();
    this.lastProviderStatus = status;
    this.recordProviderAudit(status);
    return status;
  }

  private recordProviderAudit(status: ProviderStatus): void {
    try {
      this.audit.record({
        eventType: 'range.provider_checked',
        actor: 'range-manager',
        providerId: status.providerId,
        decision: status.availability === 'available' ? 'info' : 'error',
        outcome: status.availability,
        message: status.message,
      });
    } catch {
      // Provider inspection is read-only; log failure without blocking UI status view.
      this.logger?.warn('range', 'provider-audit-warn', 'Could not record provider check audit event.');
    }
  }

  /**
   * Creates a persistent lab configuration in SQLite (draft state) with strict
   * validation of images, hardening, network isolation, and conservative limits.
   * Does NOT start containers or pull images.
   */
  createLab(rawInput: CreateManagedLabInput, actor = 'local-user'): ManagedLabDetail {
    const input = CreateManagedLabInputSchema.parse(rawInput);

    // 1. Validate resource ceilings & aggregate lab-wide budgets.
    const { labLimits, targetLimits } = validateLabResourceLimits(input);

    // 2. Validate network isolation policy (blocks host mode, internet default, public CIDR, 0.0.0.0).
    const { subnetCidr, publishedPorts } = validateLabNetworkPolicy({
      subnetCidr: input.subnetCidr,
      allowInternet: input.allowInternet,
      hostNetwork: input.hostNetwork,
      publishedPorts: input.publishedPorts,
      targetIps: input.targets.map((t) => t.ipAddress),
    });

    // Reject duplicate target IPs within the same lab.
    const uniqueIps = new Set(input.targets.map((t) => t.ipAddress.trim()));
    if (uniqueIps.size !== input.targets.length) {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        'Each target in a lab must have a unique IP address within the subnet.',
      );
    }

    // Prevent subnet collision with existing active/planned managed labs.
    const db = this.database.getConnection();
    const existingNets = db
      .prepare("SELECT lab_id, subnet_cidr FROM lab_networks WHERE state != 'removed'")
      .all() as Array<{ lab_id: string; subnet_cidr: string }>;
    if (existingNets.some((n) => n.subnet_cidr === subnetCidr)) {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        `Subnet "${subnetCidr}" is already assigned to another lab. Each lab requires an isolated network.`,
      );
    }

    // 3. Validate every image reference & container hardening spec strictly.
    const parsedImages = input.targets.map((t) => validateImageReference(t.imageReference));
    const hardeningSpecs = input.targets.map((t) => validateHardeningSpec(t.hardening));

    const now = new Date().toISOString();
    const providerId = input.providerId ?? 'docker';
    const lab = this.identity.registerLab({
      name: input.name,
      providerId,
      lifecycleState: 'draft',
      owner: actor,
      provenance: 'user-created',
    });

    const networkId = generateSecureId('net');
    const networkName = sanitizeDockerResourceName('net', lab.id);

    const registeredTargetIds: string[] = [];
    const targetAllowedPorts = new Set<number>();

    for (let i = 0; i < input.targets.length; i++) {
      const tInput = input.targets[i]!;
      const img = parsedImages[i]!;
      const tLimits = targetLimits[i]!;
      const hardening = hardeningSpecs[i]!;
      const ports = [...new Set(tInput.allowedPorts ?? [])].sort((a, b) => a - b);
      for (const p of ports) targetAllowedPorts.add(p);

      const target = this.identity.registerTarget({
        labId: lab.id,
        name: tInput.name,
        targetType: tInput.targetType,
        lifecycleState: 'registered',
        ipAddress: tInput.ipAddress,
        hostname: tInput.hostname ?? null,
        allowedPorts: ports,
      });
      registeredTargetIds.push(target.id);

      const imageId = generateSecureId('img');
      db.prepare(`
        INSERT INTO lab_images (
          id, lab_id, reference, source, digest, version_tag,
          trust_class, purpose, pull_policy, present_locally, last_checked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'never-pull', NULL, NULL)
      `).run(
        imageId,
        lab.id,
        img.reference,
        img.source,
        img.digest,
        img.versionTag,
        img.trustClass,
        tInput.imagePurpose ?? `Target image for "${tInput.name}".`,
      );

      db.prepare(`
        INSERT INTO managed_target_configs (
          target_id, lab_id, image_id, resource_limits_json, hardening_json,
          last_health_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
      `).run(
        target.id,
        lab.id,
        imageId,
        JSON.stringify(tLimits),
        JSON.stringify(hardening),
        now,
        now,
      );
    }

    const enforcementReport = this.lastProviderStatus
      ? buildResourceEnforcementReport(this.lastProviderStatus.capabilities, {
          storageMb: targetLimits.some((l) => l.storageMb !== null) ? 1 : null,
        })
      : UNKNOWN_ENFORCEMENT;

    db.prepare(`
      INSERT INTO managed_lab_configs (
        lab_id, description, config_revision, requested_state, provider_state,
        last_known_state, verification_status, cleanup_status, cleanup_detail,
        last_error, last_inspected_at, lab_limits_json, resource_enforcement_json,
        created_at, updated_at
      ) VALUES (?, ?, 1, NULL, 'not-provisioned', 'draft', 'unverified', 'not-needed', NULL, NULL, NULL, ?, ?, ?, ?)
    `).run(
      lab.id,
      input.description?.trim() ?? '',
      JSON.stringify(labLimits),
      JSON.stringify(enforcementReport),
      now,
      now,
    );

    db.prepare(`
      INSERT INTO lab_networks (
        id, lab_id, name, provider_network_id, subnet_cidr, gateway_ip,
        isolation_mode, allow_internet, allow_host_network, allow_cross_lab,
        published_ports_json, state, enforcement_status, created_at, updated_at
      ) VALUES (?, ?, ?, NULL, ?, NULL, 'isolated-internal', 0, 0, 0, ?, 'planned', ?, ?, ?)
    `).run(
      networkId,
      lab.id,
      networkName,
      subnetCidr,
      JSON.stringify(publishedPorts),
      this.lastProviderStatus?.capabilities.internalIsolatedNetworks ?? 'unknown',
      now,
      now,
    );

    // Create default-deny scope strictly limited to this lab's explicit targets,
    // subnet CIDR, and `lab-lifecycle` operation only.
    const hostnames = input.targets
      .map((t) => t.hostname?.trim().toLowerCase())
      .filter((h): h is string => Boolean(h));

    this.scopePolicy.setLabScope({
      labId: lab.id,
      allowedTargetIds: registeredTargetIds,
      allowedOperations: ['lab-lifecycle'],
      allowedCidrs: [subnetCidr],
      allowedHostnames: hostnames,
      allowedPorts: [...targetAllowedPorts].sort((a, b) => a - b),
      allowPublicTargets: false,
    });

    this.audit.record({
      eventType: 'range.lab_created',
      actor,
      labId: lab.id,
      providerId,
      decision: 'info',
      outcome: 'created',
      message: `Created isolated lab "${lab.name}" (${input.targets.length} target(s), subnet ${subnetCidr}).`,
      metadata: {
        subnetCidr,
        targetCount: input.targets.length,
        pullPolicy: 'never-pull',
        allowInternet: false,
        maxTotalMemoryMb: labLimits.maxTotalMemoryMb,
      },
    });

    return this.getLabDetails(lab.id);
  }

  /**
   * Step 1 of approval-gated lifecycle action: submits through ExecutionBroker
   * and stores the raw CSPRNG approval token ONLY inside main-process memory.
   */
  async requestLabAction(
    labId: string,
    action: LabLifecycleAction,
  ): Promise<LabActionApprovalTicket> {
    const lab = this.identity.getLab(labId);
    if (!lab) {
      throw new RangeManagerError('LAB_NOT_FOUND', `Lab "${labId}" was not found.`);
    }
    const cfg = this.getLabConfigRow(labId);
    if (!cfg) {
      throw new RangeManagerError('LAB_NOT_FOUND', `Managed lab configuration missing for "${labId}".`);
    }

    validateActionForState(action, lab.lifecycleState);

    const targets = this.identity.listTargetsForLab(labId);
    if (targets.length === 0) {
      throw new RangeManagerError('TARGET_NOT_FOUND', `Lab "${lab.name}" has no registered targets.`);
    }

    const primaryTarget = targets[0]!;
    const labLimits = JSON.parse(cfg.lab_limits_json) as LabResourceLimits;
    const expectedEffect = actionExpectedEffect(action, lab.name);

    const submitted = await this.broker.submitJob({
      labId: lab.id,
      targetId: primaryTarget.id,
      operation: 'lab-lifecycle',
      parameters: {
        action,
        configRevision: cfg.config_revision,
        targetIds: targets.map((t) => t.id).sort(),
      },
      initiatedBy: 'user',
      expectedEffect,
      riskLevel: actionRiskLevel(action),
      reversible: action === 'remove' ? 'no' : 'yes',
      resourcePolicy: {
        timeoutMs: labLimits.operationTimeoutMs,
      },
      requiresApproval: true,
    });

    if (!submitted.approval || !submitted.approvalToken) {
      throw new RangeManagerError(
        'APPROVAL_INVALID_STATE',
        'Broker did not return a single-use approval ticket for this lifecycle action.',
      );
    }

    this.pendingTokens.set(submitted.approval.id, submitted.approvalToken);

    return {
      jobId: submitted.job.id,
      approvalId: submitted.approval.id,
      labId: lab.id,
      labName: lab.name,
      action,
      configRevision: cfg.config_revision,
      topologyRevision: lab.topologyRevision,
      riskLevel: submitted.approval.summary.riskLevel,
      expectedEffect,
      resourceSummary: submitted.approval.summary.resourceSummary,
      expiresAt: submitted.approval.expiresAt,
    };
  }

  /**
   * Step 2 of approval-gated lifecycle action: grants or denies the pending approval
   * with fixed trusted actor identity (`local-user`) and executes via ExecutionBroker.
   */
  async confirmAndExecuteLabAction(
    input: ConfirmLabActionInput,
    actor = 'local-user',
  ): Promise<LabActionOutcome> {
    if (input.decision === 'deny') {
      this.pendingTokens.delete(input.approvalId);
      this.broker.decideApproval(
        {
          approvalId: input.approvalId,
          decision: 'deny',
          reason: input.reason ?? 'User cancelled lab lifecycle operation.',
        },
        actor,
      );
      const job = this.broker.getJob(input.jobId);
      const labSummary = job ? this.tryGetLabSummary(job.labId) : null;
      return LabActionOutcomeSchema.parse({
        lab: labSummary,
        jobId: input.jobId,
        jobState: job?.state ?? 'rejected',
        action: this.extractActionFromJob(job?.parametersJson),
        decision: 'denied',
        message: 'Lab lifecycle action cancelled by user.',
      });
    }

    const rawToken = this.pendingTokens.get(input.approvalId);
    if (!rawToken) {
      throw new RangeManagerError(
        'APPROVAL_EXPIRED',
        'Approval session token is no longer available in memory (expired, already used, or app restarted). Please request the action again.',
      );
    }

    const jobBefore = this.broker.getJob(input.jobId);
    if (!jobBefore) {
      this.pendingTokens.delete(input.approvalId);
      throw new RangeManagerError('JOB_NOT_FOUND', `Execution job "${input.jobId}" was not found.`);
    }

    const params = JSON.parse(jobBefore.parametersJson) as {
      action?: LabLifecycleAction;
      configRevision?: number;
    };
    const action = params.action ?? 'provision';
    const currentCfg = this.getLabConfigRow(jobBefore.labId);
    if (!currentCfg || currentCfg.config_revision !== params.configRevision) {
      this.pendingTokens.delete(input.approvalId);
      throw new RangeManagerError(
        'APPROVAL_MISMATCH',
        'Lab configuration changed after approval was requested. Request a fresh approval.',
      );
    }

    // Consume the ephemeral token from memory right before broker authorisation.
    this.pendingTokens.delete(input.approvalId);

    this.broker.decideApproval(
      {
        approvalId: input.approvalId,
        decision: 'grant',
      },
      actor,
    );

    const result = await this.broker.executeAuthorisedJob({
      jobId: input.jobId,
      approvalId: input.approvalId,
      approvalToken: rawToken,
    });

    const labSummary = this.tryGetLabSummary(jobBefore.labId);
    return LabActionOutcomeSchema.parse({
      lab: labSummary,
      jobId: result.job.id,
      jobState: result.job.state,
      action,
      decision: 'granted',
      message:
        result.job.state === 'completed'
          ? `Lab "${action}" completed and verified.`
          : result.job.failureReason ?? `Lab "${action}" ended in state "${result.job.state}".`,
    });
  }

  private extractActionFromJob(parametersJson: string | undefined): LabLifecycleAction {
    if (!parametersJson) return 'provision';
    try {
      const parsed = JSON.parse(parametersJson) as { action?: LabLifecycleAction };
      if (
        parsed.action === 'provision' ||
        parsed.action === 'start' ||
        parsed.action === 'stop' ||
        parsed.action === 'restart' ||
        parsed.action === 'remove'
      ) {
        return parsed.action;
      }
    } catch {
      // fall through
    }
    return 'provision';
  }

  private async executeLifecycleFromBroker(
    ctx: AdapterExecutionContext,
  ): Promise<AdapterExecutionResult> {
    const action = ctx.parameters['action'] as LabLifecycleAction | undefined;
    if (!action) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Missing lab lifecycle action parameter.',
      };
    }

    try {
      switch (action) {
        case 'provision':
          return await this.runProvision(ctx);
        case 'start':
          return await this.runStart(ctx);
        case 'stop':
          return await this.runStop(ctx);
        case 'restart':
          return await this.runRestart(ctx);
        case 'remove':
          return await this.runRemove(ctx);
      }
    } catch (error) {
      const message =
        error instanceof Error ? redactString(error.message) : 'Unexpected lab lifecycle failure.';
      this.updateLabTracking(ctx.lab.id, {
        lastError: message,
        verificationStatus: 'unknown',
      });
      const cleanupRequired = error instanceof ProviderError && error.code === 'CLEANUP_FAILED';
      if (cleanupRequired) {
        this.failedCleanupJobs.set(ctx.jobId, message);
      }
      return {
        success: false,
        executionTruth: 'real',
        exitCode: 1,
        failureReason: message,
        cleanupRequired,
        cleanupDetail: cleanupRequired ? message : undefined,
      };
    }
  }

  private transitionLabSafely(labId: string, to: LabLifecycleState, reason: string): void {
    const lab = this.identity.getLab(labId);
    if (!lab) return;
    if (lab.lifecycleState === to) return;
    if (!canTransitionLab(lab.lifecycleState, to)) {
      throw new RangeManagerError(
        'INVALID_STATE_TRANSITION',
        `Illegal lab transition "${lab.lifecycleState}" -> "${to}".`,
      );
    }
    this.identity.updateLabState(labId, to, reason);
  }

  private async runProvision(ctx: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    const db = this.database.getConnection();
    const labId = ctx.lab.id;
    const cfg = this.getLabConfigRow(labId);
    const networkRow = this.getNetworkRow(labId);
    if (!cfg || !networkRow) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Lab configuration or network record is missing.',
      };
    }

    const status = await this.provider.inspectStatus({ signal: ctx.signal });
    this.lastProviderStatus = status;
    if (status.availability !== 'available') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: status.message,
      };
    }

    const targets = this.identity.listTargetsForLab(labId);
    const targetConfigs = new Map<string, ManagedTargetConfigRow>();
    const images = new Map<string, LabImageRow>();
    for (const t of targets) {
      const tc = db
        .prepare('SELECT * FROM managed_target_configs WHERE target_id = ?')
        .get(t.id) as ManagedTargetConfigRow | undefined;
      if (!tc) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: `Target configuration missing for "${t.name}".`,
        };
      }
      const img = db
        .prepare('SELECT * FROM lab_images WHERE id = ?')
        .get(tc.image_id) as LabImageRow | undefined;
      if (!img) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: `Image metadata missing for target "${t.name}".`,
        };
      }
      const hardening = JSON.parse(tc.hardening_json) as ContainerHardeningSpec;
      assertIsolationCapabilitiesEnforceable(status.capabilities, hardening);

      // Verify local image presence before creating ANY provider resource (never auto-pull).
      const inspectedImg = await this.provider.inspectLocalImage(img.reference, {
        signal: ctx.signal,
      });
      db.prepare(
        'UPDATE lab_images SET present_locally = ?, digest = COALESCE(?, digest), last_checked_at = ? WHERE id = ?',
      ).run(inspectedImg.presentLocally ? 1 : 0, inspectedImg.digest, new Date().toISOString(), img.id);

      if (!inspectedImg.presentLocally) {
        const msg = `Image "${img.reference}" is not available locally. Automatic pulls are disabled in Phase 3.`;
        this.updateLabTracking(labId, { lastError: msg, verificationStatus: 'unverified' });
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: msg,
        };
      }

      targetConfigs.set(t.id, tc);
      images.set(t.id, img);
    }

    const now = new Date().toISOString();
    this.updateLabTracking(labId, {
      requestedState: 'ready',
      lastError: null,
      cleanupStatus: 'not-needed',
      cleanupDetail: null,
    });
    this.transitionLabSafely(labId, 'provisioning', 'Starting lab provisioning.');

    const createdContainers: string[] = [];
    let createdNetworkName: string | null = null;

    try {
      // 1. Create dedicated internal isolated network
      const netLabels = buildOwnershipLabels({
        labId,
        resourceType: 'network',
        configRevision: cfg.config_revision,
        createdAt: now,
      });
      const netInfo = await this.provider.createNetwork(
        {
          name: networkRow.name,
          subnetCidr: networkRow.subnet_cidr,
          allowInternet: false,
          labels: netLabels,
        },
        { signal: ctx.signal },
      );
      createdNetworkName = netInfo.name;

      db.prepare(`
        UPDATE lab_networks
           SET provider_network_id = ?,
               state = 'active',
               enforcement_status = ?,
               updated_at = ?
         WHERE id = ?
      `).run(
        netInfo.providerNetworkId,
        netInfo.internal ? 'enforced' : 'unsupported',
        now,
        networkRow.id,
      );

      this.upsertManagedResource({
        labId,
        targetId: null,
        providerId: this.provider.providerId,
        providerResourceId: netInfo.providerNetworkId,
        resourceType: 'network',
        resourceName: netInfo.name,
        configRevision: cfg.config_revision,
        ownershipVerified: verifyOwnershipLabels(netInfo.labels, { labId, resourceType: 'network' }),
        providerState: 'active',
        cleanupStatus: 'active',
      });

      const publishedPorts = JSON.parse(networkRow.published_ports_json) as PublishedPortSpec[];

      // 2. Create hardened target containers on that dedicated internal network
      for (const target of targets) {
        const tc = targetConfigs.get(target.id)!;
        const img = images.get(target.id)!;
        const limits = JSON.parse(tc.resource_limits_json) as TargetResourceLimits;
        const hardening = JSON.parse(tc.hardening_json) as ContainerHardeningSpec;
        const containerName = sanitizeDockerResourceName('tgt', target.id);
        const labels = buildOwnershipLabels({
          labId,
          targetId: target.id,
          resourceType: 'container',
          configRevision: cfg.config_revision,
          createdAt: now,
        });

        const created = await this.provider.createTarget(
          {
            name: containerName,
            imageReference: img.reference,
            networkName: netInfo.name,
            ipAddress: target.ipAddress!,
            hostname: target.hostname,
            labels,
            resourceLimits: limits,
            hardening,
            publishedPorts,
            capabilities: status.capabilities,
          },
          { signal: ctx.signal },
        );
        createdContainers.push(created.providerResourceId);

        this.identity.updateTarget(
          target.id,
          { providerRef: created.providerResourceId, lifecycleState: 'ready' },
          'Provisioned managed target container.',
        );

        this.upsertManagedResource({
          labId,
          targetId: target.id,
          providerId: this.provider.providerId,
          providerResourceId: created.providerResourceId,
          resourceType: 'container',
          resourceName: created.name,
          configRevision: cfg.config_revision,
          ownershipVerified: verifyOwnershipLabels(created.labels, {
            labId,
            targetId: target.id,
            resourceType: 'container',
          }),
          providerState: created.state,
          cleanupStatus: 'active',
        });
      }

      const enforcementReport = buildResourceEnforcementReport(status.capabilities, {
        storageMb: null,
      });

      this.transitionLabSafely(labId, 'ready', 'Lab provisioned and verified.');
      this.updateLabTracking(labId, {
        providerState: 'created',
        lastKnownState: 'ready',
        verificationStatus: 'verified',
        cleanupStatus: 'not-needed',
        lastError: null,
        lastInspectedAt: new Date().toISOString(),
        resourceEnforcement: enforcementReport,
      });

      this.audit.record({
        eventType: 'range.lab_provisioned',
        actor: 'range-manager',
        jobId: ctx.jobId,
        labId,
        providerId: this.provider.providerId,
        decision: 'allow',
        outcome: 'ready',
        message: `Provisioned isolated lab "${ctx.lab.name}" (${createdContainers.length} container(s)).`,
      });

      return { success: true, executionTruth: 'real', exitCode: 0 };
    } catch (error) {
      const reason =
        error instanceof Error ? redactString(error.message) : 'Provisioning failed.';
      // Attempt rollback cleanup of ONLY resources created in this transaction.
      let rollbackFailed = false;
      const rollbackNotes: string[] = [];

      for (const cid of createdContainers) {
        try {
          await this.provider.removeTarget(cid);
          this.markResourceCleanup(this.provider.providerId, 'container', cid, 'verified', 'removed');
        } catch (cleanupErr) {
          rollbackFailed = true;
          rollbackNotes.push(
            cleanupErr instanceof Error ? redactString(cleanupErr.message) : 'Container rollback failed.',
          );
          this.markResourceCleanup(this.provider.providerId, 'container', cid, 'failed', 'error');
        }
      }

      if (createdNetworkName) {
        try {
          await this.provider.removeNetwork(createdNetworkName);
          db.prepare("UPDATE lab_networks SET state = 'removed', updated_at = ? WHERE id = ?").run(
            new Date().toISOString(),
            networkRow.id,
          );
        } catch (cleanupErr) {
          rollbackFailed = true;
          rollbackNotes.push(
            cleanupErr instanceof Error ? redactString(cleanupErr.message) : 'Network rollback failed.',
          );
          db.prepare(
            "UPDATE lab_networks SET state = 'cleanup_required', updated_at = ? WHERE id = ?",
          ).run(new Date().toISOString(), networkRow.id);
        }
      }

      this.transitionLabSafely(labId, 'error', `Provisioning failed: ${reason}`);
      this.updateLabTracking(labId, {
        providerState: rollbackFailed ? 'partial' : 'not-provisioned',
        lastKnownState: 'error',
        verificationStatus: 'mismatch',
        cleanupStatus: rollbackFailed ? 'failed' : 'verified',
        cleanupDetail: rollbackFailed ? rollbackNotes.join(' | ') : 'Partial resources rolled back cleanly.',
        lastError: reason,
      });

      if (rollbackFailed) {
        this.failedCleanupJobs.set(ctx.jobId, rollbackNotes.join(' | '));
      }

      return {
        success: false,
        executionTruth: 'real',
        exitCode: 1,
        failureReason: reason,
        cleanupRequired: rollbackFailed,
        cleanupDetail: rollbackFailed ? rollbackNotes.join(' | ') : undefined,
      };
    }
  }

  private async runStart(ctx: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    const labId = ctx.lab.id;
    const targets = this.identity.listTargetsForLab(labId);
    this.updateLabTracking(labId, { requestedState: 'running', lastError: null });

    let runningVerified = 0;
    for (const target of targets) {
      if (!target.providerRef) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: `Target "${target.name}" has no provisioned container reference.`,
        };
      }
      await this.provider.startTarget(target.providerRef, { signal: ctx.signal });
      const verified = await this.provider.inspectTarget(target.providerRef, { signal: ctx.signal });
      if (!verified || verified.state !== 'running') {
        const msg = `Target "${target.name}" did not reach verified running state (reported: ${verified?.state ?? 'missing'}).`;
        this.transitionLabSafely(labId, 'error', msg);
        this.updateLabTracking(labId, {
          providerState: verified?.state ?? 'missing',
          lastKnownState: 'error',
          verificationStatus: 'mismatch',
          lastError: msg,
        });
        return { success: false, executionTruth: 'real', exitCode: 1, failureReason: msg };
      }
      this.identity.updateTarget(target.id, { lifecycleState: 'ready' }, 'Container running verified.');
      this.updateResourceProviderState(this.provider.providerId, 'container', target.providerRef, verified.state);
      runningVerified += 1;
    }

    this.transitionLabSafely(labId, 'running', 'All lab targets verified running.');
    this.updateLabTracking(labId, {
      providerState: 'running',
      lastKnownState: 'running',
      verificationStatus: 'verified',
      lastError: null,
      lastInspectedAt: new Date().toISOString(),
    });

    this.audit.record({
      eventType: 'range.lab_started',
      actor: 'range-manager',
      jobId: ctx.jobId,
      labId,
      providerId: this.provider.providerId,
      decision: 'allow',
      outcome: 'running',
      message: `Started and verified ${runningVerified} target(s) in lab "${ctx.lab.name}".`,
    });

    return { success: true, executionTruth: 'real', exitCode: 0 };
  }

  private async runStop(ctx: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    const labId = ctx.lab.id;
    const targets = this.identity.listTargetsForLab(labId);
    this.updateLabTracking(labId, { requestedState: 'stopped', lastError: null });
    this.transitionLabSafely(labId, 'stopping', 'Stopping lab targets.');

    let failed = false;
    const errors: string[] = [];
    for (const target of targets) {
      if (!target.providerRef) continue;
      try {
        await this.provider.stopTarget(target.providerRef, { signal: ctx.signal });
        const inspected = await this.provider.inspectTarget(target.providerRef, { signal: ctx.signal });
        if (inspected && inspected.state === 'running') {
          failed = true;
          errors.push(`Target "${target.name}" still reports running after stop.`);
        } else {
          this.identity.updateTarget(target.id, { lifecycleState: 'stopped' }, 'Container stopped.');
          this.updateResourceProviderState(
            this.provider.providerId,
            'container',
            target.providerRef,
            inspected?.state ?? 'missing',
          );
        }
      } catch (err) {
        failed = true;
        errors.push(err instanceof Error ? redactString(err.message) : `Failed to stop "${target.name}".`);
      }
    }

    if (failed) {
      const detail = errors.join(' | ');
      this.transitionLabSafely(labId, 'error', detail);
      this.updateLabTracking(labId, {
        providerState: 'partial',
        lastKnownState: 'error',
        verificationStatus: 'mismatch',
        cleanupStatus: 'failed',
        cleanupDetail: detail,
        lastError: detail,
      });
      this.failedCleanupJobs.set(ctx.jobId, detail);
      return {
        success: false,
        executionTruth: 'real',
        exitCode: 1,
        failureReason: detail,
        cleanupRequired: true,
        cleanupDetail: detail,
      };
    }

    this.transitionLabSafely(labId, 'stopped', 'Lab targets stopped and verified.');
    this.updateLabTracking(labId, {
      providerState: 'exited',
      lastKnownState: 'stopped',
      verificationStatus: 'verified',
      cleanupStatus: 'not-needed',
      lastError: null,
      lastInspectedAt: new Date().toISOString(),
    });

    this.audit.record({
      eventType: 'range.lab_stopped',
      actor: 'range-manager',
      jobId: ctx.jobId,
      labId,
      providerId: this.provider.providerId,
      decision: 'allow',
      outcome: 'stopped',
      message: `Stopped lab "${ctx.lab.name}".`,
    });

    this.onLabInactive?.(labId, 'Lab was stopped.');
    return { success: true, executionTruth: 'real', exitCode: 0 };
  }

  private async runRestart(ctx: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    const labId = ctx.lab.id;
    const targets = this.identity.listTargetsForLab(labId);
    this.updateLabTracking(labId, { requestedState: 'running', lastError: null });

    for (const target of targets) {
      if (!target.providerRef) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: `Target "${target.name}" has no provisioned container reference.`,
        };
      }
      await this.provider.restartTarget(target.providerRef, { signal: ctx.signal });
      const verified = await this.provider.inspectTarget(target.providerRef, { signal: ctx.signal });
      if (!verified || verified.state !== 'running') {
        const msg = `Target "${target.name}" failed to restart into running state.`;
        this.transitionLabSafely(labId, 'error', msg);
        this.updateLabTracking(labId, {
          providerState: verified?.state ?? 'missing',
          lastKnownState: 'error',
          verificationStatus: 'mismatch',
          lastError: msg,
        });
        return { success: false, executionTruth: 'real', exitCode: 1, failureReason: msg };
      }
      this.identity.updateTarget(target.id, { lifecycleState: 'ready' }, 'Container restarted.');
      this.updateResourceProviderState(this.provider.providerId, 'container', target.providerRef, verified.state);
    }

    this.transitionLabSafely(labId, 'running', 'Lab restarted and verified.');
    this.updateLabTracking(labId, {
      providerState: 'running',
      lastKnownState: 'running',
      verificationStatus: 'verified',
      lastError: null,
      lastInspectedAt: new Date().toISOString(),
    });

    this.audit.record({
      eventType: 'range.lab_restarted',
      actor: 'range-manager',
      jobId: ctx.jobId,
      labId,
      providerId: this.provider.providerId,
      decision: 'allow',
      outcome: 'running',
      message: `Restarted and verified lab "${ctx.lab.name}".`,
    });

    this.onLabInactive?.(labId, 'Lab was restarted.');
    return { success: true, executionTruth: 'real', exitCode: 0 };
  }

  private async runRemove(ctx: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    const db = this.database.getConnection();
    const labId = ctx.lab.id;
    const targets = this.identity.listTargetsForLab(labId);
    const networkRow = this.getNetworkRow(labId);
    this.updateLabTracking(labId, { requestedState: 'destroyed', cleanupStatus: 'pending' });

    let cleanupFailed = false;
    const errors: string[] = [];

    for (const target of targets) {
      if (!target.providerRef) {
        this.identity.updateTarget(target.id, { lifecycleState: 'removed' }, 'Unprovisioned target removed.');
        continue;
      }
      try {
        await this.provider.removeTarget(target.providerRef, { signal: ctx.signal });
        this.markResourceCleanup(this.provider.providerId, 'container', target.providerRef, 'verified', 'removed');
        this.identity.updateTarget(target.id, { lifecycleState: 'removed' }, 'Owned target container removed.');
      } catch (err) {
        cleanupFailed = true;
        errors.push(err instanceof Error ? redactString(err.message) : `Failed removing "${target.name}".`);
        this.markResourceCleanup(this.provider.providerId, 'container', target.providerRef, 'failed', 'error');
      }
    }

    if (networkRow && networkRow.provider_network_id) {
      try {
        await this.provider.removeNetwork(networkRow.provider_network_id, { signal: ctx.signal });
        this.markResourceCleanup(
          this.provider.providerId,
          'network',
          networkRow.provider_network_id,
          'verified',
          'removed',
        );
        db.prepare("UPDATE lab_networks SET state = 'removed', updated_at = ? WHERE id = ?").run(
          new Date().toISOString(),
          networkRow.id,
        );
      } catch (err) {
        cleanupFailed = true;
        errors.push(err instanceof Error ? redactString(err.message) : 'Failed removing isolated network.');
        this.markResourceCleanup(
          this.provider.providerId,
          'network',
          networkRow.provider_network_id,
          'failed',
          'error',
        );
        db.prepare("UPDATE lab_networks SET state = 'cleanup_required', updated_at = ? WHERE id = ?").run(
          new Date().toISOString(),
          networkRow.id,
        );
      }
    } else if (networkRow) {
      db.prepare("UPDATE lab_networks SET state = 'removed', updated_at = ? WHERE id = ?").run(
        new Date().toISOString(),
        networkRow.id,
      );
    }

    if (cleanupFailed) {
      const detail = errors.join(' | ');
      this.transitionLabSafely(labId, 'error', detail);
      this.updateLabTracking(labId, {
        providerState: 'partial',
        lastKnownState: 'error',
        verificationStatus: 'mismatch',
        cleanupStatus: 'failed',
        cleanupDetail: detail,
        lastError: detail,
      });
      this.recordIssue({
        kind: 'cleanup-failed',
        severity: 'error',
        labId,
        resourceId: null,
        resourceType: null,
        resourceName: ctx.lab.name,
        ownershipVerified: true,
        summary: `Lab removal failed to verify full cleanup: ${detail}`,
        recommendedAction: 'Inspect Docker state, run Reconcile, and retry cleanup once resolved.',
      });
      this.failedCleanupJobs.set(ctx.jobId, detail);
      return {
        success: false,
        executionTruth: 'real',
        exitCode: 1,
        failureReason: detail,
        cleanupRequired: true,
        cleanupDetail: detail,
      };
    }

    this.scopePolicy.revokeLabScope(labId, 'Lab destroyed and owned resources removed.');
    this.transitionLabSafely(labId, 'destroyed', 'All verified owned resources removed.');
    this.updateLabTracking(labId, {
      providerState: 'removed',
      lastKnownState: 'destroyed',
      verificationStatus: 'verified',
      cleanupStatus: 'verified',
      cleanupDetail: 'All KYJI-owned containers and isolated network removed cleanly.',
      lastError: null,
      lastInspectedAt: new Date().toISOString(),
    });

    this.audit.record({
      eventType: 'range.lab_removed',
      actor: 'range-manager',
      jobId: ctx.jobId,
      labId,
      providerId: this.provider.providerId,
      decision: 'allow',
      outcome: 'destroyed',
      message: `Removed lab "${ctx.lab.name}" and verified cleanup of owned resources.`,
    });

    this.onLabInactive?.(labId, 'Lab was removed and resources destroyed.');
    return { success: true, executionTruth: 'real', exitCode: 0 };
  }

  /**
   * Refreshes real target health & resource metrics from the provider.
   * Marks values null/unavailable when metrics cannot be obtained (never fabricates).
   */
  async refreshLabHealth(labId: string): Promise<ManagedLabDetail> {
    const lab = this.identity.getLab(labId);
    if (!lab) {
      throw new RangeManagerError('LAB_NOT_FOUND', `Lab "${labId}" was not found.`);
    }
    const status = await this.getProviderStatus(false);
    const db = this.database.getConnection();
    const now = new Date().toISOString();

    if (status.availability !== 'available') {
      this.updateLabTracking(labId, {
        verificationStatus: 'unknown',
        lastError: status.message,
      });
      return this.getLabDetails(labId);
    }

    const targets = this.identity.listTargetsForLab(labId);
    let anyRunning = false;
    let anyMissing = false;

    for (const target of targets) {
      if (!target.providerRef) continue;
      const metrics = await this.provider.inspectTargetHealth(target.id, target.providerRef);
      if (metrics.providerState === 'running') anyRunning = true;
      if (metrics.providerState === 'missing') anyMissing = true;

      db.prepare(
        'UPDATE managed_target_configs SET last_health_json = ?, updated_at = ? WHERE target_id = ?',
      ).run(JSON.stringify(metrics), now, target.id);
    }

    const actualProviderState = anyMissing ? 'missing' : anyRunning ? 'running' : 'stopped';
    const mismatch =
      (lab.lifecycleState === 'running' && !anyRunning) ||
      (lab.lifecycleState === 'stopped' && anyRunning) ||
      anyMissing;

    this.updateLabTracking(labId, {
      providerState: actualProviderState,
      verificationStatus: mismatch ? 'mismatch' : 'verified',
      lastInspectedAt: now,
    });

    return this.getLabDetails(labId);
  }

  /**
   * Non-destructive reconciliation comparing SQLite managed records against
   * KYJI-owned provider resources. NEVER auto-deletes any resource.
   */
  async reconcile(): Promise<ReconciliationReport> {
    const checkedAt = new Date().toISOString();
    const status = await this.getProviderStatus(true);
    const db = this.database.getConnection();

    // Detect interrupted labs regardless of provider availability.
    const interruptedLabs = this.identity
      .listLabs()
      .filter(
        (l) =>
          l.lifecycleState === 'provisioning' ||
          l.lifecycleState === 'stopping' ||
          l.lifecycleState === 'resetting',
      );

    for (const lab of interruptedLabs) {
      const priorState = lab.lifecycleState;
      this.transitionLabSafely(lab.id, 'error', 'Interrupted operation detected during reconciliation.');
      this.updateLabTracking(lab.id, {
        verificationStatus: 'mismatch',
        cleanupStatus: 'pending',
        cleanupDetail: `Interrupted during "${priorState}". Manual inspection or recovery required.`,
      });
      this.recordIssue({
        kind: 'interrupted-operation',
        severity: 'error',
        labId: lab.id,
        resourceId: null,
        resourceType: null,
        resourceName: lab.name,
        ownershipVerified: true,
        summary: `Lab "${lab.name}" was interrupted during "${priorState}".`,
        recommendedAction: 'Verify provider state and stop/remove remaining resources manually through Lab Manager.',
      });
    }

    if (status.availability !== 'available') {
      const openIssues = this.listOpenIssues();
      return {
        providerAvailability: status.availability,
        inspectedLabs: interruptedLabs.length,
        inspectedResources: 0,
        issuesFound: openIssues.length,
        issues: openIssues,
        checkedAt,
        message: `Provider is ${status.availability}; local interruption checks completed without touching provider resources.`,
      };
    }

    const liveResources = await this.provider.listManagedResources();
    const liveByKey = new Map<string, (typeof liveResources)[number]>();
    for (const res of liveResources) {
      liveByKey.set(`${res.resourceType}:${res.providerResourceId}`, res);
    }

    const dbResources = (
      db
        .prepare("SELECT * FROM managed_resources WHERE provider_id = ? AND cleanup_status != 'verified'")
        .all(this.provider.providerId) as ManagedResourceRow[]
    ).map(mapResourceRow);

    const matchedLiveKeys = new Set<string>();

    for (const dbRes of dbResources) {
      const key = `${dbRes.resourceType}:${dbRes.providerResourceId}`;
      const live = liveByKey.get(key);
      if (!live) {
        this.recordIssue({
          kind: 'missing-provider-resource',
          severity: 'warning',
          labId: dbRes.labId,
          resourceId: dbRes.providerResourceId,
          resourceType: dbRes.resourceType,
          resourceName: dbRes.resourceName,
          ownershipVerified: dbRes.ownershipVerified,
          summary: `Tracked ${dbRes.resourceType} "${dbRes.resourceName}" is missing from Docker.`,
          recommendedAction: 'Confirm whether it was removed externally and run lab removal or cleanup.',
        });
        this.updateLabTracking(dbRes.labId, { verificationStatus: 'mismatch' });
      } else {
        matchedLiveKeys.add(key);
        const verified = verifyOwnershipLabels(live.labels, {
          labId: dbRes.labId,
          resourceType: dbRes.resourceType,
        });
        if (!verified) {
          this.recordIssue({
            kind: 'ownership-unverified',
            severity: 'error',
            labId: dbRes.labId,
            resourceId: live.providerResourceId,
            resourceType: live.resourceType,
            resourceName: live.name,
            ownershipVerified: false,
            summary: `Resource "${live.name}" labels do not match expected KYJI ownership.`,
            recommendedAction: 'Do NOT auto-delete. Inspect resource ownership manually in Docker.',
          });
        } else if (live.state !== dbRes.providerState) {
          this.updateResourceProviderState(
            this.provider.providerId,
            dbRes.resourceType,
            dbRes.providerResourceId,
            live.state,
          );
          this.recordIssue({
            kind: 'state-mismatch',
            severity: 'info',
            labId: dbRes.labId,
            resourceId: live.providerResourceId,
            resourceType: live.resourceType,
            resourceName: live.name,
            ownershipVerified: true,
            summary: `Resource "${live.name}" changed state from "${dbRes.providerState}" to "${live.state}".`,
            recommendedAction: 'Refresh lab health or update lab state.',
          });
        }
      }
    }

    // Any managed-labeled resource NOT matched by active DB row is an orphan (never auto-deleted!).
    for (const [key, live] of liveByKey.entries()) {
      if (matchedLiveKeys.has(key)) continue;
      const verified = verifyOwnershipLabels(live.labels, { resourceType: live.resourceType });
      this.recordIssue({
        kind: verified ? 'orphan-managed-resource' : 'ownership-unverified',
        severity: verified ? 'warning' : 'error',
        labId: live.labels[KYJI_OWNERSHIP_LABELS.labId] ?? null,
        resourceId: live.providerResourceId,
        resourceType: live.resourceType,
        resourceName: live.name,
        ownershipVerified: verified,
        summary: verified
          ? `Orphaned KYJI-managed ${live.resourceType} "${live.name}" has no matching active lab record.`
          : `Resource "${live.name}" carries partial managed labels; ownership unverified.`,
        recommendedAction: verified
          ? 'Review and use explicit orphan cleanup if no longer needed.'
          : 'Do NOT delete automatically; inspect manually in Docker.',
      });
    }

    const openIssues = this.listOpenIssues();
    this.audit.record({
      eventType: 'range.reconciled',
      actor: 'range-manager',
      providerId: this.provider.providerId,
      decision: 'info',
      outcome: openIssues.length === 0 ? 'clean' : 'issues-found',
      message: `Reconciled ${liveResources.length} managed provider resource(s); ${openIssues.length} open issue(s).`,
    });

    return {
      providerAvailability: status.availability,
      inspectedLabs: this.identity.listLabs().length,
      inspectedResources: liveResources.length,
      issuesFound: openIssues.length,
      issues: openIssues,
      checkedAt,
      message:
        openIssues.length === 0
          ? 'All tracked resources match verified provider state.'
          : `Detected ${openIssues.length} reconciliation issue(s). No resources were automatically deleted.`,
    };
  }

  /**
   * Explicitly removes ONE positively verified KYJI-owned orphaned resource.
   * Refuses deletion if ownership labels are missing or unverified.
   */
  async removeOrphanResource(issueId: string, actor = 'local-user'): Promise<ReconciliationReport> {
    const db = this.database.getConnection();
    const issueRow = db
      .prepare('SELECT * FROM reconciliation_issues WHERE id = ? AND resolved_at IS NULL')
      .get(issueId) as ReconciliationIssueRow | undefined;

    if (!issueRow) {
      throw new RangeManagerError('LAB_NOT_FOUND', `Open reconciliation issue "${issueId}" was not found.`);
    }
    if (issueRow.kind !== 'orphan-managed-resource' || !issueRow.resource_id || !issueRow.resource_type) {
      throw new RangeManagerError(
        'UNSAFE_CONFIGURATION',
        'Only verified orphaned managed resources can be removed via orphan cleanup.',
      );
    }
    if (issueRow.ownership_verified !== 1) {
      throw new RangeManagerError(
        'OWNERSHIP_UNVERIFIED',
        'Refusing to remove resource whose KYJI ownership is unverified.',
      );
    }

    // Re-verify live ownership directly from the provider before deleting.
    if (issueRow.resource_type === 'container') {
      const live = await this.provider.inspectTarget(issueRow.resource_id);
      if (live && !verifyOwnershipLabels(live.labels, { resourceType: 'container' })) {
        throw new RangeManagerError(
          'OWNERSHIP_UNVERIFIED',
          'Live container ownership labels failed verification. Deletion aborted.',
        );
      }
      if (live) await this.provider.removeTarget(issueRow.resource_id);
    } else if (issueRow.resource_type === 'network') {
      const live = await this.provider.inspectNetwork(issueRow.resource_id);
      if (live && !verifyOwnershipLabels(live.labels, { resourceType: 'network' })) {
        throw new RangeManagerError(
          'OWNERSHIP_UNVERIFIED',
          'Live network ownership labels failed verification. Deletion aborted.',
        );
      }
      if (live) await this.provider.removeNetwork(issueRow.resource_id);
    } else {
      throw new RangeManagerError('UNSAFE_CONFIGURATION', 'Unsupported orphan resource type.');
    }

    const now = new Date().toISOString();
    db.prepare('UPDATE reconciliation_issues SET resolved_at = ? WHERE id = ?').run(now, issueId);

    this.audit.record({
      eventType: 'range.orphan_removed',
      actor,
      labId: issueRow.lab_id,
      providerId: this.provider.providerId,
      decision: 'allow',
      outcome: 'removed',
      message: `Removed verified orphaned ${issueRow.resource_type} "${issueRow.resource_name ?? issueRow.resource_id}".`,
    });

    return this.reconcile();
  }

  listLabs(): ManagedLabSummary[] {
    const labs = this.identity.listLabs();
    const summaries: ManagedLabSummary[] = [];
    for (const lab of labs) {
      const s = this.tryGetLabSummary(lab.id);
      if (s) summaries.push(s);
    }
    return summaries;
  }

  getLabDetails(labId: string): ManagedLabDetail {
    const summary = this.tryGetLabSummary(labId);
    if (!summary) {
      throw new RangeManagerError('LAB_NOT_FOUND', `Lab "${labId}" was not found.`);
    }

    const db = this.database.getConnection();
    const targets = this.identity.listTargetsForLab(labId);
    const targetDetails: ManagedTargetDetail[] = targets.map((t) => {
      const tc = db
        .prepare('SELECT * FROM managed_target_configs WHERE target_id = ?')
        .get(t.id) as ManagedTargetConfigRow | undefined;
      const imgRow = tc
        ? (db.prepare('SELECT * FROM lab_images WHERE id = ?').get(tc.image_id) as LabImageRow | undefined)
        : undefined;
      const health = tc?.last_health_json
        ? (JSON.parse(tc.last_health_json) as TargetHealthMetrics)
        : null;

      return {
        id: t.id,
        labId: t.labId,
        name: t.name,
        targetType: t.targetType,
        lifecycleState: t.lifecycleState,
        ipAddress: t.ipAddress,
        hostname: t.hostname,
        allowedPorts: t.allowedPorts,
        identityRevision: t.identityRevision,
        providerRef: t.providerRef,
        image: imgRow ? mapImageRow(imgRow) : null,
        resourceLimits: tc
          ? (JSON.parse(tc.resource_limits_json) as TargetResourceLimits)
          : DEFAULT_TARGET_RESOURCE_LIMITS,
        hardening: tc
          ? (JSON.parse(tc.hardening_json) as ContainerHardeningSpec)
          : DEFAULT_CONTAINER_HARDENING,
        health,
      };
    });

    const resources = (
      db
        .prepare('SELECT * FROM managed_resources WHERE lab_id = ? ORDER BY created_at ASC')
        .all(labId) as ManagedResourceRow[]
    ).map(mapResourceRow);

    const issues = (
      db
        .prepare('SELECT * FROM reconciliation_issues WHERE lab_id = ? AND resolved_at IS NULL ORDER BY detected_at DESC')
        .all(labId) as ReconciliationIssueRow[]
    ).map(mapIssueRow);

    return {
      ...summary,
      targets: targetDetails,
      resources,
      issues,
    };
  }

  listOpenIssues(): ReconciliationIssue[] {
    const db = this.database.getConnection();
    return (
      db
        .prepare('SELECT * FROM reconciliation_issues WHERE resolved_at IS NULL ORDER BY detected_at DESC')
        .all() as ReconciliationIssueRow[]
    ).map(mapIssueRow);
  }

  private tryGetLabSummary(labId: string): ManagedLabSummary | null {
    const lab = this.identity.getLab(labId);
    if (!lab) return null;
    const cfg = this.getLabConfigRow(labId);
    if (!cfg) return null;
    const netRow = this.getNetworkRow(labId);
    const db = this.database.getConnection();
    const targetCount = (
      db.prepare('SELECT COUNT(*) AS count FROM targets WHERE lab_id = ?').get(labId) as { count: number }
    ).count;
    const openIssueCount = (
      db
        .prepare('SELECT COUNT(*) AS count FROM reconciliation_issues WHERE lab_id = ? AND resolved_at IS NULL')
        .get(labId) as { count: number }
    ).count;

    return {
      id: lab.id,
      name: lab.name,
      description: cfg.description,
      providerId: lab.providerId,
      owner: lab.owner,
      configRevision: cfg.config_revision,
      topologyRevision: lab.topologyRevision,
      lifecycleState: lab.lifecycleState,
      requestedState: cfg.requested_state,
      providerState: cfg.provider_state,
      lastKnownState: cfg.last_known_state,
      verificationStatus: cfg.verification_status,
      cleanupStatus: cfg.cleanup_status,
      cleanupDetail: cfg.cleanup_detail,
      lastError: cfg.last_error,
      lastInspectedAt: cfg.last_inspected_at,
      network: netRow ? mapNetworkRow(netRow) : null,
      labLimits: JSON.parse(cfg.lab_limits_json) as LabResourceLimits,
      resourceEnforcement: JSON.parse(cfg.resource_enforcement_json) as ResourceEnforcementReport,
      targetCount,
      openIssueCount,
      createdAt: cfg.created_at,
      updatedAt: cfg.updated_at,
    };
  }

  private getLabConfigRow(labId: string): ManagedLabConfigRow | null {
    const db = this.database.getConnection();
    return (
      (db.prepare('SELECT * FROM managed_lab_configs WHERE lab_id = ?').get(labId) as
        | ManagedLabConfigRow
        | undefined) ?? null
    );
  }

  private getNetworkRow(labId: string): LabNetworkRow | null {
    const db = this.database.getConnection();
    return (
      (db.prepare('SELECT * FROM lab_networks WHERE lab_id = ?').get(labId) as
        | LabNetworkRow
        | undefined) ?? null
    );
  }

  private updateLabTracking(
    labId: string,
    patch: Partial<{
      requestedState: string | null;
      providerState: string;
      lastKnownState: string;
      verificationStatus: ManagedLabConfigRow['verification_status'];
      cleanupStatus: ManagedLabConfigRow['cleanup_status'];
      cleanupDetail: string | null;
      lastError: string | null;
      lastInspectedAt: string | null;
      resourceEnforcement: ResourceEnforcementReport;
    }>,
  ): void {
    const current = this.getLabConfigRow(labId);
    if (!current) return;
    const db = this.database.getConnection();
    db.prepare(`
      UPDATE managed_lab_configs
         SET requested_state = ?,
             provider_state = ?,
             last_known_state = ?,
             verification_status = ?,
             cleanup_status = ?,
             cleanup_detail = ?,
             last_error = ?,
             last_inspected_at = ?,
             resource_enforcement_json = ?,
             updated_at = ?
       WHERE lab_id = ?
    `).run(
      patch.requestedState !== undefined ? patch.requestedState : current.requested_state,
      patch.providerState ?? current.provider_state,
      patch.lastKnownState ?? current.last_known_state,
      patch.verificationStatus ?? current.verification_status,
      patch.cleanupStatus ?? current.cleanup_status,
      patch.cleanupDetail !== undefined ? patch.cleanupDetail : current.cleanup_detail,
      patch.lastError !== undefined
        ? patch.lastError
          ? redactString(patch.lastError).slice(0, 1000)
          : null
        : current.last_error,
      patch.lastInspectedAt !== undefined ? patch.lastInspectedAt : current.last_inspected_at,
      patch.resourceEnforcement
        ? JSON.stringify(patch.resourceEnforcement)
        : current.resource_enforcement_json,
      new Date().toISOString(),
      labId,
    );
  }

  private upsertManagedResource(params: {
    labId: string;
    targetId: string | null;
    providerId: string;
    providerResourceId: string;
    resourceType: ManagedResourceRecord['resourceType'];
    resourceName: string;
    configRevision: number;
    ownershipVerified: boolean;
    providerState: string;
    cleanupStatus: ManagedResourceRecord['cleanupStatus'];
  }): void {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const id = generateSecureId('res');
    db.prepare(`
      INSERT INTO managed_resources (
        id, lab_id, target_id, provider_id, provider_resource_id, resource_type,
        resource_name, config_revision, ownership_verified, provider_state, cleanup_status,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(provider_id, resource_type, provider_resource_id) DO UPDATE SET
        config_revision = excluded.config_revision,
        ownership_verified = excluded.ownership_verified,
        provider_state = excluded.provider_state,
        cleanup_status = excluded.cleanup_status,
        updated_at = excluded.updated_at
    `).run(
      id,
      params.labId,
      params.targetId,
      params.providerId,
      params.providerResourceId,
      params.resourceType,
      params.resourceName,
      params.configRevision,
      params.ownershipVerified ? 1 : 0,
      params.providerState,
      params.cleanupStatus,
      now,
      now,
    );
  }

  private updateResourceProviderState(
    providerId: string,
    resourceType: ManagedResourceRecord['resourceType'],
    providerResourceId: string,
    state: string,
  ): void {
    const db = this.database.getConnection();
    db.prepare(`
      UPDATE managed_resources
         SET provider_state = ?, updated_at = ?
       WHERE provider_id = ? AND resource_type = ? AND provider_resource_id = ?
    `).run(state, new Date().toISOString(), providerId, resourceType, providerResourceId);
  }

  private markResourceCleanup(
    providerId: string,
    resourceType: ManagedResourceRecord['resourceType'],
    providerResourceId: string,
    cleanupStatus: ManagedResourceRecord['cleanupStatus'],
    providerState: string,
  ): void {
    const db = this.database.getConnection();
    db.prepare(`
      UPDATE managed_resources
         SET cleanup_status = ?, provider_state = ?, updated_at = ?
       WHERE provider_id = ? AND resource_type = ? AND provider_resource_id = ?
    `).run(cleanupStatus, providerState, new Date().toISOString(), providerId, resourceType, providerResourceId);
  }

  private recordIssue(input: {
    kind: ReconciliationIssue['kind'];
    severity: ReconciliationIssue['severity'];
    labId: string | null;
    resourceId: string | null;
    resourceType: ReconciliationIssue['resourceType'];
    resourceName: string | null;
    ownershipVerified: boolean;
    summary: string;
    recommendedAction: string;
  }): void {
    const db = this.database.getConnection();
    const existing = db
      .prepare(
        `SELECT id FROM reconciliation_issues
          WHERE resolved_at IS NULL
            AND kind = ?
            AND COALESCE(lab_id, '') = COALESCE(?, '')
            AND COALESCE(resource_id, '') = COALESCE(?, '')`,
      )
      .get(input.kind, input.labId, input.resourceId) as { id: string } | undefined;
    if (existing) return;

    db.prepare(`
      INSERT INTO reconciliation_issues (
        id, kind, severity, lab_id, resource_id, resource_type, resource_name,
        ownership_verified, summary, recommended_action, detected_at, resolved_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
    `).run(
      generateSecureId('iss'),
      input.kind,
      input.severity,
      input.labId,
      input.resourceId,
      input.resourceType,
      input.resourceName,
      input.ownershipVerified ? 1 : 0,
      redactString(input.summary).slice(0, 500),
      input.recommendedAction.slice(0, 300),
      new Date().toISOString(),
    );
  }

  /**
   * Exposed for testing stale-approval invalidation when lab configuration advances.
   */
  bumpConfigRevision(labId: string, reason = 'Lab configuration updated.'): number {
    const db = this.database.getConnection();
    const cfg = this.getLabConfigRow(labId);
    if (!cfg) {
      throw new RangeManagerError('LAB_NOT_FOUND', `Lab "${labId}" was not found.`);
    }
    const nextRev = cfg.config_revision + 1;
    db.prepare('UPDATE managed_lab_configs SET config_revision = ?, updated_at = ? WHERE lab_id = ?').run(
      nextRev,
      new Date().toISOString(),
      labId,
    );
    this.identity.bumpTopologyRevision(labId, reason);
    return nextRev;
  }

  getDefaultLabLimits(): LabResourceLimits {
    return DEFAULT_LAB_RESOURCE_LIMITS;
  }
}

export { BrokerError };
