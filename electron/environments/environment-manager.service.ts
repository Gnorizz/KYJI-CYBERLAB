import { randomUUID } from 'node:crypto';
import {
  DEFAULT_CONTAINER_HARDENING,
  DEFAULT_TARGET_RESOURCE_LIMITS,
  type ContainerHardeningSpec,
  type TargetResourceLimits,
} from '@shared/contracts/range';
import {
  DEFAULT_ENVIRONMENT_LIMITS,
  ENVIRONMENT_HARD_CEILINGS,
  canTransitionEnvironment,
  type ConfirmEnvironmentActionInput,
  type CreateEnvironmentFromTemplateInput,
  type CreateEnvironmentInput,
  type EnvironmentActionOutcome,
  type EnvironmentActionTicket,
  type EnvironmentDetail,
  type EnvironmentLifecycleAction,
  type EnvironmentProvisioningRun,
  type EnvironmentResourceEstimate,
  type EnvironmentResourceLimits,
  type EnvironmentRevision,
  type EnvironmentState,
  type EnvironmentSummary,
  type EnvironmentTargetRole,
  type EnvironmentTargetSummary,
  type RequestEnvironmentActionInput,
  type TemplateReadinessReport,
  type TopologyReport,
} from '@shared/contracts/environments';
import type { RiskLevel } from '@shared/contracts/execution';
import type { AdapterCleanupResult, AdapterExecutionContext, AdapterExecutionResult } from '../execution/adapter';
import type { SecurityAuditService } from '../execution/audit.service';
import { BrokerError, type ExecutionBroker } from '../execution/broker.service';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import {
  assertIsolationCapabilitiesEnforceable,
  buildOwnershipLabels,
  cidrsOverlap,
  isIpInCidr,
  sanitizeDockerResourceName,
  validateHardeningSpec,
  validateImageReference,
  validateLabNetworkPolicy,
  verifyOwnershipLabels,
} from '../range/policy';
import type { LabProvider } from '../range/provider';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import { EnvironmentError } from './errors';
import {
  checkTemplateReadiness,
  estimateEnvironmentResources,
  getEnvironmentTemplate,
  listEnvironmentTemplates,
} from './templates';
import {
  EnvironmentTopologyService,
  MULTI_HOME_ALLOWED_ROLES,
} from './topology.service';

interface EnvRow {
  id: string;
  lab_id: string;
  name: string;
  description: string;
  template_id: string | null;
  template_version: string | null;
  template_sha256: string | null;
  provider_id: string;
  state: EnvironmentState;
  topology_revision: number;
  config_revision: number;
  limits_json: string;
  resource_estimate_json: string;
  verification_status: EnvironmentSummary['verificationStatus'];
  last_error: string | null;
  last_verified_at: string | null;
  created_at: string;
  updated_at: string;
}

interface RoleRow {
  target_id: string;
  environment_id: string;
  lab_id: string;
  role: EnvironmentTargetRole;
  multi_homed_authorized: number;
  image_reference: string;
  image_present_locally: number | null;
  resource_limits_json: string;
  hardening_json: string;
  health_status: EnvironmentTargetSummary['healthStatus'];
  last_checked_at: string | null;
  target_name: string;
  target_type: EnvironmentTargetSummary['targetType'];
  lifecycle_state: string;
  provider_ref: string | null;
  identity_revision: number;
  allowed_ports_json: string;
}

interface PendingEnvToken {
  readonly approvalToken: string;
  readonly environmentId: string;
  readonly action: EnvironmentLifecycleAction;
  readonly targetId: string | null;
  readonly createdAtMs: number;
}

interface RunCreatedResources {
  readonly createdNetworkIds: string[];
  readonly createdContainerIds: string[];
}

function parseJson<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function actionRiskLevel(action: EnvironmentLifecycleAction): RiskLevel {
  switch (action) {
    case 'remove':
      return 'high';
    case 'provision':
    case 'start':
    case 'stop':
    case 'restart-target':
      return 'medium';
    case 'pause':
    case 'resume':
      return 'low';
  }
}

function actionExpectedEffect(
  action: EnvironmentLifecycleAction,
  envName: string,
  targetCount: number,
  networkCount: number,
): string {
  switch (action) {
    case 'provision':
      return `Create ${networkCount} isolated internal Docker network(s) and ${targetCount} hardened container(s) for "${envName}". Zero automatic image pulls.`;
    case 'start':
      return `Start all provisioned containers in "${envName}" and verify isolated multi-segment attachments.`;
    case 'stop':
      return `Stop all running containers in "${envName}" gracefully.`;
    case 'pause':
      return `Pause all running containers in "${envName}".`;
    case 'resume':
      return `Resume paused containers in "${envName}".`;
    case 'restart-target':
      return `Restart one verified target container inside "${envName}".`;
    case 'remove':
      return `Remove ONLY KYJI-owned containers and internal networks created for "${envName}". Unowned resources are never deleted.`;
  }
}

/**
 * Coordinates Phase 7 multi-host Linux environments across multiple isolated
 * internal Docker networks, strictly behind Phase 2's ExecutionBroker.
 *
 * Security invariants:
 * - Zero renderer-to-Docker execution; every mutating lifecycle action requires a
 *   single-use ExecutionBroker approval ticket.
 * - Pending raw approval tokens remain exclusively in main-process memory.
 * - Rollback removes ONLY provider resources created during the current failed run,
 *   verifying KYJI ownership labels before every removal.
 * - Zero auto-pull, zero privileged containers, zero host networking, zero cross-lab links.
 */
export class EnvironmentManagerService {
  private readonly database: DatabaseService;
  private readonly provider: LabProvider;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly broker: ExecutionBroker;
  private readonly audit: SecurityAuditService;
  readonly topology: EnvironmentTopologyService;

  private readonly pendingTokens = new Map<string, PendingEnvToken>();
  private readonly runResources = new Map<string, RunCreatedResources>();
  private readonly onEnvironmentInactive: (labId: string, reason: string) => void;

  constructor(deps: {
    database: DatabaseService;
    provider: LabProvider;
    identity: IdentityService;
    scopePolicy: ScopePolicyService;
    broker: ExecutionBroker;
    audit: SecurityAuditService;
    onEnvironmentInactive?: (labId: string, reason: string) => void;
    onTopologyMutated?: (labId: string, reason: string) => void;
  }) {
    this.database = deps.database;
    this.provider = deps.provider;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.broker = deps.broker;
    this.audit = deps.audit;
    this.onEnvironmentInactive = deps.onEnvironmentInactive ?? (() => undefined);
    this.topology = new EnvironmentTopologyService({
      database: deps.database,
      provider: deps.provider,
      identity: deps.identity,
      audit: deps.audit,
      onTopologyMutated: deps.onTopologyMutated,
    });
  }

  getExecutionHandlers(): {
    dispatch: (ctx: AdapterExecutionContext) => Promise<AdapterExecutionResult>;
    cleanup: (jobId: string) => Promise<AdapterCleanupResult>;
  } {
    return {
      dispatch: (ctx) => this.executeBrokeredAction(ctx),
      cleanup: async (jobId) => {
        this.runResources.delete(jobId);
        return {
          verified: true,
          detail: 'Transient environment lifecycle tracking cleared.',
        };
      },
    };
  }

  private getEnvRow(environmentId: string): EnvRow {
    const db = this.database.getConnection();
    const row = db.prepare('SELECT * FROM environments WHERE id = ?').get(environmentId) as EnvRow | undefined;
    if (!row) {
      throw new EnvironmentError('ENV_NOT_FOUND', `Environment "${environmentId}" was not found.`);
    }
    return row;
  }

  private setEnvState(environmentId: string, nextState: EnvironmentState, lastError: string | null = null): void {
    const db = this.database.getConnection();
    const current = this.getEnvRow(environmentId);
    const allowed = current.state === nextState || canTransitionEnvironment(current.state, nextState);
    const targetState = allowed ? nextState : 'recovery-required';
    const now = new Date().toISOString();
    db.prepare(
      'UPDATE environments SET state = ?, last_error = ?, updated_at = ? WHERE id = ?',
    ).run(targetState, lastError ? redactString(lastError).slice(0, 500) : null, now, environmentId);
  }

  private mapTargetsForEnv(environmentId: string): EnvironmentTargetSummary[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare(
        `SELECT r.*, t.name AS target_name, t.target_type, t.lifecycle_state,
                t.provider_ref, t.identity_revision, t.allowed_ports_json
         FROM environment_target_roles r
         JOIN targets t ON t.id = r.target_id
         WHERE r.environment_id = ?
         ORDER BY r.created_at ASC`,
      )
      .all(environmentId) as RoleRow[];

    const attachments = this.topology.listAttachments(environmentId);

    return rows.map((row) => ({
      targetId: row.target_id,
      name: row.target_name,
      targetType: row.target_type,
      role: row.role,
      lifecycleState: row.lifecycle_state,
      providerRef: row.provider_ref,
      identityRevision: row.identity_revision,
      imageReference: row.image_reference,
      imagePresentLocally:
        row.image_present_locally === null ? null : row.image_present_locally === 1,
      multiHomedAuthorized: row.multi_homed_authorized === 1,
      allowedPorts: parseJson<number[]>(row.allowed_ports_json, []),
      resourceLimits: parseJson<TargetResourceLimits>(row.resource_limits_json, DEFAULT_TARGET_RESOURCE_LIMITS),
      hardening: parseJson<ContainerHardeningSpec>(row.hardening_json, DEFAULT_CONTAINER_HARDENING),
      healthStatus: row.health_status,
      attachedNetworkIds: attachments
        .filter((a) => a.targetId === row.target_id && a.state !== 'detached')
        .map((a) => a.networkId),
      lastCheckedAt: row.last_checked_at,
    }));
  }

  private mapSummary(row: EnvRow): EnvironmentSummary {
    const db = this.database.getConnection();
    const netCount = (
      db
        .prepare("SELECT COUNT(*) AS cnt FROM environment_networks WHERE environment_id = ? AND state != 'removed'")
        .get(row.id) as { cnt: number }
    ).cnt;
    const tgtCount = (
      db
        .prepare('SELECT COUNT(*) AS cnt FROM environment_target_roles WHERE environment_id = ?')
        .get(row.id) as { cnt: number }
    ).cnt;

    return {
      id: row.id,
      labId: row.lab_id,
      name: row.name,
      description: row.description,
      templateId: row.template_id,
      templateVersion: row.template_version,
      providerId: row.provider_id,
      state: row.state,
      topologyRevision: row.topology_revision,
      configRevision: row.config_revision,
      networkCount: netCount,
      targetCount: tgtCount,
      limits: parseJson<EnvironmentResourceLimits>(row.limits_json, DEFAULT_ENVIRONMENT_LIMITS),
      resourceEstimate: parseJson<EnvironmentResourceEstimate>(row.resource_estimate_json, {
        targetCount: tgtCount,
        networkCount: netCount,
        totalCpuCores: 0,
        totalMemoryMb: 0,
        totalPids: 0,
        withinCeilings: true,
        warnings: [],
      }),
      verificationStatus: row.verification_status,
      lastError: row.last_error,
      lastVerifiedAt: row.last_verified_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  listEnvironments(): EnvironmentSummary[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM environments ORDER BY updated_at DESC LIMIT 50')
      .all() as EnvRow[];
    return rows.map((r) => this.mapSummary(r));
  }

  getEnvironmentDetail(environmentId: string): EnvironmentDetail {
    const row = this.getEnvRow(environmentId);
    const db = this.database.getConnection();
    const summary = this.mapSummary(row);
    const revRows = db
      .prepare('SELECT * FROM environment_revisions WHERE environment_id = ? ORDER BY revision DESC LIMIT 40')
      .all(environmentId) as Array<{
      id: string;
      environment_id: string;
      revision: number;
      change_kind: EnvironmentRevision['changeKind'];
      summary: string;
      actor: string;
      created_at: string;
    }>;
    const runRows = db
      .prepare('SELECT * FROM environment_provisioning_runs WHERE environment_id = ? ORDER BY started_at DESC LIMIT 20')
      .all(environmentId) as Array<{
      id: string;
      environment_id: string;
      job_id: string | null;
      action: EnvironmentProvisioningRun['action'];
      status: EnvironmentProvisioningRun['status'];
      total_steps: number;
      completed_steps: number;
      failed_step: string | null;
      rollback_status: EnvironmentProvisioningRun['rollbackStatus'];
      detail: string | null;
      started_at: string;
      completed_at: string | null;
    }>;

    const topologyFindings: string[] = [];
    if (summary.verificationStatus === 'unavailable') {
      topologyFindings.push('Docker provider unavailable; live topology verification has not run.');
    } else if (summary.verificationStatus === 'unverified') {
      topologyFindings.push('Topology has not been verified against live container state yet.');
    }

    return {
      ...summary,
      networks: this.topology.listNetworks(environmentId),
      targets: this.mapTargetsForEnv(environmentId),
      attachments: this.topology.listAttachments(environmentId),
      commRules: this.topology.listCommRules(environmentId),
      revisions: revRows.map((r) => ({
        id: r.id,
        environmentId: r.environment_id,
        revision: r.revision,
        changeKind: r.change_kind,
        summary: r.summary,
        actor: r.actor,
        createdAt: r.created_at,
      })),
      provisioningRuns: runRows.map((r) => ({
        id: r.id,
        environmentId: r.environment_id,
        jobId: r.job_id,
        action: r.action,
        status: r.status,
        totalSteps: r.total_steps,
        completedSteps: r.completed_steps,
        failedStep: r.failed_step,
        rollbackStatus: r.rollback_status,
        detail: r.detail,
        startedAt: r.started_at,
        completedAt: r.completed_at,
      })),
      topologyFindings,
    };
  }

  listTemplates() {
    return listEnvironmentTemplates();
  }

  checkTemplateReadiness(templateId: string): Promise<TemplateReadinessReport> {
    return checkTemplateReadiness(templateId, this.provider);
  }

  createEnvironment(
    input: CreateEnvironmentInput,
    options?: {
      templateMeta?: { id: string; version: string; sha256: string };
      actor?: string;
    },
  ): EnvironmentDetail {
    const db = this.database.getConnection();
    const actor = options?.actor ?? 'local-operator';

    const envCount = (db.prepare('SELECT COUNT(*) AS cnt FROM environments').get() as { cnt: number }).cnt;
    if (envCount >= ENVIRONMENT_HARD_CEILINGS.maxEnvironments) {
      throw new EnvironmentError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Maximum environment count (${ENVIRONMENT_HARD_CEILINGS.maxEnvironments}) reached.`,
      );
    }

    const limits: EnvironmentResourceLimits = input.limits ?? DEFAULT_ENVIRONMENT_LIMITS;
    if (input.networks.length > limits.maxNetworks) {
      throw new EnvironmentError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Network segment count (${input.networks.length}) exceeds environment ceiling (${limits.maxNetworks}).`,
      );
    }
    if (input.targets.length > limits.maxTargets) {
      throw new EnvironmentError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Target count (${input.targets.length}) exceeds environment ceiling (${limits.maxTargets}).`,
      );
    }

    // Validate segments: unique keys, RFC1918 private, zero overlap
    const seenKeys = new Set<string>();
    const validatedCidrs: Array<{ key: string; cidr: string }> = [];
    for (const net of input.networks) {
      if (seenKeys.has(net.segmentKey)) {
        throw new EnvironmentError('INVALID_PAYLOAD', `Duplicate segment key "${net.segmentKey}".`);
      }
      seenKeys.add(net.segmentKey);
      validateLabNetworkPolicy({
        subnetCidr: net.subnetCidr,
        allowInternet: false,
        hostNetwork: false,
        targetIps: [],
      });
      for (const prev of validatedCidrs) {
        if (cidrsOverlap(prev.cidr, net.subnetCidr)) {
          throw new EnvironmentError(
            'UNSAFE_CONFIGURATION',
            `Segment "${net.segmentKey}" (${net.subnetCidr}) overlaps with "${prev.key}" (${prev.cidr}).`,
          );
        }
      }
      validatedCidrs.push({ key: net.segmentKey, cidr: net.subnetCidr });
    }

    const netCidrByKey = new Map(input.networks.map((n) => [n.segmentKey, n.subnetCidr]));
    const assignedIps = new Map<string, Set<string>>();

    // Validate targets, images, hardening, IPs, multi-homing authorization
    const targetsWithLimits = input.targets.map((t) => {
      validateImageReference(t.imageReference);
      const hardening = validateHardeningSpec(t.hardening ?? DEFAULT_CONTAINER_HARDENING);
      const resourceLimits = t.resourceLimits ?? DEFAULT_TARGET_RESOURCE_LIMITS;

      const primaryCidr = netCidrByKey.get(t.primarySegmentKey);
      if (!primaryCidr) {
        throw new EnvironmentError(
          'ENV_NETWORK_NOT_FOUND',
          `Target "${t.name}" references unknown primary segment "${t.primarySegmentKey}".`,
        );
      }
      if (!isIpInCidr(t.primaryIp, primaryCidr)) {
        throw new EnvironmentError(
          'UNSAFE_CONFIGURATION',
          `Target "${t.name}" primary IP "${t.primaryIp}" lies outside "${primaryCidr}".`,
        );
      }
      const pSet = assignedIps.get(t.primarySegmentKey) ?? new Set<string>();
      if (pSet.has(t.primaryIp)) {
        throw new EnvironmentError(
          'INVALID_PAYLOAD',
          `Duplicate IP "${t.primaryIp}" in segment "${t.primarySegmentKey}".`,
        );
      }
      pSet.add(t.primaryIp);
      assignedIps.set(t.primarySegmentKey, pSet);

      if (t.secondarySegmentKey || t.secondaryIp) {
        if (!t.secondarySegmentKey || !t.secondaryIp) {
          throw new EnvironmentError(
            'INVALID_PAYLOAD',
            `Target "${t.name}" must specify both secondarySegmentKey and secondaryIp for multi-homing.`,
          );
        }
        if (t.secondarySegmentKey === t.primarySegmentKey) {
          throw new EnvironmentError(
            'INVALID_PAYLOAD',
            `Target "${t.name}" cannot attach twice to the same segment "${t.secondarySegmentKey}".`,
          );
        }
        if (t.multiHomedAuthorized !== true) {
          throw new EnvironmentError(
            'ENV_MULTI_HOME_DENIED',
            `Target "${t.name}" requests multi-homing without explicit authorization.`,
          );
        }
        if (!MULTI_HOME_ALLOWED_ROLES.has(t.role)) {
          throw new EnvironmentError(
            'ENV_MULTI_HOME_DENIED',
            `Role "${t.role}" on target "${t.name}" is not authorized for multi-homing.`,
          );
        }
        const secondaryCidr = netCidrByKey.get(t.secondarySegmentKey);
        if (!secondaryCidr) {
          throw new EnvironmentError(
            'ENV_NETWORK_NOT_FOUND',
            `Target "${t.name}" references unknown secondary segment "${t.secondarySegmentKey}".`,
          );
        }
        if (!isIpInCidr(t.secondaryIp, secondaryCidr)) {
          throw new EnvironmentError(
            'UNSAFE_CONFIGURATION',
            `Target "${t.name}" secondary IP "${t.secondaryIp}" lies outside "${secondaryCidr}".`,
          );
        }
        const sSet = assignedIps.get(t.secondarySegmentKey) ?? new Set<string>();
        if (sSet.has(t.secondaryIp)) {
          throw new EnvironmentError(
            'INVALID_PAYLOAD',
            `Duplicate IP "${t.secondaryIp}" in segment "${t.secondarySegmentKey}".`,
          );
        }
        sSet.add(t.secondaryIp);
        assignedIps.set(t.secondarySegmentKey, sSet);
      }

      return { ...t, hardening, resourceLimits };
    });

    const estimate = estimateEnvironmentResources({
      networkCount: input.networks.length,
      targets: targetsWithLimits,
      limits,
    });
    if (!estimate.withinCeilings) {
      throw new EnvironmentError(
        'RESOURCE_LIMIT_EXCEEDED',
        estimate.warnings[0] ?? 'Environment exceeds conservative resource ceilings.',
      );
    }

    const envId = `env-${randomUUID()}`;
    const now = new Date().toISOString();

    const lab = this.identity.registerLab({
      name: input.name,
      providerId: this.provider.providerId,
      lifecycleState: 'draft',
      owner: actor,
      provenance: options?.templateMeta ? 'mission-template' : 'user-created',
    });

    const registeredTargetIds: string[] = [];
    const networkIdByKey = new Map<string, string>();
    const tx = db.transaction(() => {
      db.prepare(
        `INSERT INTO environments (
          id, lab_id, name, description, template_id, template_version, template_sha256,
          provider_id, state, topology_revision, config_revision, limits_json,
          resource_estimate_json, verification_status, last_error, last_verified_at,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'planned', 1, 1, ?, ?, 'unverified', NULL, NULL, ?, ?)`,
      ).run(
        envId,
        lab.id,
        input.name,
        input.description ?? '',
        options?.templateMeta?.id ?? null,
        options?.templateMeta?.version ?? null,
        options?.templateMeta?.sha256 ?? null,
        this.provider.providerId,
        JSON.stringify(limits),
        JSON.stringify(estimate),
        now,
        now,
      );

      for (const net of input.networks) {
        const netId = `net-${randomUUID()}`;
        networkIdByKey.set(net.segmentKey, netId);
        const dockerNetName = sanitizeDockerResourceName(
          'envnet',
          `${lab.id.slice(-8)}-${net.segmentKey}-${netId.slice(-6)}`,
        );
        db.prepare(
          `INSERT INTO environment_networks (
            id, environment_id, lab_id, segment_key, name, docker_network_name,
            provider_network_id, subnet_cidr, gateway_ip, purpose, isolation_mode,
            allow_internet, allow_host_network, allow_cross_lab, state,
            enforcement_status, ownership_verified, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, 'isolated-internal', 0, 0, 0, 'planned', 'unknown', 0, ?, ?)`,
        ).run(netId, envId, lab.id, net.segmentKey, net.name, dockerNetName, net.subnetCidr, net.purpose, now, now);
      }

      for (const t of targetsWithLimits) {
        const registeredTarget = this.identity.registerTarget({
          labId: lab.id,
          name: t.name,
          targetType: t.targetType,
          lifecycleState: 'registered',
          ipAddress: t.primaryIp,
          hostname: t.name.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 63),
          allowedPorts: t.allowedPorts ?? [],
        });
        registeredTargetIds.push(registeredTarget.id);

        db.prepare(
          `INSERT INTO environment_target_roles (
            target_id, environment_id, lab_id, role, multi_homed_authorized,
            image_reference, image_present_locally, resource_limits_json,
            hardening_json, health_status, last_checked_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, 'unknown', NULL, ?, ?)`,
        ).run(
          registeredTarget.id,
          envId,
          lab.id,
          t.role,
          t.multiHomedAuthorized === true ? 1 : 0,
          t.imageReference,
          JSON.stringify(t.resourceLimits),
          JSON.stringify(t.hardening),
          now,
          now,
        );

        const primaryNetId = networkIdByKey.get(t.primarySegmentKey)!;
        db.prepare(
          `INSERT INTO environment_network_attachments (
            id, environment_id, lab_id, network_id, target_id, ip_address,
            is_primary, state, ownership_verified, attached_at, detached_at
          ) VALUES (?, ?, ?, ?, ?, ?, 1, 'planned', 0, ?, NULL)`,
        ).run(`att-${randomUUID()}`, envId, lab.id, primaryNetId, registeredTarget.id, t.primaryIp, now);

        if (t.secondarySegmentKey && t.secondaryIp) {
          const secondaryNetId = networkIdByKey.get(t.secondarySegmentKey)!;
          db.prepare(
            `INSERT INTO environment_network_attachments (
              id, environment_id, lab_id, network_id, target_id, ip_address,
              is_primary, state, ownership_verified, attached_at, detached_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, 'planned', 0, ?, NULL)`,
          ).run(`att-${randomUUID()}`, envId, lab.id, secondaryNetId, registeredTarget.id, t.secondaryIp, now);
        }
      }

      for (const rule of input.commRules ?? []) {
        const fromId = networkIdByKey.get(rule.fromSegmentKey);
        const toId = networkIdByKey.get(rule.toSegmentKey);
        if (!fromId || !toId) continue;
        // Honest enforcement label:
        // Separate internal Docker segments enforce L2/L3 isolation (`docker-segment-isolation`);
        // port-level `allow-intent` rules are documented design intent only (`policy-only-unverified`).
        const enforcementMode =
          rule.direction === 'deny-segment' && fromId !== toId
            ? 'docker-segment-isolation'
            : 'policy-only-unverified';

        db.prepare(
          `INSERT INTO environment_comm_rules (
            id, environment_id, from_network_id, to_network_id, protocol,
            ports_json, direction, enforcement_mode, description, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          `rule-${randomUUID()}`,
          envId,
          fromId,
          toId,
          rule.protocol,
          JSON.stringify(rule.ports),
          rule.direction,
          enforcementMode,
          rule.description,
          now,
        );
      }
    });

    tx();

    // Grant default lab-lifecycle scope so ExecutionBroker can authorize explicit user actions.
    this.scopePolicy.setLabScope({
      labId: lab.id,
      allowedTargetIds: registeredTargetIds,
      allowedOperations: ['lab-lifecycle'],
      allowedCidrs: input.networks.map((n) => n.subnetCidr),
      allowedPorts: [22, 53, 80, 443, 514, 5432, 8080, 8443, 9200],
    });

    this.topology.recordRevision({
      environmentId: envId,
      revision: 1,
      changeKind: 'created',
      summary: options?.templateMeta
        ? `Instantiated from template ${options.templateMeta.id} v${options.templateMeta.version}.`
        : `Created custom multi-host environment "${input.name}".`,
      actor,
      snapshot: { networks: input.networks.length, targets: input.targets.length },
    });

    this.audit.record({
      eventType: options?.templateMeta ? 'env.template_instantiated' : 'env.created',
      actor,
      labId: lab.id,
      decision: 'allow',
      outcome: 'planned',
      message: `Created environment "${input.name}" with ${input.networks.length} segment(s) and ${input.targets.length} target(s).`,
      metadata: {
        environmentId: envId,
        templateId: options?.templateMeta?.id ?? null,
      },
    });

    return this.getEnvironmentDetail(envId);
  }

  createEnvironmentFromTemplate(
    input: CreateEnvironmentFromTemplateInput,
    actor = 'local-operator',
  ): EnvironmentDetail {
    const tpl = getEnvironmentTemplate(input.templateId);
    return this.createEnvironment(
      {
        name: input.name ?? tpl.name,
        description: input.description ?? tpl.description,
        limits: tpl.limits,
        networks: tpl.networks.map((n) => ({
          segmentKey: n.segmentKey,
          name: n.displayName,
          subnetCidr: n.subnetCidr,
          purpose: n.purpose,
        })),
        targets: tpl.targets.map((t) => ({
          name: t.displayName,
          targetType: t.targetType,
          role: t.role,
          imageReference: t.imageReference,
          primarySegmentKey: t.primarySegmentKey,
          primaryIp: t.primaryIp,
          secondarySegmentKey: t.secondarySegmentKey,
          secondaryIp: t.secondaryIp,
          multiHomedAuthorized: t.multiHomedAuthorized,
          allowedPorts: t.allowedPorts,
          resourceLimits: t.resourceLimits,
          hardening: {
            ...DEFAULT_CONTAINER_HARDENING,
            readOnlyRootFs: t.readOnlyRootFs,
          },
        })),
        commRules: tpl.commRules,
      },
      {
        templateMeta: { id: tpl.id, version: tpl.version, sha256: tpl.contentSha256 },
        actor,
      },
    );
  }

  async requestEnvironmentAction(
    input: RequestEnvironmentActionInput,
  ): Promise<EnvironmentActionTicket> {
    const env = this.getEnvRow(input.environmentId);
    const targets = this.mapTargetsForEnv(env.id);
    const networks = this.topology.listNetworks(env.id).filter((n) => n.state !== 'removed');

    if (targets.length === 0) {
      throw new EnvironmentError('UNSAFE_CONFIGURATION', 'Environment has no registered targets.');
    }

    let anchorTargetId = targets[0]!.targetId;
    if (input.action === 'restart-target') {
      if (!input.targetId) {
        throw new EnvironmentError('INVALID_PAYLOAD', 'restart-target requires an explicit targetId.');
      }
      const match = targets.find((t) => t.targetId === input.targetId);
      if (!match) {
        throw new EnvironmentError(
          'TARGET_NOT_FOUND',
          `Target "${input.targetId}" does not belong to environment "${env.name}".`,
        );
      }
      anchorTargetId = match.targetId;
    }

    const estimate = parseJson<EnvironmentResourceEstimate>(env.resource_estimate_json, {
      targetCount: targets.length,
      networkCount: networks.length,
      totalCpuCores: 0,
      totalMemoryMb: 0,
      totalPids: 0,
      withinCeilings: true,
      warnings: [],
    });

    const submitted = await this.broker.submitJob({
      labId: env.lab_id,
      targetId: anchorTargetId,
      operation: 'lab-lifecycle',
      parameters: {
        environmentAction: input.action,
        environmentId: env.id,
        ...(input.action === 'restart-target' ? { targetId: anchorTargetId } : {}),
      },
      initiatedBy: 'user',
      riskLevel: actionRiskLevel(input.action),
      reversible: input.action === 'remove' ? 'no' : 'yes',
      requiresApproval: true,
      expectedEffect: actionExpectedEffect(input.action, env.name, targets.length, networks.length),
    });

    if (!submitted.approval || !submitted.approvalToken) {
      throw new BrokerError(
        'POLICY_DENIED',
        submitted.policyDecision.explanation,
        submitted.policyDecision,
      );
    }

    this.pendingTokens.set(submitted.approval.id, {
      approvalToken: submitted.approvalToken,
      environmentId: env.id,
      action: input.action,
      targetId: input.action === 'restart-target' ? anchorTargetId : null,
      createdAtMs: Date.now(),
    });

    return {
      jobId: submitted.job.id,
      approvalId: submitted.approval.id,
      environmentId: env.id,
      environmentName: env.name,
      action: input.action,
      targetId: input.action === 'restart-target' ? anchorTargetId : null,
      topologyRevision: env.topology_revision,
      riskLevel: actionRiskLevel(input.action),
      expectedEffect: actionExpectedEffect(input.action, env.name, targets.length, networks.length),
      resourceSummary: `${networks.length} segment(s), ${targets.length} target(s), ${estimate.totalCpuCores} CPU, ${estimate.totalMemoryMb} MB RAM`,
      expiresAt: submitted.approval.expiresAt,
    };
  }

  async confirmEnvironmentAction(
    input: ConfirmEnvironmentActionInput,
  ): Promise<EnvironmentActionOutcome> {
    const pending = this.pendingTokens.get(input.approvalId);
    if (!pending || pending.environmentId !== input.environmentId) {
      throw new EnvironmentError(
        'APPROVAL_NOT_FOUND',
        'No pending environment approval ticket matches this request.',
      );
    }

    this.pendingTokens.delete(input.approvalId);

    if (input.decision === 'deny') {
      this.broker.decideApproval({
        approvalId: input.approvalId,
        decision: 'deny',
        reason: input.reason ?? 'User denied environment lifecycle action.',
      });
      return {
        environment: this.mapSummary(this.getEnvRow(input.environmentId)),
        jobId: input.jobId,
        jobState: 'cancelled',
        action: pending.action,
        decision: 'denied',
        message: `Denied "${pending.action}" action.`,
      };
    }

    this.broker.decideApproval({
      approvalId: input.approvalId,
      decision: 'grant',
      reason: input.reason ?? 'User approved environment lifecycle action.',
    });

    const result = await this.broker.executeAuthorisedJob({
      jobId: input.jobId,
      approvalId: input.approvalId,
      approvalToken: pending.approvalToken,
    });

    const updatedEnv = this.database
      .getConnection()
      .prepare('SELECT * FROM environments WHERE id = ?')
      .get(input.environmentId) as EnvRow | undefined;

    return {
      environment: updatedEnv ? this.mapSummary(updatedEnv) : null,
      jobId: result.job.id,
      jobState: result.job.state,
      action: pending.action,
      decision: 'granted',
      message: result.output || `Completed "${pending.action}".`,
    };
  }

  private async executeBrokeredAction(
    context: AdapterExecutionContext,
  ): Promise<AdapterExecutionResult> {
    const action = context.parameters['environmentAction'] as EnvironmentLifecycleAction | undefined;
    const environmentId = context.parameters['environmentId'] as string | undefined;
    const targetIdParam = context.parameters['targetId'] as string | undefined;

    if (!action || !environmentId) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Missing environment action parameters.',
      };
    }

    try {
      switch (action) {
        case 'provision':
          return await this.runProvision(environmentId, context.jobId);
        case 'start':
          return await this.runStart(environmentId, context.jobId);
        case 'stop':
          return await this.runStop(environmentId, context.jobId);
        case 'pause':
          return await this.runPauseOrResume(environmentId, context.jobId, 'pause');
        case 'resume':
          return await this.runPauseOrResume(environmentId, context.jobId, 'resume');
        case 'restart-target':
          return await this.runRestartTarget(environmentId, targetIdParam ?? context.target.id, context.jobId);
        case 'remove':
          return await this.runRemove(environmentId, context.jobId);
        default:
          return {
            success: false,
            executionTruth: 'not-executed',
            exitCode: null,
            failureReason: `Unsupported environment action "${String(action)}".`,
          };
      }
    } catch (error) {
      const msg = error instanceof Error ? redactString(error.message) : 'Environment action failed.';
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: msg.slice(0, 500),
      };
    }
  }

  private startRunRecord(environmentId: string, jobId: string, action: EnvironmentLifecycleAction, totalSteps: number): string {
    const id = `run-${randomUUID()}`;
    this.database
      .getConnection()
      .prepare(
        `INSERT INTO environment_provisioning_runs (
          id, environment_id, job_id, action, status, total_steps, completed_steps,
          failed_step, rollback_status, detail, started_at, completed_at
        ) VALUES (?, ?, ?, ?, 'running', ?, 0, NULL, 'not-needed', NULL, ?, NULL)`,
      )
      .run(id, environmentId, jobId, action, totalSteps, new Date().toISOString());
    return id;
  }

  private finishRunRecord(params: {
    runId: string;
    status: EnvironmentProvisioningRun['status'];
    completedSteps: number;
    failedStep?: string | null;
    rollbackStatus?: EnvironmentProvisioningRun['rollbackStatus'];
    detail?: string | null;
  }): void {
    this.database
      .getConnection()
      .prepare(
        `UPDATE environment_provisioning_runs
         SET status = ?, completed_steps = ?, failed_step = ?,
             rollback_status = ?, detail = ?, completed_at = ?
         WHERE id = ?`,
      )
      .run(
        params.status,
        params.completedSteps,
        params.failedStep ?? null,
        params.rollbackStatus ?? 'not-needed',
        params.detail ? redactString(params.detail).slice(0, 1000) : null,
        new Date().toISOString(),
        params.runId,
      );
  }

  /**
   * Provisions isolated networks + hardened containers + authorized multi-segment
   * attachments. On failure, rolls back ONLY resources created during this run,
   * verifying KYJI ownership labels prior to removal.
   */
  private async runProvision(environmentId: string, jobId: string): Promise<AdapterExecutionResult> {
    const db = this.database.getConnection();
    const env = this.getEnvRow(environmentId);
    const networks = this.topology.listNetworks(env.id).filter((n) => n.state !== 'removed');
    const targets = this.mapTargetsForEnv(env.id);
    const attachments = this.topology.listAttachments(env.id).filter((a) => a.state !== 'detached');

    const status = await this.provider.inspectStatus();
    if (status.availability !== 'available') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Docker provider unavailable (${status.availability}): ${status.message}`,
      };
    }

    // Verify all hardening capabilities and local images BEFORE mutating anything (zero auto-pull).
    for (const target of targets) {
      assertIsolationCapabilitiesEnforceable(status.capabilities, target.hardening);
      const img = await this.provider.inspectLocalImage(target.imageReference);
      db.prepare('UPDATE environment_target_roles SET image_present_locally = ?, updated_at = ? WHERE target_id = ?').run(
        img.presentLocally ? 1 : 0,
        new Date().toISOString(),
        target.targetId,
      );
      if (!img.presentLocally) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: `Image "${target.imageReference}" is not available locally. KYJI CYBERLAB never auto-pulls images.`,
        };
      }
    }

    const totalSteps = networks.length + targets.length + attachments.filter((a) => !a.isPrimary).length;
    const runId = this.startRunRecord(env.id, jobId, 'provision', totalSteps);
    this.setEnvState(env.id, 'provisioning');
    const created: RunCreatedResources = { createdNetworkIds: [], createdContainerIds: [] };
    this.runResources.set(jobId, created);
    let completedSteps = 0;

    try {
      const networkNameById = new Map<string, string>();
      const now = new Date().toISOString();

      for (const net of networks) {
        let info = await this.provider.inspectNetwork(net.providerNetworkId ?? net.dockerNetworkName).catch(() => null);
        if (!info) {
          info = await this.provider.createNetwork({
            name: net.dockerNetworkName,
            subnetCidr: net.subnetCidr,
            allowInternet: false,
            labels: buildOwnershipLabels({
              labId: env.lab_id,
              resourceType: 'network',
              configRevision: env.config_revision,
              createdAt: now,
            }),
          });
          created.createdNetworkIds.push(info.providerNetworkId);
        } else if (!info.internal || !verifyOwnershipLabels(info.labels, { labId: env.lab_id, resourceType: 'network' })) {
          throw new EnvironmentError(
            'OWNERSHIP_UNVERIFIED',
            `Existing network "${info.name}" is either non-internal or not owned by lab "${env.lab_id}".`,
          );
        }
        networkNameById.set(net.id, info.name);
        db.prepare(
          `UPDATE environment_networks
           SET provider_network_id = ?, state = 'active', enforcement_status = 'enforced',
               ownership_verified = 1, updated_at = ?
           WHERE id = ?`,
        ).run(info.providerNetworkId, new Date().toISOString(), net.id);
        completedSteps++;
      }

      for (const target of targets) {
        const primaryAtt = attachments.find((a) => a.targetId === target.targetId && a.isPrimary);
        if (!primaryAtt) {
          throw new EnvironmentError(
            'UNSAFE_CONFIGURATION',
            `Target "${target.name}" has no primary network segment attachment.`,
          );
        }
        const primaryNetName = networkNameById.get(primaryAtt.networkId);
        if (!primaryNetName) {
          throw new EnvironmentError('ENV_NETWORK_NOT_FOUND', `Primary network missing for "${target.name}".`);
        }

        const containerName = sanitizeDockerResourceName('envtgt', `${env.lab_id.slice(-8)}-${target.targetId.slice(-8)}`);
        const summary = await this.provider.createTarget({
          name: containerName,
          imageReference: target.imageReference,
          networkName: primaryNetName,
          ipAddress: primaryAtt.ipAddress,
          hostname: target.name.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 63),
          labels: buildOwnershipLabels({
            labId: env.lab_id,
            targetId: target.targetId,
            resourceType: 'container',
            configRevision: env.config_revision,
            createdAt: now,
          }),
          resourceLimits: target.resourceLimits,
          hardening: target.hardening,
          publishedPorts: [],
          capabilities: status.capabilities,
        });
        created.createdContainerIds.push(summary.providerResourceId);

        this.identity.updateTarget(target.targetId, {
          providerRef: summary.providerResourceId,
          lifecycleState: 'registered',
        });
        db.prepare(
          `UPDATE environment_network_attachments SET state = 'attached', ownership_verified = 1 WHERE id = ?`,
        ).run(primaryAtt.id);
        completedSteps++;

        // Secondary segment attachment (explicitly authorized multi-homing only)
        const secondaryAtts = attachments.filter((a) => a.targetId === target.targetId && !a.isPrimary);
        for (const secAtt of secondaryAtts) {
          if (!target.multiHomedAuthorized || !this.provider.connectTargetToNetwork) {
            throw new EnvironmentError(
              'ENV_MULTI_HOME_DENIED',
              `Secondary attachment prohibited for target "${target.name}".`,
            );
          }
          const secNetName = networkNameById.get(secAtt.networkId);
          if (!secNetName) {
            throw new EnvironmentError('ENV_NETWORK_NOT_FOUND', `Secondary network missing for "${target.name}".`);
          }
          await this.provider.connectTargetToNetwork({
            providerResourceId: summary.providerResourceId,
            networkIdOrName: secNetName,
            ipAddress: secAtt.ipAddress,
            expectedLabId: env.lab_id,
          });
          db.prepare(
            `UPDATE environment_network_attachments SET state = 'attached', ownership_verified = 1 WHERE id = ?`,
          ).run(secAtt.id);
          completedSteps++;
        }
      }

      const verifyReport = await this.topology.verifyEnvironmentTopology(
        env.id,
        this.mapTargetsForEnv(env.id),
        'execution-broker',
      );
      if (verifyReport.verificationStatus !== 'verified') {
        throw new EnvironmentError(
          'ISOLATION_VERIFICATION_FAILED',
          `Provisioned topology failed verification: ${verifyReport.findings[0] ?? verifyReport.verificationStatus}`,
        );
      }

      this.setEnvState(env.id, 'stopped');
      this.finishRunRecord({
        runId,
        status: 'completed',
        completedSteps,
        detail: `Provisioned ${networks.length} isolated network(s) and ${targets.length} container(s); topology verified.`,
      });
      this.audit.record({
        eventType: 'env.provisioned',
        actor: 'execution-broker',
        labId: env.lab_id,
        jobId,
        decision: 'allow',
        outcome: 'completed',
        message: `Provisioned environment "${env.name}" (${targets.length} targets, ${networks.length} segments).`,
      });
      return {
        success: true,
        executionTruth: 'real',
        exitCode: 0,
      };
    } catch (error) {
      const reason = error instanceof Error ? redactString(error.message) : 'Provisioning failed.';
      // Roll back ONLY resources created during this specific run (reverse order).
      let rollbackFailed = false;
      for (const cid of [...created.createdContainerIds].reverse()) {
        try {
          await this.provider.removeTarget(cid);
          db.prepare('UPDATE targets SET provider_ref = NULL WHERE provider_ref = ?').run(cid);
        } catch {
          rollbackFailed = true;
        }
      }
      for (const nid of [...created.createdNetworkIds].reverse()) {
        try {
          await this.provider.removeNetwork(nid);
          db.prepare(
            `UPDATE environment_networks SET provider_network_id = NULL, state = 'planned', ownership_verified = 0 WHERE provider_network_id = ?`,
          ).run(nid);
        } catch {
          rollbackFailed = true;
        }
      }

      this.setEnvState(env.id, rollbackFailed ? 'cleanup-required' : 'failed', reason);
      this.finishRunRecord({
        runId,
        status: rollbackFailed ? 'cleanup-required' : 'rolled-back',
        completedSteps,
        failedStep: reason.slice(0, 280),
        rollbackStatus: rollbackFailed ? 'failed' : 'verified',
        detail: rollbackFailed
          ? 'Rollback encountered errors; manual ownership-verified recovery required.'
          : 'All resources created during this failed run were removed cleanly.',
      });
      return {
        success: false,
        executionTruth: 'real',
        exitCode: 1,
        failureReason: rollbackFailed
          ? `Provisioning failed and rollback was incomplete: ${reason}`
          : `Provisioning failed and was rolled back cleanly: ${reason}`,
      };
    } finally {
      this.runResources.delete(jobId);
    }
  }

  private async runStart(environmentId: string, jobId: string): Promise<AdapterExecutionResult> {
    const env = this.getEnvRow(environmentId);
    const targets = this.mapTargetsForEnv(env.id);
    const runId = this.startRunRecord(env.id, jobId, 'start', targets.length);
    let started = 0;

    try {
      for (const target of targets) {
        if (!target.providerRef) {
          throw new EnvironmentError(
            'TARGET_NOT_FOUND',
            `Target "${target.name}" is not provisioned yet.`,
          );
        }
        await this.provider.startTarget(target.providerRef);
        this.identity.updateTarget(target.targetId, { lifecycleState: 'ready' });
        started++;
      }

      const verify = await this.topology.verifyEnvironmentTopology(
        env.id,
        this.mapTargetsForEnv(env.id),
        'execution-broker',
      );
      const nextState: EnvironmentState = verify.verificationStatus === 'verified' ? 'ready' : 'degraded';
      this.setEnvState(
        env.id,
        nextState,
        verify.verificationStatus === 'verified' ? null : verify.findings[0] ?? 'Topology degraded',
      );
      this.finishRunRecord({
        runId,
        status: nextState === 'ready' ? 'completed' : 'partial',
        completedSteps: started,
        detail: `Started ${started}/${targets.length} target(s); topology status: ${verify.verificationStatus}.`,
      });
      this.audit.record({
        eventType: 'env.started',
        actor: 'execution-broker',
        labId: env.lab_id,
        jobId,
        decision: 'allow',
        outcome: nextState,
        message: `Started environment "${env.name}" (${started}/${targets.length} targets).`,
      });
      return {
        success: nextState === 'ready',
        executionTruth: 'real',
        exitCode: nextState === 'ready' ? 0 : 1,
      };
    } catch (err) {
      const msg = err instanceof Error ? redactString(err.message) : 'Start failed.';
      this.setEnvState(env.id, started > 0 ? 'degraded' : 'failed', msg);
      this.finishRunRecord({
        runId,
        status: started > 0 ? 'partial' : 'failed',
        completedSteps: started,
        failedStep: msg.slice(0, 280),
      });
      return { success: false, executionTruth: 'real', exitCode: 1, failureReason: msg };
    }
  }

  private async runStop(environmentId: string, jobId: string): Promise<AdapterExecutionResult> {
    const env = this.getEnvRow(environmentId);
    const targets = this.mapTargetsForEnv(env.id);
    const runId = this.startRunRecord(env.id, jobId, 'stop', targets.length);
    this.setEnvState(env.id, 'stopping');
    let stopped = 0;

    for (const target of targets) {
      if (!target.providerRef) continue;
      try {
        await this.provider.stopTarget(target.providerRef);
        this.identity.updateTarget(target.targetId, { lifecycleState: 'stopped' });
        stopped++;
      } catch {
        // Continue stopping remaining owned containers
      }
    }

    this.onEnvironmentInactive(env.lab_id, 'environment stopped');
    const allDone = stopped === targets.filter((t) => Boolean(t.providerRef)).length;
    this.setEnvState(env.id, allDone ? 'stopped' : 'degraded', allDone ? null : 'One or more targets failed to stop.');
    this.finishRunRecord({
      runId,
      status: allDone ? 'completed' : 'partial',
      completedSteps: stopped,
      detail: `Stopped ${stopped} target container(s).`,
    });
    this.audit.record({
      eventType: 'env.stopped',
      actor: 'execution-broker',
      labId: env.lab_id,
      jobId,
      decision: 'allow',
      outcome: allDone ? 'stopped' : 'degraded',
      message: `Stopped environment "${env.name}" (${stopped} target(s)).`,
    });
    return {
      success: allDone,
      executionTruth: 'real',
      exitCode: allDone ? 0 : 1,
    };
  }

  private async runPauseOrResume(
    environmentId: string,
    jobId: string,
    mode: 'pause' | 'resume',
  ): Promise<AdapterExecutionResult> {
    const fn = mode === 'pause' ? this.provider.pauseTarget : this.provider.unpauseTarget;
    if (!fn) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Provider "${this.provider.displayName}" does not support ${mode}.`,
      };
    }

    const env = this.getEnvRow(environmentId);
    const targets = this.mapTargetsForEnv(env.id);
    const runId = this.startRunRecord(env.id, jobId, mode, targets.length);
    let done = 0;

    for (const target of targets) {
      if (!target.providerRef) continue;
      try {
        await fn.call(this.provider, target.providerRef);
        done++;
      } catch {
        // Keep trying remaining owned targets
      }
    }

    if (mode === 'pause') {
      this.onEnvironmentInactive(env.lab_id, 'environment paused');
    }
    this.finishRunRecord({
      runId,
      status: done === targets.filter((t) => Boolean(t.providerRef)).length ? 'completed' : 'partial',
      completedSteps: done,
      detail: `${mode === 'pause' ? 'Paused' : 'Resumed'} ${done} target(s).`,
    });
    this.audit.record({
      eventType: mode === 'pause' ? 'env.paused' : 'env.resumed',
      actor: 'execution-broker',
      labId: env.lab_id,
      jobId,
      decision: 'allow',
      outcome: 'completed',
      message: `${mode === 'pause' ? 'Paused' : 'Resumed'} ${done} target(s) in "${env.name}".`,
    });
    return {
      success: done > 0,
      executionTruth: 'real',
      exitCode: done > 0 ? 0 : 1,
    };
  }

  private async runRestartTarget(
    environmentId: string,
    targetId: string,
    jobId: string,
  ): Promise<AdapterExecutionResult> {
    const env = this.getEnvRow(environmentId);
    const target = this.mapTargetsForEnv(env.id).find((t) => t.targetId === targetId);
    if (!target || !target.providerRef) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Target "${targetId}" is not provisioned in environment "${env.name}".`,
      };
    }

    const runId = this.startRunRecord(env.id, jobId, 'restart-target', 1);
    await this.provider.restartTarget(target.providerRef);
    await this.topology.verifyEnvironmentTopology(env.id, this.mapTargetsForEnv(env.id), 'execution-broker');
    this.finishRunRecord({
      runId,
      status: 'completed',
      completedSteps: 1,
      detail: `Restarted target "${target.name}".`,
    });
    this.audit.record({
      eventType: 'env.target_restarted',
      actor: 'execution-broker',
      labId: env.lab_id,
      targetId: target.targetId,
      jobId,
      decision: 'allow',
      outcome: 'completed',
      message: `Restarted target "${target.name}" in "${env.name}".`,
    });
    return {
      success: true,
      executionTruth: 'real',
      exitCode: 0,
    };
  }

  private async runRemove(environmentId: string, jobId: string): Promise<AdapterExecutionResult> {
    const db = this.database.getConnection();
    const env = this.getEnvRow(environmentId);
    const targets = this.mapTargetsForEnv(env.id);
    const networks = this.topology.listNetworks(env.id).filter((n) => n.state !== 'removed');
    const runId = this.startRunRecord(env.id, jobId, 'remove', targets.length + networks.length);
    let completed = 0;
    const errors: string[] = [];

    for (const target of targets) {
      if (!target.providerRef) continue;
      try {
        await this.provider.removeTarget(target.providerRef);
        this.identity.updateTarget(target.targetId, { providerRef: null, lifecycleState: 'stopped' });
        completed++;
      } catch (err) {
        errors.push(err instanceof Error ? err.message : `Failed to remove target "${target.name}".`);
      }
    }

    for (const net of networks) {
      if (!net.providerNetworkId) continue;
      try {
        await this.provider.removeNetwork(net.providerNetworkId);
        db.prepare(
          `UPDATE environment_networks SET provider_network_id = NULL, state = 'removed', ownership_verified = 0, updated_at = ? WHERE id = ?`,
        ).run(new Date().toISOString(), net.id);
        completed++;
      } catch (err) {
        errors.push(err instanceof Error ? err.message : `Failed to remove network "${net.name}".`);
      }
    }

    this.onEnvironmentInactive(env.lab_id, 'environment removed');
    if (errors.length > 0) {
      this.setEnvState(env.id, 'cleanup-required', errors.join('; ').slice(0, 480));
      this.finishRunRecord({
        runId,
        status: 'cleanup-required',
        completedSteps: completed,
        failedStep: errors[0]?.slice(0, 280) ?? null,
        rollbackStatus: 'partial',
        detail: errors.join('; '),
      });
      return {
        success: false,
        executionTruth: 'real',
        exitCode: 1,
        failureReason: errors.join('; '),
      };
    }

    this.setEnvState(env.id, 'stopped');
    this.finishRunRecord({
      runId,
      status: 'completed',
      completedSteps: completed,
      detail: 'All owned containers and internal networks removed cleanly.',
    });
    this.audit.record({
      eventType: 'env.removed',
      actor: 'execution-broker',
      labId: env.lab_id,
      jobId,
      decision: 'allow',
      outcome: 'removed',
      message: `Removed owned resources for environment "${env.name}".`,
    });
    return {
      success: true,
      executionTruth: 'real',
      exitCode: 0,
    };
  }

  async verifyTopology(environmentId: string, actor = 'local-operator'): Promise<TopologyReport> {
    this.getEnvRow(environmentId);
    return this.topology.verifyEnvironmentTopology(
      environmentId,
      this.mapTargetsForEnv(environmentId),
      actor,
    );
  }

  /**
   * Startup reconciliation: flags stale `provisioning`/`stopping` environments
   * into `recovery-required` and verifies live state when Docker is available.
   * Never deletes unowned resources or automatically restarts containers.
   */
  async reconcileOnStartup(): Promise<{ checked: number; flaggedForRecovery: number }> {
    const db = this.database.getConnection();
    const rows = db.prepare('SELECT * FROM environments').all() as EnvRow[];
    let flagged = 0;

    for (const row of rows) {
      if (row.state === 'provisioning' || row.state === 'stopping') {
        this.setEnvState(
          row.id,
          'recovery-required',
          `Application stopped while environment was "${row.state}". Review before retrying.`,
        );
        flagged++;
      }
    }

    const status = await this.provider.inspectStatus().catch(() => null);
    if (status?.availability === 'available') {
      for (const row of rows) {
        if (row.state === 'ready' || row.state === 'degraded' || row.state === 'partially-provisioned') {
          await this.topology
            .verifyEnvironmentTopology(row.id, this.mapTargetsForEnv(row.id), 'startup-reconciler')
            .catch(() => undefined);
        }
      }
    }

    this.audit.record({
      eventType: 'env.reconciled',
      actor: 'startup-reconciler',
      decision: 'info',
      outcome: 'completed',
      message: `Reconciled ${rows.length} environment(s); flagged ${flagged} for recovery.`,
      metadata: { checked: rows.length, flaggedForRecovery: flagged },
    });

    return { checked: rows.length, flaggedForRecovery: flagged };
  }

  /**
   * Helper for Phase 5/6 per-target scope verification inside multi-host environments.
   */
  verifyTargetInEnvironment(environmentId: string, targetId: string): boolean {
    const row = this.database
      .getConnection()
      .prepare('SELECT 1 FROM environment_target_roles WHERE environment_id = ? AND target_id = ?')
      .get(environmentId, targetId);
    return Boolean(row);
  }
}
