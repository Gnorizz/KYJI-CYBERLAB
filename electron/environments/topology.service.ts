import { randomUUID } from 'node:crypto';
import {
  ENVIRONMENT_HARD_CEILINGS,
  type AddEnvironmentNetworkInput,
  type AttachTargetNetworkInput,
  type DetachTargetNetworkInput,
  type EnvironmentCommRule,
  type EnvironmentNetworkAttachment,
  type EnvironmentNetworkRecord,
  type EnvironmentTargetRole,
  type EnvironmentTargetSummary,
  type TopologyReport,
  type TopologyVerificationStatus,
} from '@shared/contracts/environments';
import type { SecurityAuditService } from '../execution/audit.service';
import type { IdentityService } from '../execution/identity.service';
import {
  cidrsOverlap,
  isIpInCidr,
  sanitizeDockerResourceName,
  validateLabNetworkPolicy,
  verifyContainerMultiSegmentAttachments,
  verifyOwnershipLabels,
} from '../range/policy';
import type { LabProvider, ProviderNetworkInfo } from '../range/provider';
import type { DatabaseService } from '../services/database.service';
import { EnvironmentError } from './errors';

export const MULTI_HOME_ALLOWED_ROLES = new Set<EnvironmentTargetRole>([
  'gateway',
  'monitoring',
  'app-server',
]);

interface EnvRow {
  id: string;
  lab_id: string;
  name: string;
  state: string;
  topology_revision: number;
  config_revision: number;
  limits_json: string;
}

interface NetRow {
  id: string;
  environment_id: string;
  lab_id: string;
  segment_key: string;
  name: string;
  docker_network_name: string;
  provider_network_id: string | null;
  subnet_cidr: string;
  gateway_ip: string | null;
  purpose: EnvironmentNetworkRecord['purpose'];
  state: EnvironmentNetworkRecord['state'];
  enforcement_status: EnvironmentNetworkRecord['enforcementStatus'];
  ownership_verified: number;
  created_at: string;
  updated_at: string;
}

interface AttachmentRow {
  id: string;
  environment_id: string;
  lab_id: string;
  network_id: string;
  target_id: string;
  ip_address: string;
  is_primary: number;
  state: EnvironmentNetworkAttachment['state'];
  ownership_verified: number;
  attached_at: string;
  detached_at: string | null;
}

interface CommRuleRow {
  id: string;
  environment_id: string;
  from_network_id: string;
  to_network_id: string;
  protocol: EnvironmentCommRule['protocol'];
  ports_json: string;
  direction: EnvironmentCommRule['direction'];
  enforcement_mode: EnvironmentCommRule['enforcementMode'];
  description: string;
  created_at: string;
}

export function mapNetworkRow(row: NetRow): EnvironmentNetworkRecord {
  return {
    id: row.id,
    environmentId: row.environment_id,
    labId: row.lab_id,
    segmentKey: row.segment_key,
    name: row.name,
    dockerNetworkName: row.docker_network_name,
    providerNetworkId: row.provider_network_id,
    subnetCidr: row.subnet_cidr,
    gatewayIp: row.gateway_ip,
    purpose: row.purpose,
    isolationMode: 'isolated-internal',
    allowInternet: false,
    allowHostNetwork: false,
    allowCrossLab: false,
    state: row.state,
    enforcementStatus: row.enforcement_status,
    ownershipVerified: row.ownership_verified === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function mapAttachmentRow(row: AttachmentRow): EnvironmentNetworkAttachment {
  return {
    id: row.id,
    environmentId: row.environment_id,
    labId: row.lab_id,
    networkId: row.network_id,
    targetId: row.target_id,
    ipAddress: row.ip_address,
    isPrimary: row.is_primary === 1,
    state: row.state,
    ownershipVerified: row.ownership_verified === 1,
    attachedAt: row.attached_at,
    detachedAt: row.detached_at,
  };
}

export function mapCommRuleRow(row: CommRuleRow): EnvironmentCommRule {
  let ports: number[] = [];
  try {
    ports = JSON.parse(row.ports_json) as number[];
  } catch {
    ports = [];
  }
  return {
    id: row.id,
    environmentId: row.environment_id,
    fromNetworkId: row.from_network_id,
    toNetworkId: row.to_network_id,
    protocol: row.protocol,
    ports,
    direction: row.direction,
    enforcementMode: row.enforcement_mode,
    description: row.description,
    createdAt: row.created_at,
  };
}

/**
 * Manages multi-segment networks, target-to-network attachments, multi-homing
 * authorization, communication rules (honest enforcement labels), and live
 * topology verification for Phase 7 environments.
 */
export class EnvironmentTopologyService {
  private readonly database: DatabaseService;
  private readonly provider: LabProvider;
  private readonly identity: IdentityService;
  private readonly audit: SecurityAuditService;
  private readonly onTopologyMutated: (labId: string, reason: string) => void;

  constructor(deps: {
    database: DatabaseService;
    provider: LabProvider;
    identity: IdentityService;
    audit: SecurityAuditService;
    onTopologyMutated?: (labId: string, reason: string) => void;
  }) {
    this.database = deps.database;
    this.provider = deps.provider;
    this.identity = deps.identity;
    this.audit = deps.audit;
    this.onTopologyMutated = deps.onTopologyMutated ?? (() => undefined);
  }

  private getEnvRow(environmentId: string): EnvRow {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT id, lab_id, name, state, topology_revision, config_revision, limits_json FROM environments WHERE id = ?')
      .get(environmentId) as EnvRow | undefined;
    if (!row) {
      throw new EnvironmentError('ENV_NOT_FOUND', `Environment "${environmentId}" was not found.`);
    }
    return row;
  }

  recordRevision(params: {
    environmentId: string;
    revision: number;
    changeKind:
      | 'created'
      | 'network-added'
      | 'attachment-added'
      | 'attachment-removed'
      | 'rule-updated'
      | 'lifecycle-changed'
      | 'topology-verified';
    summary: string;
    actor: string;
    snapshot?: Record<string, unknown>;
  }): void {
    const db = this.database.getConnection();
    db.prepare(
      `INSERT INTO environment_revisions (
        id, environment_id, revision, change_kind, summary, actor, snapshot_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      `rev-${randomUUID()}`,
      params.environmentId,
      params.revision,
      params.changeKind,
      params.summary,
      params.actor,
      JSON.stringify(params.snapshot ?? {}),
      new Date().toISOString(),
    );
  }

  private bumpTopology(env: EnvRow, reason: string, actor: string): number {
    const db = this.database.getConnection();
    const nextRev = env.topology_revision + 1;
    const now = new Date().toISOString();
    db.prepare(
      `UPDATE environments
       SET topology_revision = ?, config_revision = config_revision + 1,
           verification_status = 'unverified', updated_at = ?
       WHERE id = ?`,
    ).run(nextRev, now, env.id);

    this.identity.bumpTopologyRevision(env.lab_id, reason);
    this.onTopologyMutated(env.lab_id, reason);
    this.audit.record({
      eventType: 'env.attachment_changed',
      actor,
      labId: env.lab_id,
      decision: 'info',
      outcome: 'updated',
      message: `Environment ${env.id} topology bumped to rev ${nextRev}: ${reason}`,
      metadata: { environmentId: env.id, topologyRevision: nextRev },
    });
    return nextRev;
  }

  listNetworks(environmentId: string): EnvironmentNetworkRecord[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM environment_networks WHERE environment_id = ? ORDER BY created_at ASC')
      .all(environmentId) as NetRow[];
    return rows.map(mapNetworkRow);
  }

  listAttachments(environmentId: string): EnvironmentNetworkAttachment[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM environment_network_attachments WHERE environment_id = ? ORDER BY attached_at ASC')
      .all(environmentId) as AttachmentRow[];
    return rows.map(mapAttachmentRow);
  }

  listCommRules(environmentId: string): EnvironmentCommRule[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM environment_comm_rules WHERE environment_id = ? ORDER BY created_at ASC')
      .all(environmentId) as CommRuleRow[];
    return rows.map(mapCommRuleRow);
  }

  addNetworkSegment(
    input: AddEnvironmentNetworkInput,
    actor = 'local-operator',
  ): EnvironmentNetworkRecord {
    const db = this.database.getConnection();
    const env = this.getEnvRow(input.environmentId);
    const existing = this.listNetworks(env.id).filter((n) => n.state !== 'removed');
    const limits = JSON.parse(env.limits_json) as { maxNetworks?: number };
    const maxNetworks = Math.min(
      limits.maxNetworks ?? ENVIRONMENT_HARD_CEILINGS.maxNetworksPerEnvironment,
      ENVIRONMENT_HARD_CEILINGS.maxNetworksPerEnvironment,
    );

    if (existing.length >= maxNetworks) {
      throw new EnvironmentError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Environment "${env.name}" has reached its network segment limit (${maxNetworks}).`,
      );
    }

    if (existing.some((n) => n.segmentKey === input.segmentKey)) {
      throw new EnvironmentError(
        'INVALID_PAYLOAD',
        `Segment key "${input.segmentKey}" already exists in environment "${env.name}".`,
      );
    }

    validateLabNetworkPolicy({
      subnetCidr: input.subnetCidr,
      allowInternet: false,
      hostNetwork: false,
      targetIps: [],
    });

    for (const net of existing) {
      if (cidrsOverlap(net.subnetCidr, input.subnetCidr)) {
        throw new EnvironmentError(
          'UNSAFE_CONFIGURATION',
          `Subnet "${input.subnetCidr}" overlaps with existing segment "${net.segmentKey}" (${net.subnetCidr}).`,
        );
      }
    }

    const id = `net-${randomUUID()}`;
    const dockerNetworkName = sanitizeDockerResourceName(
      'envnet',
      `${env.lab_id.slice(-8)}-${input.segmentKey}-${id.slice(-6)}`,
    );
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO environment_networks (
        id, environment_id, lab_id, segment_key, name, docker_network_name,
        provider_network_id, subnet_cidr, gateway_ip, purpose, isolation_mode,
        allow_internet, allow_host_network, allow_cross_lab, state,
        enforcement_status, ownership_verified, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, 'isolated-internal', 0, 0, 0, 'planned', 'unknown', 0, ?, ?)`,
    ).run(id, env.id, env.lab_id, input.segmentKey, input.name, dockerNetworkName, input.subnetCidr, input.purpose, now, now);

    const nextRev = this.bumpTopology(env, `Added segment ${input.segmentKey} (${input.subnetCidr})`, actor);
    this.recordRevision({
      environmentId: env.id,
      revision: nextRev,
      changeKind: 'network-added',
      summary: `Added isolated segment "${input.name}" (${input.subnetCidr}).`,
      actor,
      snapshot: { networkId: id, segmentKey: input.segmentKey, subnetCidr: input.subnetCidr },
    });
    this.audit.record({
      eventType: 'env.network_created',
      actor,
      labId: env.lab_id,
      decision: 'allow',
      outcome: 'planned',
      message: `Planned isolated segment ${input.segmentKey} (${input.subnetCidr}).`,
      metadata: { environmentId: env.id, networkId: id },
    });

    const created = db.prepare('SELECT * FROM environment_networks WHERE id = ?').get(id) as NetRow;
    return mapNetworkRow(created);
  }

  attachTargetToNetwork(
    input: AttachTargetNetworkInput,
    actor = 'local-operator',
  ): EnvironmentNetworkAttachment {
    const db = this.database.getConnection();
    const env = this.getEnvRow(input.environmentId);

    const network = db
      .prepare('SELECT * FROM environment_networks WHERE id = ?')
      .get(input.networkId) as NetRow | undefined;
    if (!network) {
      throw new EnvironmentError('ENV_NETWORK_NOT_FOUND', `Network segment "${input.networkId}" was not found.`);
    }
    if (network.environment_id !== env.id || network.lab_id !== env.lab_id) {
      throw new EnvironmentError(
        'ENV_CROSS_LAB_DENIED',
        'Cross-lab or cross-environment network attachment is strictly prohibited.',
      );
    }

    const targetRole = db
      .prepare('SELECT target_id, environment_id, lab_id, role, multi_homed_authorized FROM environment_target_roles WHERE target_id = ?')
      .get(input.targetId) as
      | { target_id: string; environment_id: string; lab_id: string; role: EnvironmentTargetRole; multi_homed_authorized: number }
      | undefined;

    if (!targetRole) {
      const foreign = db.prepare('SELECT id, lab_id FROM targets WHERE id = ?').get(input.targetId) as
        | { id: string; lab_id: string }
        | undefined;
      if (foreign && foreign.lab_id !== env.lab_id) {
        throw new EnvironmentError(
          'ENV_CROSS_LAB_DENIED',
          'Cannot attach a target belonging to a different lab.',
        );
      }
      throw new EnvironmentError('TARGET_NOT_FOUND', `Target "${input.targetId}" is not registered in this environment.`);
    }

    if (targetRole.environment_id !== env.id || targetRole.lab_id !== env.lab_id) {
      throw new EnvironmentError(
        'ENV_CROSS_LAB_DENIED',
        'Cross-lab or cross-environment target attachment is strictly prohibited.',
      );
    }

    if (!isIpInCidr(input.ipAddress, network.subnet_cidr)) {
      throw new EnvironmentError(
        'UNSAFE_CONFIGURATION',
        `IP address "${input.ipAddress}" lies outside segment subnet "${network.subnet_cidr}".`,
      );
    }

    const currentAttachments = db
      .prepare(
        `SELECT * FROM environment_network_attachments
         WHERE target_id = ? AND state != 'detached'`,
      )
      .all(input.targetId) as AttachmentRow[];

    if (currentAttachments.some((a) => a.network_id === input.networkId)) {
      throw new EnvironmentError('INVALID_PAYLOAD', 'Target is already attached to this network segment.');
    }

    const duplicateIp = db
      .prepare(
        `SELECT id FROM environment_network_attachments
         WHERE network_id = ? AND ip_address = ? AND state != 'detached'`,
      )
      .get(input.networkId, input.ipAddress) as { id: string } | undefined;
    if (duplicateIp) {
      throw new EnvironmentError(
        'INVALID_PAYLOAD',
        `IP address "${input.ipAddress}" is already assigned in segment "${network.segment_key}".`,
      );
    }

    if (currentAttachments.length >= 1) {
      const authorized =
        input.authorizeMultiHoming === true || targetRole.multi_homed_authorized === 1;
      if (!authorized) {
        throw new EnvironmentError(
          'ENV_MULTI_HOME_DENIED',
          `Multi-homing denied for target "${input.targetId}". Explicit authorization is required.`,
        );
      }
      if (!MULTI_HOME_ALLOWED_ROLES.has(targetRole.role)) {
        throw new EnvironmentError(
          'ENV_MULTI_HOME_DENIED',
          `Target role "${targetRole.role}" is not permitted to be multi-homed. Only gateway, monitoring, and app-server roles may bridge up to 2 internal same-lab segments.`,
        );
      }
      if (currentAttachments.length >= ENVIRONMENT_HARD_CEILINGS.maxNetworksPerMultiHomedTarget) {
        throw new EnvironmentError(
          'ENV_MULTI_HOME_DENIED',
          `Multi-homing ceiling reached (${ENVIRONMENT_HARD_CEILINGS.maxNetworksPerMultiHomedTarget} internal networks max).`,
        );
      }
      db.prepare('UPDATE environment_target_roles SET multi_homed_authorized = 1, updated_at = ? WHERE target_id = ?').run(
        new Date().toISOString(),
        input.targetId,
      );
    }

    const id = `att-${randomUUID()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO environment_network_attachments (
        id, environment_id, lab_id, network_id, target_id, ip_address,
        is_primary, state, ownership_verified, attached_at, detached_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'planned', 0, ?, NULL)`,
    ).run(
      id,
      env.id,
      env.lab_id,
      input.networkId,
      input.targetId,
      input.ipAddress,
      currentAttachments.length === 0 ? 1 : 0,
      now,
    );

    const nextRev = this.bumpTopology(
      env,
      `Attached target ${input.targetId} to segment ${network.segment_key} (${input.ipAddress})`,
      actor,
    );
    this.recordRevision({
      environmentId: env.id,
      revision: nextRev,
      changeKind: 'attachment-added',
      summary: `Planned attachment of ${input.targetId} to "${network.name}" (${input.ipAddress}).`,
      actor,
      snapshot: { attachmentId: id, targetId: input.targetId, networkId: input.networkId },
    });

    const row = db
      .prepare('SELECT * FROM environment_network_attachments WHERE id = ?')
      .get(id) as AttachmentRow;
    return mapAttachmentRow(row);
  }

  detachTargetFromNetwork(
    input: DetachTargetNetworkInput,
    actor = 'local-operator',
  ): void {
    const db = this.database.getConnection();
    const env = this.getEnvRow(input.environmentId);
    const existing = db
      .prepare(
        `SELECT * FROM environment_network_attachments
         WHERE environment_id = ? AND target_id = ? AND network_id = ? AND state != 'detached'`,
      )
      .get(env.id, input.targetId, input.networkId) as AttachmentRow | undefined;

    if (!existing) {
      throw new EnvironmentError('ENV_NETWORK_NOT_FOUND', 'Active target network attachment was not found.');
    }

    const activeCount = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM environment_network_attachments
         WHERE target_id = ? AND state != 'detached'`,
      )
      .get(input.targetId) as { cnt: number };

    if (activeCount.cnt <= 1) {
      throw new EnvironmentError(
        'UNSAFE_CONFIGURATION',
        'Cannot detach a target from its sole remaining internal network segment.',
      );
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE environment_network_attachments
       SET state = 'detached', detached_at = ?
       WHERE id = ?`,
    ).run(now, existing.id);

    const nextRev = this.bumpTopology(
      env,
      `Detached target ${input.targetId} from network ${input.networkId}`,
      actor,
    );
    this.recordRevision({
      environmentId: env.id,
      revision: nextRev,
      changeKind: 'attachment-removed',
      summary: `Removed attachment between ${input.targetId} and network ${input.networkId}.`,
      actor,
    });
  }

  async verifyEnvironmentTopology(
    environmentId: string,
    targets: readonly EnvironmentTargetSummary[],
    actor = 'system',
  ): Promise<TopologyReport> {
    const db = this.database.getConnection();
    const env = this.getEnvRow(environmentId);
    const networks = this.listNetworks(env.id);
    const attachments = this.listAttachments(env.id);
    const commRules = this.listCommRules(env.id);
    const findings: string[] = [];
    const checkedAt = new Date().toISOString();

    const status = await this.provider.inspectStatus();
    if (status.availability !== 'available') {
      findings.push(
        `Live topology verification skipped: Docker provider is ${status.availability} (${status.message}).`,
      );
      db.prepare(
        `UPDATE environments SET verification_status = 'unavailable', last_verified_at = ?, updated_at = ? WHERE id = ?`,
      ).run(checkedAt, checkedAt, env.id);

      return {
        environmentId: env.id,
        labId: env.lab_id,
        topologyRevision: env.topology_revision,
        verificationStatus: 'unavailable',
        networks,
        targets: [...targets],
        attachments,
        commRules,
        findings,
        checkedAt,
        honestyNote:
          'Docker is unavailable. Topology shown reflects stored configuration only — live isolation has NOT been verified.',
      };
    }

    const netInfoMap = new Map<string, ProviderNetworkInfo | null>();
    let anyMismatch = false;
    let anyMissing = false;

    for (const net of networks) {
      if (net.state === 'removed') continue;
      const lookupKey = net.providerNetworkId ?? net.dockerNetworkName;
      const info = await this.provider.inspectNetwork(lookupKey).catch(() => null);
      netInfoMap.set(net.id, info);

      if (!info) {
        anyMissing = true;
        findings.push(`Network segment "${net.name}" (${net.segmentKey}) was not found in Docker.`);
        db.prepare(`UPDATE environment_networks SET state = 'missing', ownership_verified = 0, updated_at = ? WHERE id = ?`).run(
          checkedAt,
          net.id,
        );
        continue;
      }

      const owned = verifyOwnershipLabels(info.labels, {
        labId: env.lab_id,
        resourceType: 'network',
      });
      if (!info.internal) {
        anyMismatch = true;
        findings.push(`CRITICAL: Segment "${net.name}" is NOT internal (internal=false).`);
      }
      if (!owned) {
        anyMismatch = true;
        findings.push(`CRITICAL: Segment "${net.name}" lacks valid KYJI ownership labels.`);
      }

      db.prepare(
        `UPDATE environment_networks
         SET provider_network_id = ?, state = ?, enforcement_status = ?,
             ownership_verified = ?, updated_at = ?
         WHERE id = ?`,
      ).run(
        info.providerNetworkId,
        info.internal && owned ? 'active' : 'unknown',
        info.internal ? 'enforced' : 'unsupported',
        owned ? 1 : 0,
        checkedAt,
        net.id,
      );
    }

    for (const target of targets) {
      const targetAttachments = attachments.filter(
        (a) => a.targetId === target.targetId && a.state !== 'detached',
      );
      if (!target.providerRef) {
        anyMissing = true;
        findings.push(`Target "${target.name}" has no provisioned container reference.`);
        continue;
      }

      const container = await this.provider.inspectTarget(target.providerRef).catch(() => null);
      if (!container) {
        anyMissing = true;
        findings.push(`Target container "${target.name}" was not found in Docker.`);
        db.prepare(`UPDATE environment_target_roles SET health_status = 'missing', last_checked_at = ? WHERE target_id = ?`).run(
          checkedAt,
          target.targetId,
        );
        continue;
      }

      if (
        !verifyOwnershipLabels(container.labels, {
          labId: env.lab_id,
          targetId: target.targetId,
          resourceType: 'container',
        })
      ) {
        anyMismatch = true;
        findings.push(`CRITICAL: Target "${target.name}" container ownership labels do not match.`);
      }

      const expectedInfos = targetAttachments.map((a) => netInfoMap.get(a.networkId) ?? null);
      const check = verifyContainerMultiSegmentAttachments(
        container,
        expectedInfos,
        env.lab_id,
        target.multiHomedAuthorized,
      );

      if (!check.ok) {
        anyMismatch = true;
        findings.push(check.reason);
        for (const att of targetAttachments) {
          db.prepare(`UPDATE environment_network_attachments SET state = 'mismatch', ownership_verified = 0 WHERE id = ?`).run(
            att.id,
          );
        }
      } else {
        for (const att of targetAttachments) {
          db.prepare(`UPDATE environment_network_attachments SET state = 'attached', ownership_verified = 1 WHERE id = ?`).run(
            att.id,
          );
        }
      }

      const health: EnvironmentTargetSummary['healthStatus'] =
        container.state === 'paused'
          ? 'paused'
          : container.state === 'running'
            ? 'healthy'
            : container.state === 'exited' || container.state === 'created' || container.state === 'stopped'
              ? 'stopped'
              : 'unknown';

      db.prepare(`UPDATE environment_target_roles SET health_status = ?, last_checked_at = ? WHERE target_id = ?`).run(
        health,
        checkedAt,
        target.targetId,
      );
    }

    let verificationStatus: TopologyVerificationStatus = 'verified';
    if (anyMismatch) {
      verificationStatus = 'mismatch';
    } else if (anyMissing) {
      verificationStatus = 'degraded';
    }

    db.prepare(
      `UPDATE environments SET verification_status = ?, last_verified_at = ?, updated_at = ? WHERE id = ?`,
    ).run(verificationStatus, checkedAt, checkedAt, env.id);

    this.audit.record({
      eventType: 'env.topology_verified',
      actor,
      labId: env.lab_id,
      decision: verificationStatus === 'verified' ? 'allow' : 'info',
      outcome: verificationStatus,
      message: `Topology verification completed with status: ${verificationStatus}`,
      metadata: { environmentId: env.id, findingCount: findings.length },
    });

    return {
      environmentId: env.id,
      labId: env.lab_id,
      topologyRevision: env.topology_revision,
      verificationStatus,
      networks: this.listNetworks(env.id),
      targets: [...targets],
      attachments: this.listAttachments(env.id),
      commRules: this.listCommRules(env.id),
      findings,
      checkedAt,
      honestyNote:
        'Segment isolation reflects Docker --internal bridge verification. Port-level communication rules marked "policy-only-unverified" are design intent only, not enforced firewall rules.',
    };
  }
}
