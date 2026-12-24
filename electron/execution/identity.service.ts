import { z } from 'zod';
import {
  LabIdentitySchema,
  LabLifecycleStateSchema,
  TargetIdentitySchema,
  TargetLifecycleStateSchema,
  TargetTypeSchema,
  type LabIdentity,
  type LabLifecycleState,
  type TargetIdentity,
  type TargetLifecycleState,
  type TargetType,
} from '@shared/contracts/execution';
import type { DatabaseService } from '../services/database.service';
import type { SecurityAuditService } from './audit.service';
import { generateSecureId } from './canonical';
import { parseIpAddress, validateExplicitHostname } from './network-matcher';

interface LabRow {
  id: string;
  name: string;
  provider_id: string;
  lifecycle_state: LabLifecycleState;
  topology_revision: number;
  owner: string;
  provenance: 'user-created' | 'mission-template' | 'system-test';
  created_at: string;
  updated_at: string;
}

interface TargetRow {
  id: string;
  lab_id: string;
  name: string;
  target_type: TargetType;
  provider_ref: string | null;
  lifecycle_state: TargetLifecycleState;
  ip_address: string | null;
  hostname: string | null;
  allowed_ports_json: string;
  identity_revision: number;
  created_at: string;
  updated_at: string;
}

export const RegisterLabInputSchema = z
  .object({
    id: z.string().min(1).max(128).optional(),
    name: z.string().min(1).max(200),
    providerId: z.string().min(1).max(64),
    lifecycleState: LabLifecycleStateSchema.optional(),
    owner: z.string().min(1).max(128).optional(),
    provenance: z.enum(['user-created', 'mission-template', 'system-test']).optional(),
  })
  .strict();

export type RegisterLabInput = z.infer<typeof RegisterLabInputSchema>;

export const RegisterTargetInputSchema = z
  .object({
    id: z.string().min(1).max(128).optional(),
    labId: z.string().min(1).max(128),
    name: z.string().min(1).max(200),
    targetType: TargetTypeSchema,
    providerRef: z.string().min(1).max(256).nullable().optional(),
    lifecycleState: TargetLifecycleStateSchema.optional(),
    ipAddress: z.string().min(1).max(64).nullable().optional(),
    hostname: z.string().min(1).max(253).nullable().optional(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(256).optional(),
  })
  .strict();

export type RegisterTargetInput = z.infer<typeof RegisterTargetInputSchema>;

export const UpdateTargetInputSchema = z
  .object({
    lifecycleState: TargetLifecycleStateSchema.optional(),
    providerRef: z.string().min(1).max(256).nullable().optional(),
    ipAddress: z.string().min(1).max(64).nullable().optional(),
    hostname: z.string().min(1).max(253).nullable().optional(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(256).optional(),
  })
  .strict();

export type UpdateTargetInput = z.infer<typeof UpdateTargetInputSchema>;

export class IdentityError extends Error {
  readonly code: 'LAB_NOT_FOUND' | 'TARGET_NOT_FOUND' | 'INVALID_PAYLOAD';

  constructor(code: 'LAB_NOT_FOUND' | 'TARGET_NOT_FOUND' | 'INVALID_PAYLOAD', message: string) {
    super(message);
    this.name = 'IdentityError';
    this.code = code;
  }
}

export type TopologyChangeListener = (event: {
  labId: string;
  targetId?: string;
  newTopologyRevision: number;
  reason: string;
}) => void;

function mapLabRow(row: LabRow): LabIdentity {
  return LabIdentitySchema.parse({
    id: row.id,
    name: row.name,
    providerId: row.provider_id,
    lifecycleState: row.lifecycle_state,
    topologyRevision: row.topology_revision,
    owner: row.owner,
    provenance: row.provenance,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  });
}

function mapTargetRow(row: TargetRow): TargetIdentity {
  const ports = JSON.parse(row.allowed_ports_json) as number[];
  return TargetIdentitySchema.parse({
    id: row.id,
    labId: row.lab_id,
    name: row.name,
    targetType: row.target_type,
    providerRef: row.provider_ref,
    lifecycleState: row.lifecycle_state,
    ipAddress: row.ip_address,
    hostname: row.hostname,
    allowedPorts: ports,
    identityRevision: row.identity_revision,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  });
}

function validateNetworkFields(
  ipAddress: string | null | undefined,
  hostname: string | null | undefined,
): void {
  if (ipAddress !== undefined && ipAddress !== null) {
    if (!parseIpAddress(ipAddress)) {
      throw new IdentityError('INVALID_PAYLOAD', `Malformed target IP address: "${ipAddress}".`);
    }
  }
  if (hostname !== undefined && hostname !== null) {
    if (!validateExplicitHostname(hostname)) {
      throw new IdentityError('INVALID_PAYLOAD', `Invalid or wildcard target hostname: "${hostname}".`);
    }
  }
}

/**
 * Trusted main-process registry for LabIdentity and TargetIdentity records.
 *
 * All topology/identity changes bump monotonic revision counters and notify
 * registered listeners (e.g., ApprovalService) to invalidate stale approvals.
 */
export class IdentityService {
  private readonly database: DatabaseService;
  private readonly audit?: SecurityAuditService;
  private readonly changeListeners: TopologyChangeListener[] = [];

  constructor(database: DatabaseService, audit?: SecurityAuditService) {
    this.database = database;
    this.audit = audit;
  }

  onTopologyChange(listener: TopologyChangeListener): void {
    this.changeListeners.push(listener);
  }

  private emitTopologyChange(event: {
    labId: string;
    targetId?: string;
    newTopologyRevision: number;
    reason: string;
  }): void {
    for (const listener of this.changeListeners) {
      listener(event);
    }
    this.audit?.record({
      eventType: 'identity.topology_changed',
      actor: 'identity-service',
      labId: event.labId,
      targetId: event.targetId ?? null,
      decision: 'info',
      outcome: 'updated',
      message: event.reason,
      metadata: { newTopologyRevision: event.newTopologyRevision },
    });
  }

  registerLab(rawInput: RegisterLabInput): LabIdentity {
    const input = RegisterLabInputSchema.parse(rawInput);
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const id = input.id ?? generateSecureId('lab');

    db.prepare(`
      INSERT INTO labs (
        id, name, provider_id, lifecycle_state, topology_revision,
        owner, provenance, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
    `).run(
      id,
      input.name,
      input.providerId,
      input.lifecycleState ?? 'draft',
      input.owner ?? 'local-user',
      input.provenance ?? 'user-created',
      now,
      now,
    );

    const created = this.getLab(id);
    if (!created) {
      throw new IdentityError('LAB_NOT_FOUND', `Failed to load registered lab "${id}".`);
    }
    return created;
  }

  getLab(labId: string): LabIdentity | null {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM labs WHERE id = ?')
      .get(labId) as LabRow | undefined;
    return row ? mapLabRow(row) : null;
  }

  listLabs(): LabIdentity[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM labs ORDER BY created_at DESC')
      .all() as LabRow[];
    return rows.map(mapLabRow);
  }

  countLabs(): number {
    if (!this.database.isReady()) return 0;
    const db = this.database.getConnection();
    return (db.prepare('SELECT COUNT(*) AS count FROM labs').get() as { count: number }).count;
  }

  updateLabState(labId: string, newState: LabLifecycleState, reason = 'Lab lifecycle updated.'): LabIdentity {
    const validatedState = LabLifecycleStateSchema.parse(newState);
    const db = this.database.getConnection();
    const existing = this.getLab(labId);
    if (!existing) {
      throw new IdentityError('LAB_NOT_FOUND', `Lab "${labId}" does not exist.`);
    }

    const now = new Date().toISOString();
    const bumpTopology = existing.lifecycleState !== validatedState;
    const nextRevision = bumpTopology ? existing.topologyRevision + 1 : existing.topologyRevision;

    db.prepare(`
      UPDATE labs
         SET lifecycle_state = ?,
             topology_revision = ?,
             updated_at = ?
       WHERE id = ?
    `).run(validatedState, nextRevision, now, labId);

    if (bumpTopology) {
      this.emitTopologyChange({ labId, newTopologyRevision: nextRevision, reason });
    }

    return this.getLab(labId)!;
  }

  bumpTopologyRevision(labId: string, reason: string): LabIdentity {
    const db = this.database.getConnection();
    const existing = this.getLab(labId);
    if (!existing) {
      throw new IdentityError('LAB_NOT_FOUND', `Lab "${labId}" does not exist.`);
    }
    const nextRevision = existing.topologyRevision + 1;
    const now = new Date().toISOString();

    db.prepare('UPDATE labs SET topology_revision = ?, updated_at = ? WHERE id = ?').run(
      nextRevision,
      now,
      labId,
    );

    this.emitTopologyChange({ labId, newTopologyRevision: nextRevision, reason });
    return this.getLab(labId)!;
  }

  registerTarget(rawInput: RegisterTargetInput): TargetIdentity {
    const input = RegisterTargetInputSchema.parse(rawInput);
    validateNetworkFields(input.ipAddress, input.hostname);

    const lab = this.getLab(input.labId);
    if (!lab) {
      throw new IdentityError('LAB_NOT_FOUND', `Cannot register target: lab "${input.labId}" does not exist.`);
    }

    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const id = input.id ?? generateSecureId('tgt');
    const uniquePorts = [...new Set(input.allowedPorts ?? [])].sort((a, b) => a - b);

    const run = db.transaction(() => {
      db.prepare(`
        INSERT INTO targets (
          id, lab_id, name, target_type, provider_ref, lifecycle_state,
          ip_address, hostname, allowed_ports_json, identity_revision, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
      `).run(
        id,
        input.labId,
        input.name,
        input.targetType,
        input.providerRef ?? null,
        input.lifecycleState ?? 'registered',
        input.ipAddress ? parseIpAddress(input.ipAddress)!.normalized : null,
        input.hostname ? input.hostname.trim().toLowerCase() : null,
        JSON.stringify(uniquePorts),
        now,
        now,
      );

      db.prepare('UPDATE labs SET topology_revision = topology_revision + 1, updated_at = ? WHERE id = ?').run(
        now,
        input.labId,
      );
    });

    run();

    const updatedLab = this.getLab(input.labId)!;
    this.emitTopologyChange({
      labId: input.labId,
      targetId: id,
      newTopologyRevision: updatedLab.topologyRevision,
      reason: `Registered target "${input.name}" in lab "${input.labId}".`,
    });

    return this.getTarget(id)!;
  }

  getTarget(targetId: string): TargetIdentity | null {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM targets WHERE id = ?')
      .get(targetId) as TargetRow | undefined;
    return row ? mapTargetRow(row) : null;
  }

  listTargetsForLab(labId: string): TargetIdentity[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM targets WHERE lab_id = ? ORDER BY created_at ASC')
      .all(labId) as TargetRow[];
    return rows.map(mapTargetRow);
  }

  countTargets(): number {
    if (!this.database.isReady()) return 0;
    const db = this.database.getConnection();
    return (db.prepare('SELECT COUNT(*) AS count FROM targets').get() as { count: number }).count;
  }

  updateTarget(targetId: string, rawPatch: UpdateTargetInput, reason = 'Target identity updated.'): TargetIdentity {
    const patch = UpdateTargetInputSchema.parse(rawPatch);
    validateNetworkFields(patch.ipAddress, patch.hostname);

    const existing = this.getTarget(targetId);
    if (!existing) {
      throw new IdentityError('TARGET_NOT_FOUND', `Target "${targetId}" does not exist.`);
    }

    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const nextIp =
      patch.ipAddress === undefined
        ? existing.ipAddress
        : patch.ipAddress === null
          ? null
          : parseIpAddress(patch.ipAddress)!.normalized;
    const nextHost =
      patch.hostname === undefined
        ? existing.hostname
        : patch.hostname === null
          ? null
          : patch.hostname.trim().toLowerCase();
    const nextPorts =
      patch.allowedPorts === undefined
        ? existing.allowedPorts
        : [...new Set(patch.allowedPorts)].sort((a, b) => a - b);
    const nextProviderRef =
      patch.providerRef === undefined ? existing.providerRef : patch.providerRef;
    const nextLifecycle = patch.lifecycleState ?? existing.lifecycleState;

    const run = db.transaction(() => {
      db.prepare(`
        UPDATE targets
           SET provider_ref = ?,
               lifecycle_state = ?,
               ip_address = ?,
               hostname = ?,
               allowed_ports_json = ?,
               identity_revision = identity_revision + 1,
               updated_at = ?
         WHERE id = ?
      `).run(
        nextProviderRef,
        nextLifecycle,
        nextIp,
        nextHost,
        JSON.stringify(nextPorts),
        now,
        targetId,
      );

      db.prepare('UPDATE labs SET topology_revision = topology_revision + 1, updated_at = ? WHERE id = ?').run(
        now,
        existing.labId,
      );
    });

    run();

    const updatedLab = this.getLab(existing.labId)!;
    this.emitTopologyChange({
      labId: existing.labId,
      targetId,
      newTopologyRevision: updatedLab.topologyRevision,
      reason,
    });

    return this.getTarget(targetId)!;
  }
}
