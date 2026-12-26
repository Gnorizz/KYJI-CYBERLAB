import { z } from 'zod';
import {
  LabScopePolicySchema,
  OperationCategorySchema,
  type LabScopePolicy,
  type OperationCategory,
  type PolicyDecision,
  type PolicyReasonCode,
} from '@shared/contracts/execution';
import type { DatabaseService } from '../services/database.service';
import type { SecurityAuditService } from './audit.service';
import { generateSecureId } from './canonical';
import type { IdentityService } from './identity.service';
import {
  isCidrSubsetOf,
  isIpInCidr,
  isNonPublicCidr,
  isNonPublicIp,
  isPrivateLabHostname,
  isWildcardHostname,
  parseCidr,
  parseIpAddress,
  validateExplicitHostname,
} from './network-matcher';

interface ScopeRow {
  id: string;
  lab_id: string;
  allowed_target_ids_json: string;
  allowed_operations_json: string;
  allowed_cidrs_json: string;
  allowed_hostnames_json: string;
  allowed_ports_json: string;
  allow_public_targets: number;
  status: 'active' | 'revoked' | 'expired';
  policy_revision: number;
  expires_at: string | null;
  created_at: string;
  updated_at: string;
}

export const SetLabScopeInputSchema = z
  .object({
    labId: z.string().min(1).max(128),
    allowedTargetIds: z.array(z.string().min(1).max(128)).max(256),
    allowedOperations: z.array(OperationCategorySchema).max(32),
    allowedCidrs: z.array(z.string().min(1).max(64)).max(64),
    allowedHostnames: z.array(z.string().min(1).max(253)).max(128).optional(),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(256).optional(),
    allowPublicTargets: z.boolean().optional(),
    expiresAt: z.string().nullable().optional(),
  })
  .strict();

export type SetLabScopeInput = z.infer<typeof SetLabScopeInputSchema>;

export interface ScopeEvaluationRequest {
  readonly labId: string;
  readonly targetId: string;
  readonly operation: OperationCategory;
  readonly expectedTopologyRevision?: number;
  readonly expectedTargetIdentityRevision?: number;
  readonly requestedPort?: number;
  readonly requestedHost?: string;
  readonly requestedSubnetCidr?: string;
}

export class ScopeValidationError extends Error {
  readonly reasonCode: PolicyReasonCode;

  constructor(reasonCode: PolicyReasonCode, message: string) {
    super(message);
    this.name = 'ScopeValidationError';
    this.reasonCode = reasonCode;
  }
}

function mapScopeRow(row: ScopeRow): LabScopePolicy {
  return LabScopePolicySchema.parse({
    id: row.id,
    labId: row.lab_id,
    allowedTargetIds: JSON.parse(row.allowed_target_ids_json) as string[],
    allowedOperations: JSON.parse(row.allowed_operations_json) as OperationCategory[],
    allowedCidrs: JSON.parse(row.allowed_cidrs_json) as string[],
    allowedHostnames: JSON.parse(row.allowed_hostnames_json) as string[],
    allowedPorts: JSON.parse(row.allowed_ports_json) as number[],
    allowPublicTargets: row.allow_public_targets === 1,
    status: row.status,
    policyRevision: row.policy_revision,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  });
}

function buildDecision(
  allowed: boolean,
  reasonCode: PolicyReasonCode,
  explanation: string,
  refs: {
    labId?: string | null;
    targetId?: string | null;
    scopeId?: string | null;
    policyRevision?: number | null;
  },
): PolicyDecision {
  return {
    allowed,
    reasonCode,
    explanation,
    labId: refs.labId ?? null,
    targetId: refs.targetId ?? null,
    scopeId: refs.scopeId ?? null,
    policyRevision: refs.policyRevision ?? null,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * Default-deny central Scope & Security Policy Engine.
 *
 * All evaluations resolve authoritative lab, target, and scope state from SQLite.
 * Renderer-supplied claims about scope or permissions are never accepted.
 */
export class ScopePolicyService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly audit?: SecurityAuditService;
  private readonly nowFn: () => Date;

  constructor(
    database: DatabaseService,
    identity: IdentityService,
    audit?: SecurityAuditService,
    nowFn: () => Date = () => new Date(),
  ) {
    this.database = database;
    this.identity = identity;
    this.audit = audit;
    this.nowFn = nowFn;
  }

  setLabScope(rawInput: SetLabScopeInput): LabScopePolicy {
    const input = SetLabScopeInputSchema.parse(rawInput);
    const lab = this.identity.getLab(input.labId);
    if (!lab) {
      throw new ScopeValidationError('DENY_LAB_NOT_FOUND', `Lab "${input.labId}" does not exist.`);
    }

    // Reject wildcards in target IDs.
    for (const targetId of input.allowedTargetIds) {
      if (targetId.includes('*') || targetId.trim().length === 0) {
        throw new ScopeValidationError(
          'DENY_WILDCARD_PROHIBITED',
          `Wildcard or empty target ID "${targetId}" is prohibited.`,
        );
      }
    }

    // Validate every CIDR strictly and reject /0 / overly broad / wildcard ranges.
    for (const rawCidr of input.allowedCidrs) {
      const parsed = parseCidr(rawCidr);
      if (!parsed.ok) {
        throw new ScopeValidationError(
          parsed.reason === 'wildcard' ? 'DENY_WILDCARD_PROHIBITED' : 'DENY_INVALID_NETWORK_RANGE',
          parsed.reason === 'wildcard'
            ? `Wildcard or overly broad CIDR "${rawCidr}" is prohibited.`
            : `Malformed CIDR range "${rawCidr}".`,
        );
      }
    }

    // Validate hostnames strictly and reject wildcards.
    const hostnames = input.allowedHostnames ?? [];
    for (const host of hostnames) {
      if (isWildcardHostname(host) || !validateExplicitHostname(host)) {
        throw new ScopeValidationError(
          'DENY_WILDCARD_PROHIBITED',
          `Invalid or wildcard hostname "${host}" is prohibited.`,
        );
      }
    }

    if (input.expiresAt !== undefined && input.expiresAt !== null) {
      const parsedExpiry = Date.parse(input.expiresAt);
      if (Number.isNaN(parsedExpiry)) {
        throw new ScopeValidationError('DENY_INVALID_NETWORK_RANGE', 'Scope expiry timestamp is invalid.');
      }
    }

    const db = this.database.getConnection();
    const existing = this.getScopeForLab(input.labId);
    const now = this.nowFn().toISOString();
    const id = existing?.id ?? generateSecureId('scp');
    const nextRevision = existing ? existing.policyRevision + 1 : 1;

    db.prepare(`
      INSERT INTO lab_scopes (
        id, lab_id, allowed_target_ids_json, allowed_operations_json,
        allowed_cidrs_json, allowed_hostnames_json, allowed_ports_json,
        allow_public_targets, status, policy_revision, expires_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
      ON CONFLICT(lab_id) DO UPDATE SET
        allowed_target_ids_json = excluded.allowed_target_ids_json,
        allowed_operations_json = excluded.allowed_operations_json,
        allowed_cidrs_json = excluded.allowed_cidrs_json,
        allowed_hostnames_json = excluded.allowed_hostnames_json,
        allowed_ports_json = excluded.allowed_ports_json,
        allow_public_targets = excluded.allow_public_targets,
        status = 'active',
        policy_revision = excluded.policy_revision,
        expires_at = excluded.expires_at,
        updated_at = excluded.updated_at
    `).run(
      id,
      input.labId,
      JSON.stringify([...new Set(input.allowedTargetIds)]),
      JSON.stringify([...new Set(input.allowedOperations)]),
      JSON.stringify([...new Set(input.allowedCidrs)]),
      JSON.stringify([...new Set(hostnames.map((h) => h.trim().toLowerCase()))]),
      JSON.stringify([...new Set(input.allowedPorts ?? [])].sort((a, b) => a - b)),
      input.allowPublicTargets ? 1 : 0,
      nextRevision,
      input.expiresAt ?? null,
      existing?.createdAt ?? now,
      now,
    );

    // Changing scope invalidates existing approvals by bumping lab topology revision.
    this.identity.bumpTopologyRevision(input.labId, `Scope policy updated to revision ${nextRevision}.`);

    this.audit?.record({
      eventType: 'scope.policy_updated',
      actor: 'scope-policy-service',
      labId: input.labId,
      decision: 'info',
      outcome: 'updated',
      message: `Updated lab scope policy (revision ${nextRevision}).`,
      metadata: {
        scopeId: id,
        policyRevision: nextRevision,
        allowPublicTargets: Boolean(input.allowPublicTargets),
      },
    });

    return this.getScopeForLab(input.labId)!;
  }

  revokeLabScope(labId: string, reason = 'Scope policy revoked.'): LabScopePolicy {
    const existing = this.getScopeForLab(labId);
    if (!existing) {
      throw new ScopeValidationError('DENY_EMPTY_SCOPE', `No scope exists for lab "${labId}".`);
    }
    const db = this.database.getConnection();
    const now = this.nowFn().toISOString();
    db.prepare(`
      UPDATE lab_scopes
         SET status = 'revoked',
             policy_revision = policy_revision + 1,
             updated_at = ?
       WHERE lab_id = ?
    `).run(now, labId);

    this.identity.bumpTopologyRevision(labId, reason);
    return this.getScopeForLab(labId)!;
  }

  getScopeForLab(labId: string): LabScopePolicy | null {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM lab_scopes WHERE lab_id = ?')
      .get(labId) as ScopeRow | undefined;
    return row ? mapScopeRow(row) : null;
  }

  evaluate(request: ScopeEvaluationRequest): PolicyDecision {
    const now = this.nowFn();

    // 1. Resolve authoritative lab identity.
    const lab = this.identity.getLab(request.labId);
    if (!lab) {
      return buildDecision(
        false,
        'DENY_LAB_NOT_FOUND',
        `Lab "${request.labId}" could not be resolved from trusted state.`,
        { labId: request.labId, targetId: request.targetId },
      );
    }

    const isLifecycleOp = request.operation === 'lab-lifecycle';
    if (
      isLifecycleOp
        ? lab.lifecycleState === 'destroyed'
        : lab.lifecycleState !== 'ready' && lab.lifecycleState !== 'running'
    ) {
      return buildDecision(
        false,
        'DENY_LAB_INACTIVE',
        `Lab "${lab.name}" is in non-active state "${lab.lifecycleState}".`,
        { labId: lab.id, targetId: request.targetId },
      );
    }

    if (
      request.expectedTopologyRevision !== undefined &&
      lab.topologyRevision !== request.expectedTopologyRevision
    ) {
      return buildDecision(
        false,
        'DENY_STALE_TOPOLOGY_REVISION',
        `Lab topology revision changed (expected ${request.expectedTopologyRevision}, current ${lab.topologyRevision}).`,
        { labId: lab.id, targetId: request.targetId },
      );
    }

    // 2. Resolve authoritative target identity & verify lab membership.
    const target = this.identity.getTarget(request.targetId);
    if (!target) {
      return buildDecision(
        false,
        'DENY_TARGET_NOT_FOUND',
        `Target "${request.targetId}" could not be resolved from trusted state.`,
        { labId: lab.id, targetId: request.targetId },
      );
    }

    if (target.labId !== lab.id) {
      return buildDecision(
        false,
        'DENY_TARGET_LAB_MISMATCH',
        `Target "${target.id}" belongs to lab "${target.labId}", not "${lab.id}".`,
        { labId: lab.id, targetId: target.id },
      );
    }

    if (
      isLifecycleOp
        ? target.lifecycleState === 'removed'
        : target.lifecycleState !== 'ready'
    ) {
      return buildDecision(
        false,
        'DENY_TARGET_INACTIVE',
        `Target "${target.name}" is in non-ready state "${target.lifecycleState}".`,
        { labId: lab.id, targetId: target.id },
      );
    }

    if (
      request.expectedTargetIdentityRevision !== undefined &&
      target.identityRevision !== request.expectedTargetIdentityRevision
    ) {
      return buildDecision(
        false,
        'DENY_STALE_TARGET_REVISION',
        `Target identity revision changed (expected ${request.expectedTargetIdentityRevision}, current ${target.identityRevision}).`,
        { labId: lab.id, targetId: target.id },
      );
    }

    // 3. Load explicit lab scope (empty / missing = default deny).
    const scope = this.getScopeForLab(lab.id);
    if (!scope) {
      return buildDecision(
        false,
        'DENY_EMPTY_SCOPE',
        `No explicit scope policy is configured for lab "${lab.id}". Default deny applied.`,
        { labId: lab.id, targetId: target.id },
      );
    }

    const refs = {
      labId: lab.id,
      targetId: target.id,
      scopeId: scope.id,
      policyRevision: scope.policyRevision,
    };

    if (scope.status === 'revoked') {
      return buildDecision(false, 'DENY_POLICY_REVOKED', 'Lab scope policy has been revoked.', refs);
    }

    if (scope.status === 'expired' || (scope.expiresAt && Date.parse(scope.expiresAt) <= now.getTime())) {
      return buildDecision(false, 'DENY_POLICY_EXPIRED', 'Lab scope policy has expired.', refs);
    }

    if (
      scope.allowedTargetIds.length === 0 ||
      scope.allowedOperations.length === 0
    ) {
      return buildDecision(
        false,
        'DENY_EMPTY_SCOPE',
        'Lab scope allowlists are empty. Default deny applied.',
        refs,
      );
    }

    // Reject wildcards even if written directly to storage.
    if (scope.allowedTargetIds.some((id) => id.includes('*'))) {
      return buildDecision(
        false,
        'DENY_WILDCARD_PROHIBITED',
        'Wildcard target allowlist entries are prohibited.',
        refs,
      );
    }

    if (!scope.allowedTargetIds.includes(target.id)) {
      return buildDecision(
        false,
        'DENY_TARGET_NOT_IN_ALLOWLIST',
        `Target "${target.id}" is not explicitly listed in the lab scope allowlist.`,
        refs,
      );
    }

    if (!scope.allowedOperations.includes(request.operation)) {
      return buildDecision(
        false,
        'DENY_OPERATION_NOT_ALLOWLISTED',
        `Operation category "${request.operation}" is not allowlisted for lab "${lab.id}".`,
        refs,
      );
    }

    // Helper to validate any IP address against public-target policy and allowed CIDRs.
    const validateIpAgainstScope = (
      ipString: string,
      label: string,
    ): { ok: true; parsed: ReturnType<typeof parseIpAddress> & {} } | { ok: false; decision: PolicyDecision } => {
      const parsedIp = parseIpAddress(ipString);
      if (!parsedIp) {
        return {
          ok: false,
          decision: buildDecision(
            false,
            'DENY_INVALID_NETWORK_RANGE',
            `${label} IP address "${ipString}" is malformed.`,
            refs,
          ),
        };
      }

      if (!scope.allowPublicTargets && !isNonPublicIp(parsedIp)) {
        return {
          ok: false,
          decision: buildDecision(
            false,
            'DENY_PUBLIC_TARGET_PROHIBITED',
            `Public ${label.toLowerCase()} IP "${parsedIp.normalized}" is prohibited by default-deny policy.`,
            refs,
          ),
        };
      }

      if (scope.allowedCidrs.length === 0) {
        return {
          ok: false,
          decision: buildDecision(
            false,
            'DENY_NETWORK_OUT_OF_SCOPE',
            `IP-addressed ${label.toLowerCase()} has no allowlisted CIDR ranges in scope.`,
            refs,
          ),
        };
      }

      let matchedCidr = false;
      for (const rawCidr of scope.allowedCidrs) {
        const parsedCidr = parseCidr(rawCidr);
        if (!parsedCidr.ok) {
          return {
            ok: false,
            decision: buildDecision(
              false,
              parsedCidr.reason === 'wildcard' ? 'DENY_WILDCARD_PROHIBITED' : 'DENY_INVALID_NETWORK_RANGE',
              `Scope contains invalid or wildcard CIDR "${rawCidr}".`,
              refs,
            ),
          };
        }
        if (isIpInCidr(parsedIp, parsedCidr.cidr)) {
          matchedCidr = true;
          break;
        }
      }

      if (!matchedCidr) {
        return {
          ok: false,
          decision: buildDecision(
            false,
            'DENY_NETWORK_OUT_OF_SCOPE',
            `${label} IP "${parsedIp.normalized}" is outside all allowlisted lab CIDR ranges.`,
            refs,
          ),
        };
      }

      return { ok: true, parsed: parsedIp };
    };

    // 4. Enforce network CIDR allowlist and block public targets on authoritative target.ipAddress.
    let parsedTargetIp: (ReturnType<typeof parseIpAddress> & {}) | null = null;
    if (target.ipAddress !== null) {
      const check = validateIpAgainstScope(target.ipAddress, 'Target');
      if (!check.ok) {
        return check.decision;
      }
      parsedTargetIp = check.parsed;
    }

    // 5. Independently validate requestedHost (IP or hostname) — never allow IP-form requestedHost to skip scope or pivot off target.ipAddress.
    const requestedHostRaw = request.requestedHost !== undefined ? request.requestedHost.trim() : null;
    const requestedHostAsIp = requestedHostRaw !== null ? parseIpAddress(requestedHostRaw) : null;

    if (requestedHostRaw !== null) {
      if (requestedHostRaw.length === 0 || /[\0\r\n\s/%]/.test(requestedHostRaw)) {
        return buildDecision(
          false,
          'DENY_INVALID_NETWORK_RANGE',
          `Requested host "${request.requestedHost}" is malformed or contains disallowed characters.`,
          refs,
        );
      }

      if (requestedHostAsIp) {
        const reqCheck = validateIpAgainstScope(requestedHostRaw, 'Requested host');
        if (!reqCheck.ok) {
          return reqCheck.decision;
        }
        if (
          parsedTargetIp &&
          (parsedTargetIp.family !== requestedHostAsIp.family ||
            parsedTargetIp.value !== requestedHostAsIp.value)
        ) {
          return buildDecision(
            false,
            'DENY_NETWORK_OUT_OF_SCOPE',
            `Requested host IP "${requestedHostAsIp.normalized}" does not match authoritative target IP "${parsedTargetIp.normalized}".`,
            refs,
          );
        }
      } else {
        // Check target hostname consistency & hostname policy below.
        const normalizedReqHost = requestedHostRaw.toLowerCase();
        if (isWildcardHostname(normalizedReqHost) || !validateExplicitHostname(normalizedReqHost)) {
          return buildDecision(
            false,
            'DENY_WILDCARD_PROHIBITED',
            `Requested host "${request.requestedHost}" is invalid, ambiguous, or contains wildcards.`,
            refs,
          );
        }
        if (!scope.allowPublicTargets && !isPrivateLabHostname(normalizedReqHost)) {
          return buildDecision(
            false,
            'DENY_PUBLIC_TARGET_PROHIBITED',
            `Public hostname "${normalizedReqHost}" is prohibited by default-deny policy.`,
            refs,
          );
        }
        if (scope.allowedHostnames.length > 0 && !scope.allowedHostnames.includes(normalizedReqHost)) {
          return buildDecision(
            false,
            'DENY_HOSTNAME_OUT_OF_SCOPE',
            `Hostname "${normalizedReqHost}" is not in the lab scope hostname allowlist.`,
            refs,
          );
        }
        if (target.hostname && target.hostname.trim().toLowerCase() !== normalizedReqHost) {
          return buildDecision(
            false,
            'DENY_HOSTNAME_OUT_OF_SCOPE',
            `Requested hostname "${normalizedReqHost}" does not match authoritative target hostname "${target.hostname}".`,
            refs,
          );
        }
      }
    }

    // 6. Enforce explicit hostname allowlist & block public hostnames on target.hostname when present.
    if (target.hostname !== null && target.hostname.trim().length > 0 && !requestedHostRaw) {
      const targetHostAsIp = parseIpAddress(target.hostname);
      if (targetHostAsIp) {
        const hostIpCheck = validateIpAgainstScope(target.hostname, 'Target hostname');
        if (!hostIpCheck.ok) {
          return hostIpCheck.decision;
        }
      } else {
        const normalizedHost = target.hostname.trim().toLowerCase();
        if (isWildcardHostname(normalizedHost) || !validateExplicitHostname(normalizedHost)) {
          return buildDecision(
            false,
            'DENY_WILDCARD_PROHIBITED',
            `Hostname "${target.hostname}" is invalid or contains wildcards.`,
            refs,
          );
        }

        if (!scope.allowPublicTargets && !isPrivateLabHostname(normalizedHost)) {
          return buildDecision(
            false,
            'DENY_PUBLIC_TARGET_PROHIBITED',
            `Public hostname "${normalizedHost}" is prohibited by default-deny policy.`,
            refs,
          );
        }

        if (scope.allowedHostnames.length > 0 && !scope.allowedHostnames.includes(normalizedHost)) {
          return buildDecision(
            false,
            'DENY_HOSTNAME_OUT_OF_SCOPE',
            `Hostname "${normalizedHost}" is not in the lab scope hostname allowlist.`,
            refs,
          );
        }
      }
    }

    // 7. Require at least one explicit network/hostname match if no IP exists.
    if (!parsedTargetIp && !requestedHostAsIp && !requestedHostRaw && !target.hostname) {
      return buildDecision(
        false,
        'DENY_NETWORK_OUT_OF_SCOPE',
        'Target has no verifiable network address or hostname within scope.',
        refs,
      );
    }

    // 8. Validate requested port against both scope and target allowlists.
    if (request.requestedPort !== undefined) {
      const port = request.requestedPort;
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return buildDecision(
          false,
          'DENY_PORT_OUT_OF_SCOPE',
          `Requested port "${port}" is invalid.`,
          refs,
        );
      }
      if (scope.allowedPorts.length > 0 && !scope.allowedPorts.includes(port)) {
        return buildDecision(
          false,
          'DENY_PORT_OUT_OF_SCOPE',
          `Port ${port} is not in the lab scope port allowlist.`,
          refs,
        );
      }
      if (target.allowedPorts.length > 0 && !target.allowedPorts.includes(port)) {
        return buildDecision(
          false,
          'DENY_PORT_OUT_OF_SCOPE',
          `Port ${port} is not permitted on target "${target.id}".`,
          refs,
        );
      }
    }

    // 9. Enforce explicit CIDR containment for subnet-scoped discovery requests.
    if (request.requestedSubnetCidr !== undefined) {
      const parsedSubnet = parseCidr(request.requestedSubnetCidr);
      if (!parsedSubnet.ok) {
        return buildDecision(
          false,
          parsedSubnet.reason === 'wildcard' ? 'DENY_WILDCARD_PROHIBITED' : 'DENY_INVALID_NETWORK_RANGE',
          parsedSubnet.reason === 'wildcard'
            ? `Wildcard or overly broad discovery CIDR "${request.requestedSubnetCidr}" is prohibited.`
            : `Discovery subnet CIDR "${request.requestedSubnetCidr}" is malformed.`,
          refs,
        );
      }

      if (!scope.allowPublicTargets && !isNonPublicCidr(request.requestedSubnetCidr)) {
        return buildDecision(
          false,
          'DENY_PUBLIC_TARGET_PROHIBITED',
          `Public or mixed-public discovery CIDR "${request.requestedSubnetCidr}" is prohibited by default-deny policy.`,
          refs,
        );
      }

      if (scope.allowedCidrs.length === 0) {
        return buildDecision(
          false,
          'DENY_NETWORK_OUT_OF_SCOPE',
          'Discovery subnet CIDR cannot be authorised without allowlisted CIDR ranges in scope.',
          refs,
        );
      }

      const containedInScope = scope.allowedCidrs.some((allowedCidr) =>
        isCidrSubsetOf(request.requestedSubnetCidr!, allowedCidr),
      );
      if (!containedInScope) {
        return buildDecision(
          false,
          'DENY_NETWORK_OUT_OF_SCOPE',
          `Discovery subnet CIDR "${request.requestedSubnetCidr}" is outside all allowlisted lab CIDR ranges.`,
          refs,
        );
      }
    }

    return buildDecision(
      true,
      'ALLOW_SCOPED',
      `Operation "${request.operation}" against target "${target.id}" is within active lab scope (policy rev ${scope.policyRevision}).`,
      refs,
    );
  }
}
