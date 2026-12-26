import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

/**
 * Deterministic canonical JSON serialization (recursively sorted object keys).
 * Used to bind approvals and idempotency checks to exact request parameters so
 * key reordering or hidden additions cannot bypass verification.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new Error('Non-finite numbers are prohibited in canonical execution parameters.');
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = entries.map(
      ([key, entryValue]) => `${JSON.stringify(key)}:${canonicalizeJson(entryValue)}`,
    );
    return `{${pairs.join(',')}}`;
  }
  throw new Error(`Unsupported value type in canonical execution parameters: ${typeof value}`);
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function generateSecureId(prefix: string): string {
  return `${prefix}_${randomBytes(16).toString('hex')}`;
}

export function generateApprovalToken(): string {
  return randomBytes(32).toString('base64url');
}

export function constantTimeHashEquals(hashA: string, hashB: string): boolean {
  if (hashA.length !== 64 || hashB.length !== 64) {
    return false;
  }
  const bufA = Buffer.from(hashA, 'hex');
  const bufB = Buffer.from(hashB, 'hex');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export interface RequestDigestInput {
  readonly labId: string;
  readonly targetId: string;
  readonly topologyRevision: number;
  readonly targetIdentityRevision: number;
  readonly operation: string;
  readonly parameters: Record<string, unknown>;
  readonly requestedPort?: number;
  readonly requestedHost?: string;
  readonly requestedSubnetCidr?: string;
}

export function computeExecutionRequestDigest(input: RequestDigestInput): string {
  const payload: Record<string, unknown> = {
    labId: input.labId,
    targetId: input.targetId,
    topologyRevision: input.topologyRevision,
    targetIdentityRevision: input.targetIdentityRevision,
    operation: input.operation,
    parameters: input.parameters,
  };
  if (input.requestedPort !== undefined) {
    payload['requestedPort'] = input.requestedPort;
  }
  if (input.requestedHost !== undefined) {
    payload['requestedHost'] = input.requestedHost;
  }
  if (input.requestedSubnetCidr !== undefined) {
    payload['requestedSubnetCidr'] = input.requestedSubnetCidr;
  }
  return sha256Hex(canonicalizeJson(payload));
}
