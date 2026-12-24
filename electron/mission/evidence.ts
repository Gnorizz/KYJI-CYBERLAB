import { createHash } from 'node:crypto';
import type { EvidenceTrustClass, ValidationVerdict } from '@shared/contracts/mission';
import { generateSecureId } from '../execution/canonical';
import { redactString } from '../security/redaction';

export const MAX_EVIDENCE_PAYLOAD_BYTES = 16 * 1024; // 16 KB hard ceiling per item

export class EvidenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EvidenceError';
  }
}

export interface BuiltEvidenceRecord {
  readonly id: string;
  readonly instanceId: string;
  readonly objectiveId: string | null;
  readonly evidenceType: string;
  readonly source: string;
  readonly trustClass: EvidenceTrustClass;
  readonly validationStatus: ValidationVerdict;
  readonly contentHash: string;
  readonly summary: string;
  readonly payloadJson: string;
  readonly createdAt: string;
}

function canonicalStringify(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalStringify).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    const entries = Object.keys(rec)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalStringify(rec[k])}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(value);
}

export function computeEvidenceHash(payloadJson: string): string {
  return createHash('sha256').update(payloadJson, 'utf8').digest('hex');
}

/**
 * Builds a bounded, redacted, SHA-256-hashed evidence provenance record.
 * Never claims tamper-proof storage; relies on local SQLite persistence honestly.
 */
export function buildEvidenceRecord(input: {
  instanceId: string;
  objectiveId: string | null;
  evidenceType: string;
  source: string;
  trustClass: EvidenceTrustClass;
  validationStatus: ValidationVerdict;
  summary: string;
  payload: unknown;
  createdAt?: string;
}): BuiltEvidenceRecord {
  const safeSource = input.source.trim();
  if (!safeSource || safeSource.length > 160) {
    throw new EvidenceError('Evidence source must be a non-empty bounded identifier.');
  }

  const payloadJson = canonicalStringify(input.payload);
  const byteLength = Buffer.byteLength(payloadJson, 'utf8');
  if (byteLength > MAX_EVIDENCE_PAYLOAD_BYTES) {
    throw new EvidenceError(
      `Evidence payload (${byteLength} bytes) exceeds maximum limit (${MAX_EVIDENCE_PAYLOAD_BYTES} bytes).`,
    );
  }

  const redactedSummary = redactString(input.summary).slice(0, 400);
  const contentHash = computeEvidenceHash(payloadJson);

  return {
    id: generateSecureId('evd'),
    instanceId: input.instanceId,
    objectiveId: input.objectiveId,
    evidenceType: input.evidenceType,
    source: safeSource,
    trustClass: input.trustClass,
    validationStatus: input.validationStatus,
    contentHash,
    summary: redactedSummary || 'Recorded mission evidence item.',
    payloadJson,
    createdAt: input.createdAt ?? new Date().toISOString(),
  };
}
