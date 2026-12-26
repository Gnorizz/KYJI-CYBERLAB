import { randomUUID } from 'node:crypto';
import { posix as posixPath } from 'node:path';
import {
  FORENSIC_LIMITS,
  type AcquisitionOutcome,
  type AcquisitionTicket,
  type ForensicAcquisitionJob,
  type ForensicAcquisitionKind,
  type RequestAcquisitionInput,
  type ConfirmAcquisitionInput,
} from '@shared/contracts/forensics';
import type { DatabaseService } from '../services/database.service';
import type { IdentityService } from '../execution/identity.service';
import type { ExecutionBroker } from '../execution/broker.service';
import { BrokerError } from '../execution/broker.service';
import type { SecurityAuditService } from '../execution/audit.service';
import type {
  AdapterCleanupResult,
  AdapterExecutionContext,
  AdapterExecutionResult,
} from '../execution/adapter';
import type { LabProvider } from '../range/provider';
import { redactString } from '../security/redaction';
import { ForensicError } from './errors';
import type { ForensicEvidenceStore } from './evidence-store';

interface PendingAcqToken {
  approvalToken: string;
  acquisitionJobId: string;
  caseId: string;
  kind: ForensicAcquisitionKind;
  requestedPath: string | null;
  captureDurationSec: number;
  captureMaxPackets: number;
}

interface AcqRow {
  id: string;
  case_id: string;
  lab_id: string | null;
  target_id: string | null;
  kind: ForensicAcquisitionKind;
  broker_job_id: string | null;
  approval_id: string | null;
  topology_revision: number | null;
  target_identity_revision: number | null;
  requested_path: string | null;
  status: ForensicAcquisitionJob['status'];
  evidence_id: string | null;
  limitations: string;
  error_detail: string | null;
  created_at: string;
  completed_at: string | null;
}

const EXACT_ALLOWED_ACQUISITION_FILES = new Set([
  '/etc/hostname',
  '/etc/os-release',
  '/etc/hosts',
]);

const ALLOWED_ACQUISITION_DIR_PREFIXES = [
  '/var/log/',
  '/srv/',
  '/tmp/kyji-forensics/',
] as const;

const SAFE_SEGMENT_PATTERN = /^[a-zA-Z0-9._-]+$/;

function validateSelectedPath(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 200) {
    throw new ForensicError(
      'SCOPE_VIOLATION',
      'Acquisition path is empty or exceeds the maximum permitted length.',
    );
  }
  if (
    /[\x00-\x1f\x7f]/.test(trimmed) ||
    trimmed.includes('\\') ||
    /^[a-zA-Z]:/.test(trimmed) ||
    trimmed.startsWith('\\\\') ||
    /%[0-9a-fA-F]{2}/.test(trimmed)
  ) {
    throw new ForensicError(
      'SCOPE_VIOLATION',
      `Acquisition path "${trimmed}" is rejected. Host Windows paths, UNC paths, encoded sequences, backslashes, and control characters are prohibited.`,
    );
  }
  if (!trimmed.startsWith('/') || trimmed.includes('//') || trimmed.endsWith('/')) {
    throw new ForensicError(
      'SCOPE_VIOLATION',
      `Acquisition path "${trimmed}" must be a canonical absolute container file path without trailing or duplicate slashes.`,
    );
  }

  const normalized = posixPath.normalize(trimmed);
  if (normalized !== trimmed) {
    throw new ForensicError(
      'SCOPE_VIOLATION',
      `Acquisition path "${trimmed}" is not in canonical POSIX form.`,
    );
  }

  const segments = normalized.slice(1).split('/');
  if (segments.some((seg) => seg.length === 0 || seg === '.' || seg === '..' || !SAFE_SEGMENT_PATTERN.test(seg))) {
    throw new ForensicError(
      'SCOPE_VIOLATION',
      `Acquisition path "${trimmed}" contains disallowed path segments or traversal tokens.`,
    );
  }

  if (EXACT_ALLOWED_ACQUISITION_FILES.has(normalized)) {
    return normalized;
  }

  const insideAllowedPrefix = ALLOWED_ACQUISITION_DIR_PREFIXES.some((prefix) =>
    normalized.startsWith(prefix),
  );
  if (!insideAllowedPrefix) {
    throw new ForensicError(
      'SCOPE_VIOLATION',
      `Acquisition path "${trimmed}" must remain inside an authorised container prefix (/var/log/, /srv/, /tmp/kyji-forensics/) or exact allowlisted metadata file.`,
    );
  }
  return normalized;
}

function mapAcqRow(row: AcqRow): ForensicAcquisitionJob {
  return {
    id: row.id,
    caseId: row.case_id,
    labId: row.lab_id,
    targetId: row.target_id,
    kind: row.kind,
    brokerJobId: row.broker_job_id,
    approvalId: row.approval_id,
    topologyRevision: row.topology_revision,
    targetIdentityRevision: row.target_identity_revision,
    requestedPath: row.requested_path,
    status: row.status,
    evidenceId: row.evidence_id,
    limitations: row.limitations,
    errorDetail: row.error_detail,
    createdAt: row.created_at,
    completedAt: row.completed_at,
  };
}

/**
 * Controlled, bounded, Broker-gated forensic evidence acquisition service.
 *
 * Security invariants:
 * - Zero host OS collection (never accesses Windows filesystem or host NICs).
 * - Zero public target collection.
 * - Zero unrestricted shell or arbitrary path access.
 * - Every privileged acquisition uses ExecutionBroker (`operation: 'evidence-read'`)
 *   with single-use approval tokens retained strictly in main-process memory.
 * - Live capture enforces hard packet/duration/byte caps and fails closed honestly
 *   when `tcpdump` or Docker isolation cannot be verified.
 */
export class ForensicAcquisitionService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly broker: ExecutionBroker;
  private readonly provider: LabProvider;
  private readonly evidenceStore: ForensicEvidenceStore;
  private readonly audit: SecurityAuditService;
  private readonly pendingTokens = new Map<string, PendingAcqToken>();
  private readonly onEvidencePreserved?: (caseId: string, evidenceId: string, kind: ForensicAcquisitionKind) => void;

  constructor(params: {
    database: DatabaseService;
    identity: IdentityService;
    broker: ExecutionBroker;
    provider: LabProvider;
    evidenceStore: ForensicEvidenceStore;
    audit: SecurityAuditService;
    onEvidencePreserved?: (caseId: string, evidenceId: string, kind: ForensicAcquisitionKind) => void;
  }) {
    this.database = params.database;
    this.identity = params.identity;
    this.broker = params.broker;
    this.provider = params.provider;
    this.evidenceStore = params.evidenceStore;
    this.audit = params.audit;
    this.onEvidencePreserved = params.onEvidencePreserved;
  }

  getExecutionHandlers(): {
    dispatch: (ctx: AdapterExecutionContext) => Promise<AdapterExecutionResult>;
    cleanup: (jobId: string) => Promise<AdapterCleanupResult>;
  } {
    return {
      dispatch: (ctx) => this.executeBrokeredAcquisition(ctx),
      cleanup: async () => ({
        verified: true,
        detail: 'Forensic acquisition leaves no background capture daemons running.',
      }),
    };
  }

  async requestAcquisition(input: RequestAcquisitionInput, actor: string): Promise<AcquisitionTicket> {
    const db = this.database.getConnection();
    const caseRow = db
      .prepare('SELECT id, lab_id FROM forensic_cases WHERE id = ?')
      .get(input.caseId) as { id: string; lab_id: string | null } | undefined;
    if (!caseRow) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Investigation case "${input.caseId}" was not found.`);
    }
    if (caseRow.lab_id && caseRow.lab_id !== input.labId) {
      throw new ForensicError(
        'CROSS_LAB_LINK_DENIED',
        `Case "${input.caseId}" is bound to lab "${caseRow.lab_id}" and cannot acquire from "${input.labId}".`,
      );
    }

    const lab = this.identity.getLab(input.labId);
    if (!lab) {
      throw new ForensicError('LAB_NOT_FOUND', `Lab "${input.labId}" was not found.`);
    }
    const target = this.identity.getTarget(input.targetId);
    if (!target || target.labId !== lab.id) {
      throw new ForensicError(
        'TARGET_NOT_FOUND',
        `Target "${input.targetId}" does not belong to lab "${lab.id}".`,
      );
    }

    const safePath = input.kind === 'selected-file' ? validateSelectedPath(input.requestedPath) : null;
    if (input.kind === 'selected-file' && !safePath) {
      throw new ForensicError('INVALID_PAYLOAD', 'selected-file acquisition requires a validated container path.');
    }

    const captureDurationSec = Math.min(
      input.captureDurationSec ?? 10,
      FORENSIC_LIMITS.maxLiveCaptureDurationSec,
    );
    const captureMaxPackets = Math.min(
      input.captureMaxPackets ?? 100,
      FORENSIC_LIMITS.maxLiveCapturePackets,
    );

    const acqId = `acq-${randomUUID()}`;
    const expectedEffect =
      input.kind === 'bounded-pcap'
        ? `Bounded ${captureDurationSec}s / ${captureMaxPackets}-packet read-only capture inside isolated target "${target.name}".`
        : input.kind === 'selected-file'
          ? `Read-only acquisition of "${safePath}" (<= 2 MB) inside isolated target "${target.name}".`
          : `Read-only acquisition of ${input.kind} from isolated target "${target.name}".`;

    const submitted = await this.broker.submitJob({
      labId: lab.id,
      targetId: target.id,
      operation: 'evidence-read',
      parameters: {
        forensicAction: 'acquire-evidence',
        acquisitionJobId: acqId,
        caseId: input.caseId,
        kind: input.kind,
        ...(safePath ? { requestedPath: safePath } : {}),
        ...(input.kind === 'bounded-pcap'
          ? { captureDurationSec, captureMaxPackets }
          : {}),
      },
      initiatedBy: 'user',
      riskLevel: input.kind === 'bounded-pcap' || input.kind === 'selected-file' ? 'high' : 'medium',
      reversible: 'yes',
      requiresApproval: true,
      expectedEffect,
    });

    if (!submitted.approval || !submitted.approvalToken) {
      throw new BrokerError(
        'POLICY_DENIED',
        submitted.policyDecision.explanation,
        submitted.policyDecision,
      );
    }

    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO forensic_acquisition_jobs (
        id, case_id, lab_id, target_id, kind, broker_job_id, approval_id,
        topology_revision, target_identity_revision, requested_path, status,
        evidence_id, limitations, error_detail, created_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending-approval', NULL, ?, NULL, ?, NULL)`,
    ).run(
      acqId,
      input.caseId,
      lab.id,
      target.id,
      input.kind,
      submitted.job.id,
      submitted.approval.id,
      lab.topologyRevision,
      target.identityRevision,
      safePath,
      input.kind === 'bounded-pcap'
        ? `Bounded live capture (${captureDurationSec}s, max ${captureMaxPackets} packets, isolated target interface only).`
        : 'Read-only bounded container acquisition.',
      now,
    );

    this.pendingTokens.set(submitted.approval.id, {
      approvalToken: submitted.approvalToken,
      acquisitionJobId: acqId,
      caseId: input.caseId,
      kind: input.kind,
      requestedPath: safePath,
      captureDurationSec,
      captureMaxPackets,
    });

    this.audit.record({
      eventType: 'forensic.acquisition_requested',
      actor,
      labId: lab.id,
      targetId: target.id,
      approvalId: submitted.approval.id,
      jobId: submitted.job.id,
      decision: 'info',
      outcome: 'pending-approval',
      message: `Requested forensic acquisition (${input.kind}) on target "${target.name}".`,
      metadata: { caseId: input.caseId, acquisitionJobId: acqId },
    });

    return {
      acquisitionJobId: acqId,
      brokerJobId: submitted.job.id,
      approvalId: submitted.approval.id,
      caseId: input.caseId,
      labId: lab.id,
      targetId: target.id,
      kind: input.kind,
      riskLevel: input.kind === 'bounded-pcap' || input.kind === 'selected-file' ? 'high' : 'medium',
      expectedEffect,
      expiresAt: submitted.approval.expiresAt,
    };
  }

  async confirmAcquisition(input: ConfirmAcquisitionInput, actor: string): Promise<AcquisitionOutcome> {
    const db = this.database.getConnection();
    const pending = this.pendingTokens.get(input.approvalId);
    if (!pending || pending.acquisitionJobId !== input.acquisitionJobId) {
      throw new ForensicError(
        'APPROVAL_NOT_FOUND',
        'No pending forensic acquisition ticket matches this approval ID.',
      );
    }
    this.pendingTokens.delete(input.approvalId);

    if (input.decision === 'deny') {
      this.broker.decideApproval({
        approvalId: input.approvalId,
        decision: 'deny',
        reason: input.reason ?? 'User denied forensic acquisition.',
      });
      db.prepare(
        `UPDATE forensic_acquisition_jobs SET status = 'denied', error_detail = ?, completed_at = ? WHERE id = ?`,
      ).run(input.reason ?? 'Denied by operator.', new Date().toISOString(), input.acquisitionJobId);
      const row = db
        .prepare('SELECT * FROM forensic_acquisition_jobs WHERE id = ?')
        .get(input.acquisitionJobId) as AcqRow;
      return {
        acquisitionJob: mapAcqRow(row),
        evidence: null,
        decision: 'denied',
        message: 'Acquisition request denied.',
      };
    }

    const rowBefore = db
      .prepare('SELECT * FROM forensic_acquisition_jobs WHERE id = ?')
      .get(input.acquisitionJobId) as AcqRow;

    this.broker.decideApproval({
      approvalId: input.approvalId,
      decision: 'grant',
      reason: input.reason ?? 'User approved bounded forensic acquisition.',
    });

    const result = await this.broker.executeAuthorisedJob({
      jobId: rowBefore.broker_job_id!,
      approvalId: input.approvalId,
      approvalToken: pending.approvalToken,
    });

    const rowAfter = db
      .prepare('SELECT * FROM forensic_acquisition_jobs WHERE id = ?')
      .get(input.acquisitionJobId) as AcqRow;

    const evidence = rowAfter.evidence_id
      ? this.evidenceStore.getEvidence(rowAfter.case_id, rowAfter.evidence_id)
      : null;

    this.audit.record({
      eventType:
        rowAfter.status === 'completed'
          ? 'forensic.acquisition_completed'
          : 'forensic.acquisition_failed',
      actor,
      labId: rowAfter.lab_id,
      targetId: rowAfter.target_id,
      jobId: result.job.id,
      approvalId: input.approvalId,
      decision: rowAfter.status === 'completed' ? 'allow' : 'error',
      outcome: rowAfter.status,
      message:
        rowAfter.status === 'completed'
          ? `Completed acquisition (${rowAfter.kind}) and preserved evidence ${rowAfter.evidence_id}.`
          : `Acquisition (${rowAfter.kind}) ended with status "${rowAfter.status}": ${rowAfter.error_detail ?? result.output}`,
      metadata: { caseId: rowAfter.case_id, acquisitionJobId: rowAfter.id },
    });

    return {
      acquisitionJob: mapAcqRow(rowAfter),
      evidence,
      decision: 'granted',
      message:
        rowAfter.status === 'completed'
          ? `Preserved evidence (${evidence?.recognizedType ?? 'artefact'}).`
          : rowAfter.error_detail ?? `Acquisition status: ${rowAfter.status}.`,
    };
  }

  private buildFixedContainerCommand(
    kind: ForensicAcquisitionKind,
    requestedPath: string | null,
    durationSec: number,
    maxPackets: number,
  ): { argv: string[]; filename: string; sourceId: string; maxBytes: number } {
    switch (kind) {
      case 'system-logs':
        return {
          argv: ['sh', '-c', 'head -n 250 /var/log/syslog /var/log/messages 2>/dev/null || echo "__KYJI_UNAVAILABLE__"'],
          filename: 'container-system.log',
          sourceId: '/var/log/syslog',
          maxBytes: 256 * 1024,
        };
      case 'auth-records':
        return {
          argv: ['sh', '-c', 'head -n 250 /var/log/auth.log /var/log/secure 2>/dev/null || echo "__KYJI_UNAVAILABLE__"'],
          filename: 'container-auth.log',
          sourceId: '/var/log/auth.log',
          maxBytes: 256 * 1024,
        };
      case 'process-observations':
        return {
          argv: ['sh', '-c', 'ps -ef 2>/dev/null || ps aux 2>/dev/null || echo "__KYJI_UNAVAILABLE__"'],
          filename: 'process-observations.txt',
          sourceId: 'proc:ps',
          maxBytes: 128 * 1024,
        };
      case 'network-connections':
        return {
          argv: ['sh', '-c', 'ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null || echo "__KYJI_UNAVAILABLE__"'],
          filename: 'network-connections.txt',
          sourceId: 'net:ss',
          maxBytes: 128 * 1024,
        };
      case 'dns-activity':
        return {
          argv: ['sh', '-c', 'cat /etc/resolv.conf 2>/dev/null; head -n 200 /var/log/named/queries.log /var/log/dnsmasq.log 2>/dev/null || true'],
          filename: 'dns-activity.log',
          sourceId: '/etc/resolv.conf',
          maxBytes: 128 * 1024,
        };
      case 'http-metadata':
        return {
          argv: ['sh', '-c', 'head -n 250 /var/log/nginx/access.log /var/log/apache2/access.log 2>/dev/null || echo "__KYJI_UNAVAILABLE__"'],
          filename: 'http-access.log',
          sourceId: '/var/log/nginx/access.log',
          maxBytes: 256 * 1024,
        };
      case 'selected-file': {
        const safe = validateSelectedPath(requestedPath ?? undefined);
        if (!safe) {
          throw new ForensicError('SCOPE_VIOLATION', 'Missing or disallowed acquisition file path.');
        }
        const matchedPrefix = EXACT_ALLOWED_ACQUISITION_FILES.has(safe)
          ? safe
          : (ALLOWED_ACQUISITION_DIR_PREFIXES.find((prefix) => safe.startsWith(prefix)) ?? '');
        const isExact = EXACT_ALLOWED_ACQUISITION_FILES.has(safe) ? 'exact' : 'prefix';
        const readScript =
          'target="$1"; root="$2"; mode="$3"; maxbytes="$4"; ' +
          'if [ -L "$target" ]; then echo "__KYJI_SYMLINK_REJECTED__" >&2; exit 2; fi; ' +
          'if [ ! -f "$target" ]; then echo "__KYJI_NOT_REGULAR_FILE__" >&2; exit 2; fi; ' +
          'if command -v realpath >/dev/null 2>&1; then resolved=$(realpath -- "$target" 2>/dev/null || exit 2); ' +
          'elif command -v readlink >/dev/null 2>&1; then resolved=$(readlink -f -- "$target" 2>/dev/null || exit 2); ' +
          'else resolved="$target"; fi; ' +
          'if [ "$mode" = "exact" ]; then [ "$resolved" = "$root" ] || { echo "__KYJI_SCOPE_ESCAPE__" >&2; exit 2; }; ' +
          'else case "$resolved" in "$root"*) ;; *) echo "__KYJI_SCOPE_ESCAPE__" >&2; exit 2;; esac; fi; ' +
          'head -c "$maxbytes" -- "$resolved"';
        return {
          argv: [
            'sh',
            '-c',
            readScript,
            'kyji-acq-file',
            safe,
            matchedPrefix,
            isExact,
            String(FORENSIC_LIMITS.maxEvidenceBytes),
          ],
          filename: posixPath.basename(safe) || 'acquired-file.bin',
          sourceId: safe,
          maxBytes: FORENSIC_LIMITS.maxEvidenceBytes,
        };
      }
      case 'bounded-pcap':
        return {
          argv: [
            'sh',
            '-c',
            `if ! command -v tcpdump >/dev/null 2>&1; then echo "__KYJI_UNAVAILABLE__:tcpdump-missing"; exit 0; fi; timeout ${durationSec} tcpdump -i eth0 -nn -c ${maxPackets} -w - 2>/dev/null | base64 -w 0`,
          ],
          filename: 'live-capture-eth0.pcap',
          sourceId: 'eth0@container',
          maxBytes: FORENSIC_LIMITS.maxLiveCaptureOutputBytes,
        };
      default:
        throw new ForensicError('FORENSIC_UNSUPPORTED_FORMAT', `Unsupported acquisition kind "${kind}".`);
    }
  }

  private async executeBrokeredAcquisition(
    context: AdapterExecutionContext,
  ): Promise<AdapterExecutionResult> {
    const db = this.database.getConnection();
    const acqId = String(context.parameters['acquisitionJobId'] ?? '');
    const caseId = String(context.parameters['caseId'] ?? '');
    const kind = context.parameters['kind'] as ForensicAcquisitionKind;
    const requestedPath =
      typeof context.parameters['requestedPath'] === 'string'
        ? context.parameters['requestedPath']
        : null;
    const rawDuration = Number(context.parameters['captureDurationSec'] ?? 10);
    const durationSec = Math.max(
      1,
      Math.min(
        Number.isFinite(rawDuration) ? Math.trunc(rawDuration) : 10,
        FORENSIC_LIMITS.maxLiveCaptureDurationSec,
      ),
    );
    const rawPackets = Number(context.parameters['captureMaxPackets'] ?? 100);
    const maxPackets = Math.max(
      1,
      Math.min(
        Number.isFinite(rawPackets) ? Math.trunc(rawPackets) : 100,
        FORENSIC_LIMITS.maxLiveCapturePackets,
      ),
    );

    const now = new Date().toISOString();
    db.prepare(`UPDATE forensic_acquisition_jobs SET status = 'running' WHERE id = ?`).run(acqId);

    if (!context.target.providerRef || !this.provider.runScopedOperation) {
      db.prepare(
        `UPDATE forensic_acquisition_jobs SET status = 'unavailable', error_detail = ?, completed_at = ? WHERE id = ?`,
      ).run('Provider does not support scoped forensic acquisition.', now, acqId);
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Provider cannot perform scoped container acquisition.',
      };
    }

    try {
      const networkRow = db
        .prepare('SELECT provider_network_id, name, isolation_mode, state FROM lab_networks WHERE lab_id = ?')
        .get(context.lab.id) as
        | { provider_network_id: string | null; name: string; isolation_mode: string; state: string }
        | undefined;
      if (!networkRow || networkRow.isolation_mode !== 'isolated-internal' || networkRow.state !== 'active') {
        const reason = 'Isolated internal lab network is inactive or unverified.';
        db.prepare(
          `UPDATE forensic_acquisition_jobs SET status = 'unavailable', error_detail = ?, completed_at = ? WHERE id = ?`,
        ).run(reason, new Date().toISOString(), acqId);
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: reason,
        };
      }
      const cmd = this.buildFixedContainerCommand(kind, requestedPath, durationSec, maxPackets);
      const res = await this.provider.runScopedOperation({
        labId: context.lab.id,
        targetId: context.target.id,
        providerResourceId: context.target.providerRef,
        networkIdOrName: networkRow.provider_network_id ?? networkRow.name,
        argv: cmd.argv,
        timeoutMs: Math.min(FORENSIC_LIMITS.acquisitionTimeoutMs, context.resourcePolicy.timeoutMs),
        maxOutputBytes: Math.min(cmd.maxBytes, 512 * 1024),
        signal: context.signal,
      });

      const outText = res.stdout.trim();
      if (!res.ok || outText.startsWith('__KYJI_UNAVAILABLE__')) {
        const reason = outText.startsWith('__KYJI_UNAVAILABLE__')
          ? `Required source or tool (${outText.replace('__KYJI_UNAVAILABLE__:?', '') || kind}) is unavailable inside target "${context.target.name}".`
          : redactString(res.stderr || res.failureReason || 'Scoped acquisition returned no data.');
        db.prepare(
          `UPDATE forensic_acquisition_jobs SET status = 'unavailable', error_detail = ?, completed_at = ? WHERE id = ?`,
        ).run(reason.slice(0, 480), new Date().toISOString(), acqId);
        return {
          success: false,
          executionTruth: res.ok ? 'real' : 'not-executed',
          exitCode: res.exitCode ?? 1,
          failureReason: reason,
        };
      }

      const rawBuffer =
        kind === 'bounded-pcap'
          ? Buffer.from(outText.replace(/\s+/g, ''), 'base64')
          : Buffer.from(res.stdout, 'utf8');

      const ev = this.evidenceStore.preserveEvidence({
        caseId,
        sourceLabId: context.lab.id,
        sourceTargetId: context.target.id,
        acquisitionJobId: acqId,
        approvalId: null,
        acquisitionMethod: `broker:${kind}`,
        sourceIdentifier: cmd.sourceId,
        originalFilename: cmd.filename,
        rawBuffer,
        originClass: 'live-lab-acquisition',
        epistemicClass: 'observed-fact',
        collectorActor: 'execution-broker',
        sourceTimestamp: new Date().toISOString(),
        limitations: res.truncated
          ? 'Acquisition output reached configured byte cap and was truncated.'
          : kind === 'bounded-pcap'
            ? `Bounded live capture (${durationSec}s / max ${maxPackets} packets) inside isolated target.`
            : 'Bounded read-only acquisition from isolated target container.',
        maxBytesOverride: kind === 'bounded-pcap' ? FORENSIC_LIMITS.maxPcapBytes : FORENSIC_LIMITS.maxEvidenceBytes,
      });

      db.prepare(
        `UPDATE forensic_acquisition_jobs SET status = 'completed', evidence_id = ?, completed_at = ? WHERE id = ?`,
      ).run(ev.id, new Date().toISOString(), acqId);

      this.onEvidencePreserved?.(caseId, ev.id, kind);
      return {
        success: true,
        executionTruth: 'real',
        exitCode: 0,
      };
    } catch (err) {
      const msg = err instanceof Error ? redactString(err.message) : 'Acquisition execution failed.';
      db.prepare(
        `UPDATE forensic_acquisition_jobs SET status = 'failed', error_detail = ?, completed_at = ? WHERE id = ?`,
      ).run(msg.slice(0, 480), new Date().toISOString(), acqId);
      return {
        success: false,
        executionTruth: 'real',
        exitCode: 1,
        failureReason: msg,
      };
    }
  }

  listAcquisitions(caseId: string): ForensicAcquisitionJob[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_acquisition_jobs WHERE case_id = ? ORDER BY created_at DESC')
      .all(caseId) as AcqRow[];
    return rows.map(mapAcqRow);
  }

  reconcileOnStartup(): number {
    const res = this.database
      .getConnection()
      .prepare(
        `UPDATE forensic_acquisition_jobs
         SET status = 'recovery-required', error_detail = 'Interrupted before completion during previous session.', completed_at = ?
         WHERE status IN ('pending-approval', 'running')`,
      )
      .run(new Date().toISOString());
    return res.changes;
  }
}
