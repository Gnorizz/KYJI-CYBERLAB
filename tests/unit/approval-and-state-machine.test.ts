import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalError, ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { computeExecutionRequestDigest } from '@electron/execution/canonical';
import { IdentityService } from '@electron/execution/identity.service';
import {
  assertValidJobTransition,
  canTransitionJob,
  IllegalJobTransitionError,
} from '@electron/execution/job-state-machine';
import { DatabaseService } from '@electron/services/database.service';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('ApprovalService & Job state machine', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setup(nowFn?: () => Date) {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'approval.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
    });
    openDbs.push(database);
    await database.initialize();

    const audit = new SecurityAuditService(database);
    const identity = new IdentityService(database, audit);
    const approvals = new ApprovalService(database, identity, audit, nowFn);

    const lab = identity.registerLab({
      id: 'lab-1',
      name: 'Corp Lab',
      providerId: 'mock',
      lifecycleState: 'running',
    });
    const target = identity.registerTarget({
      id: 'tgt-1',
      labId: lab.id,
      name: 'Web Target',
      targetType: 'web-app',
      lifecycleState: 'ready',
      ipAddress: '10.20.0.10',
      hostname: 'web.corp.lab',
      allowedPorts: [80],
    });
    const refreshedLab = identity.getLab(lab.id)!;
    const refreshedTarget = identity.getTarget(target.id)!;

    return { database, audit, identity, approvals, lab: refreshedLab, target: refreshedTarget };
  }

  function makeSummary(labName: string, targetName: string) {
    return {
      labName,
      targetName,
      operation: 'inspect' as const,
      parameterSummary: '{"port":80}',
      scopeSummary: 'Lab Corp Lab',
      expectedEffect: 'Inspect target metadata',
      riskLevel: 'low' as const,
      timeoutMs: 30_000,
      resourceSummary: 'Timeout 30000ms',
      reversible: 'yes' as const,
    };
  }

  it('produces order-invariant canonical request digests', () => {
    const d1 = computeExecutionRequestDigest({
      labId: 'lab-1',
      targetId: 'tgt-1',
      topologyRevision: 2,
      targetIdentityRevision: 1,
      operation: 'inspect',
      parameters: { b: 2, a: 1, nested: { y: true, x: 'ok' } },
    });
    const d2 = computeExecutionRequestDigest({
      labId: 'lab-1',
      targetId: 'tgt-1',
      topologyRevision: 2,
      targetIdentityRevision: 1,
      operation: 'inspect',
      parameters: { nested: { x: 'ok', y: true }, a: 1, b: 2 },
    });
    const d3 = computeExecutionRequestDigest({
      labId: 'lab-1',
      targetId: 'tgt-1',
      topologyRevision: 2,
      targetIdentityRevision: 1,
      operation: 'inspect',
      parameters: { a: 1, b: 3, nested: { x: 'ok', y: true } },
    });

    expect(d1).toBe(d2);
    expect(d1).not.toBe(d3);
  });

  it('stores only token hashes, blocks AI decisions, rejects replay, and handles concurrent consumption atomically', async () => {
    const { database, approvals, lab, target } = await setup();
    const digest = computeExecutionRequestDigest({
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: 'inspect',
      parameters: { port: 80 },
    });

    const { record, token } = approvals.requestApproval({
      jobId: 'job-1',
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: 'inspect',
      requestDigest: digest,
      summary: makeSummary(lab.name, target.name),
    });

    // Verify plaintext token is NEVER stored in SQLite
    const rawRow = database
      .getConnection()
      .prepare('SELECT token_hash FROM execution_approvals WHERE id = ?')
      .get(record.id) as { token_hash: string };
    expect(rawRow.token_hash).not.toBe(token);
    expect(rawRow.token_hash).toHaveLength(64);

    // AI components are strictly prohibited from granting approvals
    expect(() =>
      approvals.decideApproval({ approvalId: record.id, decision: 'grant' }, 'ai-assistant'),
    ).toThrow(ApprovalError);

    // User grants approval
    const granted = approvals.decideApproval(
      { approvalId: record.id, decision: 'grant' },
      'local-user',
    );
    expect(granted.status).toBe('granted');

    // Concurrent consumption attempts: exactly ONE succeeds
    const ctx = {
      approvalId: record.id,
      rawToken: token,
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: 'inspect' as const,
      requestDigest: digest,
    };

    const outcomes = await Promise.allSettled([
      Promise.resolve().then(() => approvals.consumeAtomically(ctx)),
      Promise.resolve().then(() => approvals.consumeAtomically(ctx)),
      Promise.resolve().then(() => approvals.consumeAtomically(ctx)),
    ]);

    const succeeded = outcomes.filter((o) => o.status === 'fulfilled');
    const failed = outcomes.filter((o) => o.status === 'rejected');
    expect(succeeded).toHaveLength(1);
    expect(failed).toHaveLength(2);

    // Subsequent replay must fail
    expect(() => approvals.consumeAtomically(ctx)).toThrow(/already been consumed/i);
  });

  it('rejects expired, revoked, mismatched, and topology-invalidated approvals', async () => {
    let now = new Date('2026-07-01T00:00:00.000Z');
    const { approvals, identity, lab, target } = await setup(() => now);

    const makeDigest = (labRev: number, tgtRev: number, params: Record<string, unknown> = {}) =>
      computeExecutionRequestDigest({
        labId: lab.id,
        targetId: target.id,
        topologyRevision: labRev,
        targetIdentityRevision: tgtRev,
        operation: 'inspect',
        parameters: params,
      });

    // 1. Expired approval
    const expDigest = makeDigest(lab.topologyRevision, target.identityRevision);
    const expReq = approvals.requestApproval({
      jobId: 'job-exp',
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: 'inspect',
      requestDigest: expDigest,
      summary: makeSummary(lab.name, target.name),
      ttlMs: 5_000,
    });
    approvals.decideApproval({ approvalId: expReq.record.id, decision: 'grant' }, 'local-user');
    now = new Date('2026-07-01T00:00:10.000Z');
    expect(() =>
      approvals.consumeAtomically({
        approvalId: expReq.record.id,
        rawToken: expReq.token,
        labId: lab.id,
        targetId: target.id,
        topologyRevision: lab.topologyRevision,
        targetIdentityRevision: target.identityRevision,
        operation: 'inspect',
        requestDigest: expDigest,
      }),
    ).toThrow(/expired/i);

    // 2. Revoked approval
    now = new Date('2026-07-01T00:01:00.000Z');
    const revReq = approvals.requestApproval({
      jobId: 'job-rev',
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: 'inspect',
      requestDigest: expDigest,
      summary: makeSummary(lab.name, target.name),
    });
    approvals.decideApproval({ approvalId: revReq.record.id, decision: 'grant' }, 'local-user');
    approvals.revokeApproval(revReq.record.id, 'User cancelled.');
    expect(() =>
      approvals.consumeAtomically({
        approvalId: revReq.record.id,
        rawToken: revReq.token,
        labId: lab.id,
        targetId: target.id,
        topologyRevision: lab.topologyRevision,
        targetIdentityRevision: target.identityRevision,
        operation: 'inspect',
        requestDigest: expDigest,
      }),
    ).toThrow(/revoked/i);

    // 3. Topology/target mutation automatically revokes pending & granted approvals
    const topoReq = approvals.requestApproval({
      jobId: 'job-topo',
      labId: lab.id,
      targetId: target.id,
      topologyRevision: lab.topologyRevision,
      targetIdentityRevision: target.identityRevision,
      operation: 'inspect',
      requestDigest: expDigest,
      summary: makeSummary(lab.name, target.name),
    });
    approvals.decideApproval({ approvalId: topoReq.record.id, decision: 'grant' }, 'local-user');
    identity.updateTarget(target.id, { allowedPorts: [80, 8080] }, 'Target port list modified.');
    expect(approvals.getApproval(topoReq.record.id)?.status).toBe('revoked');

    // 4. Parameter digest mismatch rejected
    const curLab = identity.getLab(lab.id)!;
    const curTarget = identity.getTarget(target.id)!;
    const origDigest = makeDigest(curLab.topologyRevision, curTarget.identityRevision, { depth: 1 });
    const modDigest = makeDigest(curLab.topologyRevision, curTarget.identityRevision, { depth: 9 });
    const paramReq = approvals.requestApproval({
      jobId: 'job-param',
      labId: curLab.id,
      targetId: curTarget.id,
      topologyRevision: curLab.topologyRevision,
      targetIdentityRevision: curTarget.identityRevision,
      operation: 'inspect',
      requestDigest: origDigest,
      summary: makeSummary(curLab.name, curTarget.name),
    });
    approvals.decideApproval({ approvalId: paramReq.record.id, decision: 'grant' }, 'local-user');
    expect(() =>
      approvals.consumeAtomically({
        approvalId: paramReq.record.id,
        rawToken: paramReq.token,
        labId: curLab.id,
        targetId: curTarget.id,
        topologyRevision: curLab.topologyRevision,
        targetIdentityRevision: curTarget.identityRevision,
        operation: 'inspect',
        requestDigest: modDigest,
      }),
    ).toThrow(/mismatch|does not match/i);
  });

  it('enforces legal execution job state transitions and rejects terminal reversals', () => {
    expect(canTransitionJob('proposed', 'awaiting_approval')).toBe(true);
    expect(canTransitionJob('awaiting_approval', 'authorised')).toBe(true);
    expect(canTransitionJob('authorised', 'queued')).toBe(true);
    expect(canTransitionJob('queued', 'running')).toBe(true);
    expect(canTransitionJob('running', 'cleanup_required')).toBe(true);
    expect(canTransitionJob('cleanup_required', 'failed')).toBe(true);

    expect(() => assertValidJobTransition('rejected', 'running')).toThrow(IllegalJobTransitionError);
    expect(() => assertValidJobTransition('completed', 'running')).toThrow(IllegalJobTransitionError);
    expect(() => assertValidJobTransition('cancelled', 'authorised')).toThrow(
      IllegalJobTransitionError,
    );
    expect(() => assertValidJobTransition('proposed', 'running')).toThrow(IllegalJobTransitionError);
    expect(() => assertValidJobTransition('awaiting_approval', 'completed')).toThrow(
      IllegalJobTransitionError,
    );
  });
});
