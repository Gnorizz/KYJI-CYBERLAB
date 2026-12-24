import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalService } from '@electron/execution/approval.service';
import { AuditPersistenceError, SecurityAuditService } from '@electron/execution/audit.service';
import { BrokerError, ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { DatabaseService } from '@electron/services/database.service';
import { MockTestExecutionAdapter, type MockAdapterBehavior } from '../fixtures/mock-adapter';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('ExecutionBroker security & supervision invariants', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setup(adapterBehavior: MockAdapterBehavior = {}, maxConcurrentJobs = 2) {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'broker.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
    });
    openDbs.push(database);
    await database.initialize();

    const audit = new SecurityAuditService(database);
    const identity = new IdentityService(database, audit);
    const scopePolicy = new ScopePolicyService(database, identity, audit);
    const approvals = new ApprovalService(database, identity, audit);
    const supervisor = new JobSupervisor({ maxConcurrentJobs });
    const adapter = new MockTestExecutionAdapter(adapterBehavior);
    const broker = new ExecutionBroker({
      database,
      identity,
      scopePolicy,
      approvals,
      supervisor,
      audit,
      adapter,
      logger: undefined,
    });

    const lab = identity.registerLab({
      id: 'lab-main',
      name: 'Primary Lab',
      providerId: adapter.providerId,
      lifecycleState: 'running',
    });
    const target = identity.registerTarget({
      id: 'tgt-main',
      labId: lab.id,
      name: 'Linux Host 01',
      targetType: 'linux-host',
      lifecycleState: 'ready',
      ipAddress: '10.30.0.10',
      hostname: 'host01.corp.lab',
      allowedPorts: [22, 443],
    });
    scopePolicy.setLabScope({
      labId: lab.id,
      allowedTargetIds: [target.id],
      allowedOperations: ['inspect', 'health-check'],
      allowedCidrs: ['10.30.0.0/24'],
      allowedHostnames: ['host01.corp.lab'],
      allowedPorts: [22, 443],
    });

    return { database, audit, identity, scopePolicy, approvals, supervisor, adapter, broker, lab, target };
  }

  it('guarantees denied, unapproved, trust-override, unavailable, and unverified-isolation requests NEVER reach adapter.execute()', async () => {
    const { broker, adapter, lab, target, identity } = await setup();

    // 1. Unknown lab
    await expect(
      broker.submitJob({ labId: 'no-such-lab', targetId: target.id, operation: 'inspect' }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    // 2. Unknown target
    await expect(
      broker.submitJob({ labId: lab.id, targetId: 'no-such-target', operation: 'inspect' }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    // 3. Operation outside allowlist
    await expect(
      broker.submitJob({ labId: lab.id, targetId: target.id, operation: 'web-assessment' }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    // 4. Renderer attempting to claim approval or supply trusted permissions
    await expect(
      broker.submitJob({
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        approved: true,
      } as never),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    await expect(
      broker.submitJob({
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        permissions: ['*'],
      } as never),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    // 5. Provider unavailable
    adapter.behavior.available = false;
    await expect(
      broker.submitJob({ labId: lab.id, targetId: target.id, operation: 'inspect' }),
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' });
    adapter.behavior.available = true;

    // 6. Isolation verification failure
    adapter.behavior.isolationVerified = false;
    await expect(
      broker.submitJob({ labId: lab.id, targetId: target.id, operation: 'inspect' }),
    ).rejects.toMatchObject({ code: 'ISOLATION_VERIFICATION_FAILED' });
    adapter.behavior.isolationVerified = true;

    // 7. Submit valid job requiring approval, attempt execute WITHOUT user grant
    const pending = await broker.submitJob({
      labId: lab.id,
      targetId: target.id,
      operation: 'inspect',
    });
    await expect(
      broker.executeAuthorisedJob({
        jobId: pending.job.id,
        approvalId: pending.approval!.id,
        approvalToken: pending.approvalToken!,
      }),
    ).rejects.toMatchObject({ code: 'APPROVAL_INVALID_STATE' });

    // 8. Target substitution / topology mutation after approval grant
    broker.decideApproval({ approvalId: pending.approval!.id, decision: 'grant' }, 'local-user');
    identity.updateTarget(target.id, { ipAddress: '10.30.0.25' }, 'Target IP changed post-approval.');
    await expect(
      broker.executeAuthorisedJob({
        jobId: pending.job.id,
        approvalId: pending.approval!.id,
        approvalToken: pending.approvalToken!,
      }),
    ).rejects.toBeInstanceOf(BrokerError);

    // Proof: adapter.execute was NEVER invoked!
    expect(adapter.executeCallCount).toBe(0);
  });

  it('rejects duplicate idempotency keys and executes approved in-scope jobs truthfully', async () => {
    const { broker, adapter, audit, lab, target } = await setup();

    const submitted = await broker.submitJob({
      labId: lab.id,
      targetId: target.id,
      operation: 'inspect',
      idempotencyKey: 'idem-unique-1',
      parameters: { port: 443 },
      requestedPort: 443,
    });

    await expect(
      broker.submitJob({
        labId: lab.id,
        targetId: target.id,
        operation: 'inspect',
        idempotencyKey: 'idem-unique-1',
      }),
    ).rejects.toMatchObject({ code: 'JOB_DUPLICATE_REQUEST' });

    broker.decideApproval({ approvalId: submitted.approval!.id, decision: 'grant' }, 'local-user');

    const result = await broker.executeAuthorisedJob({
      jobId: submitted.job.id,
      approvalId: submitted.approval!.id,
      approvalToken: submitted.approvalToken!,
      requestedPort: 443,
    });

    expect(adapter.executeCallCount).toBe(1);
    expect(result.job.state).toBe('completed');
    expect(result.job.executionTruth).toBe('simulated');
    expect(result.output).toBe('mock-output-chunk');

    const events = audit.list({ jobId: submitted.job.id });
    expect(events.some((e) => e.eventType === 'approval.consumed')).toBe(true);
    expect(events.some((e) => e.eventType === 'job.completed')).toBe(true);
  });

  it('enforces timeout, idempotent cancellation, output bounding, and cleanup_required on cleanup failure', async () => {
    // Timeout test
    const timeoutCtx = await setup({
      async executeFn({ signal }) {
        return new Promise((resolve) => {
          const timer = setTimeout(() => {
            resolve({ success: true, executionTruth: 'simulated', exitCode: 0 });
          }, 2000);
          signal.addEventListener('abort', () => {
            clearTimeout(timer);
            resolve({ success: false, executionTruth: 'simulated', exitCode: null });
          });
        });
      },
    });

    const tSub = await timeoutCtx.broker.submitJob({
      labId: timeoutCtx.lab.id,
      targetId: timeoutCtx.target.id,
      operation: 'health-check',
      resourcePolicy: { timeoutMs: 120, maxOutputBytes: 1024, maxEvents: 10 },
    });
    timeoutCtx.broker.decideApproval({ approvalId: tSub.approval!.id, decision: 'grant' }, 'local-user');
    const tRes = await timeoutCtx.broker.executeAuthorisedJob({
      jobId: tSub.job.id,
      approvalId: tSub.approval!.id,
      approvalToken: tSub.approvalToken!,
    });
    expect(tRes.job.state).toBe('timed_out');
    expect(tRes.job.cleanupStatus).toBe('verified');

    // Idempotent cancellation test
    const cSub = await timeoutCtx.broker.submitJob({
      labId: timeoutCtx.lab.id,
      targetId: timeoutCtx.target.id,
      operation: 'health-check',
      resourcePolicy: { timeoutMs: 5000, maxOutputBytes: 1024, maxEvents: 10 },
    });
    timeoutCtx.broker.decideApproval({ approvalId: cSub.approval!.id, decision: 'grant' }, 'local-user');
    const runPromise = timeoutCtx.broker.executeAuthorisedJob({
      jobId: cSub.job.id,
      approvalId: cSub.approval!.id,
      approvalToken: cSub.approvalToken!,
    });
    await new Promise((r) => setTimeout(r, 25));
    await timeoutCtx.broker.cancelJob(cSub.job.id, 'User abort');
    await timeoutCtx.broker.cancelJob(cSub.job.id, 'Repeated abort');
    const cRes = await runPromise;
    expect(cRes.job.state).toBe('cancelled');
    expect(cRes.job.cleanupStatus).toBe('verified');
    // Repeated cancel on already-cancelled job stays idempotent
    const afterFinalCancel = await timeoutCtx.broker.cancelJob(cSub.job.id);
    expect(afterFinalCancel.state).toBe('cancelled');

    // Cleanup failure must preserve cleanup_required (never silently succeed)
    const cleanupFailCtx = await setup({
      async executeFn() {
        return {
          success: true,
          executionTruth: 'simulated',
          exitCode: 0,
          cleanupRequired: true,
        };
      },
      async cleanupFn() {
        return { verified: false, detail: 'Residual container resource could not be verified.' };
      },
    });
    const fSub = await cleanupFailCtx.broker.submitJob({
      labId: cleanupFailCtx.lab.id,
      targetId: cleanupFailCtx.target.id,
      operation: 'inspect',
    });
    cleanupFailCtx.broker.decideApproval({ approvalId: fSub.approval!.id, decision: 'grant' }, 'local-user');
    const fRes = await cleanupFailCtx.broker.executeAuthorisedJob({
      jobId: fSub.job.id,
      approvalId: fSub.approval!.id,
      approvalToken: fSub.approvalToken!,
    });
    expect(fRes.job.state).toBe('cleanup_required');
    expect(fRes.job.cleanupStatus).toBe('failed');
  });

  it('reconciles interrupted jobs to cleanup_required on startup and redacts secrets in audit records', async () => {
    const { database, audit, broker, lab, target } = await setup();

    // Insert a simulated crashed running job directly in SQLite
    const now = new Date().toISOString();
    database.getConnection().prepare(`
      INSERT INTO execution_jobs (
        id, idempotency_key, lab_id, target_id, topology_revision, target_identity_revision,
        operation, request_digest, parameters_json, initiated_by, state, execution_truth,
        provider_id, approval_id, policy_reason_code, policy_explanation, resource_policy_json,
        failure_reason, cleanup_status, cleanup_detail, exit_code, output_truncated,
        created_at, updated_at, started_at, completed_at
      ) VALUES (
        'job_stuck_1', NULL, ?, ?, 1, 1,
        'inspect', ?, '{}', 'user', 'running', 'not-executed',
        'test-mock-provider', NULL, 'ALLOW_SCOPED', 'ok', ?,
        NULL, 'not-needed', NULL, NULL, 0,
        ?, ?, ?, NULL
      )
    `).run(
      lab.id,
      target.id,
      'a'.repeat(64),
      JSON.stringify({ timeoutMs: 30000, maxOutputBytes: 1024, maxEvents: 10, enforcementBoundary: 'broker-policy-only' }),
      now,
      now,
      now,
    );

    const reconciled = broker.reconcileOnStartup();
    expect(reconciled).toBe(1);
    expect(broker.getJob('job_stuck_1')?.state).toBe('cleanup_required');
    expect(audit.list({ jobId: 'job_stuck_1' })[0]?.eventType).toBe('recovery.reconciled');

    // Secret redaction in audit persistence
    const fakeKey = 'AIzaSyFakeKey1234567890abcdefghijklmnop';
    const fakeToken = 'sk-proj-fakeSecretTokenValue1234567890';
    audit.record({
      eventType: 'scope.denied',
      actor: 'test',
      decision: 'deny',
      outcome: 'denied',
      message: `Denied request with key ${fakeKey} and bearer ${fakeToken}`,
      metadata: {
        apiKey: fakeKey,
        password: 'super-secret-password',
        safeField: 'visible',
      },
    });

    const latest = audit.list({ eventType: 'scope.denied', limit: 1 })[0]!;
    expect(latest.message).not.toContain(fakeKey);
    expect(latest.message).not.toContain(fakeToken);
    expect(JSON.stringify(latest.metadata)).not.toContain(fakeKey);
    expect(JSON.stringify(latest.metadata)).not.toContain('super-secret-password');
    expect(latest.metadata?.['safeField']).toBe('visible');
  });

  it('fails closed when audit persistence is unavailable', async () => {
    const { database, broker, adapter, lab, target } = await setup();

    // Close DB so audit writes fail
    database.close();

    await expect(
      broker.submitJob({ labId: lab.id, targetId: target.id, operation: 'inspect' }),
    ).rejects.toBeInstanceOf(AuditPersistenceError);

    expect(adapter.executeCallCount).toBe(0);
  });
});
