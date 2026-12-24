import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { DEFAULT_RESOURCE_POLICY } from '@shared/contracts/execution';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { RangePolicyError, buildOwnershipLabels } from '@electron/range/policy';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerError, RangeManagerService } from '@electron/range/range-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 3 Cyber Range security invariants', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setup() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'sec-range.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'sec-range.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
      logger,
    });
    openDbs.push(database);
    await database.initialize();

    const audit = new SecurityAuditService(database, logger);
    const identity = new IdentityService(database, audit);
    const scopePolicy = new ScopePolicyService(database, identity, audit);
    const approvals = new ApprovalService(database, identity, audit);
    const supervisor = new JobSupervisor({ maxConcurrentJobs: 2 });
    const provider = new MockLabProvider();
    provider.localImages.set('alpine:3.20.3', {
      reference: 'alpine:3.20.3',
      presentLocally: true,
      digest: 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      sizeBytes: 8_000_000,
    });

    const adapter = new RangeLifecycleExecutionAdapter(provider);
    const broker = new ExecutionBroker({
      database,
      identity,
      scopePolicy,
      approvals,
      supervisor,
      audit,
      adapter,
      logger,
    });
    const range = new RangeManagerService({
      database,
      identity,
      scopePolicy,
      broker,
      audit,
      provider,
      adapter,
      logger,
    });

    return { database, identity, broker, provider, adapter, range };
  }

  it('prevents cross-lab subnet collisions between separate isolated labs', async () => {
    const { range } = await setup();

    range.createLab({
      name: 'Lab Alpha',
      subnetCidr: '10.70.0.0/24',
      targets: [
        { name: 'alpha-1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.70.0.10' },
      ],
    });

    expect(() =>
      range.createLab({
        name: 'Lab Beta',
        subnetCidr: '10.70.0.0/24',
        targets: [
          { name: 'beta-1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.70.0.10' },
        ],
      }),
    ).toThrow(RangePolicyError);
  });

  it('invalidates pending lifecycle approval tokens when lab configuration revision advances', async () => {
    const { range, provider } = await setup();
    const lab = range.createLab({
      name: 'Revision Guard Lab',
      subnetCidr: '10.71.0.0/24',
      targets: [
        { name: 'rev-1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.71.0.10' },
      ],
    });

    const ticket = await range.requestLabAction(lab.id, 'provision');
    range.bumpConfigRevision(lab.id, 'Modified network policy');

    await expect(
      range.confirmAndExecuteLabAction({
        jobId: ticket.jobId,
        approvalId: ticket.approvalId,
        decision: 'grant',
      }),
    ).rejects.toThrow(RangeManagerError);
    expect(provider.networks.size).toBe(0);
    expect(provider.containers.size).toBe(0);
  });

  it('fails closed on non-lifecycle operations even when Docker provider is fully available', async () => {
    const { adapter, identity, range } = await setup();
    const lab = range.createLab({
      name: 'Scope Fence Lab',
      subnetCidr: '10.72.0.0/24',
      targets: [
        { name: 'tgt-1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.72.0.10' },
      ],
    });
    const fullLab = identity.getLab(lab.id)!;
    const fullTarget = identity.listTargetsForLab(lab.id)[0]!;

    const result = await adapter.execute({
      jobId: 'job_scan_attempt',
      lab: fullLab,
      target: fullTarget,
      operation: 'network-discovery',
      parameters: {},
      resourcePolicy: DEFAULT_RESOURCE_POLICY,
      signal: new AbortController().signal,
      onOutput: () => {},
    });

    expect(result.success).toBe(false);
    expect(result.executionTruth).toBe('not-executed');
    expect(result.failureReason).toMatch(/deferred to Phase 5/i);
  });

  it('blocks orphan deletion if live ownership labels fail verification before remove', async () => {
    const { range, provider } = await setup();
    const orphanId = 'ctr_tampered_orphan';
    provider.containers.set(orphanId, {
      providerResourceId: orphanId,
      resourceType: 'container',
      name: 'kyji-tgt-tampered',
      state: 'exited',
      labels: buildOwnershipLabels({
        labId: 'lab_gone',
        resourceType: 'container',
        configRevision: 1,
        createdAt: '2026-01-01T00:00:00.000Z',
      }),
    });

    const report = await range.reconcile();
    const issue = report.issues.find((i) => i.resourceId === orphanId);
    expect(issue).toBeDefined();

    // Tamper live ownership label after reconciliation discovered it
    provider.containers.set(orphanId, {
      ...provider.containers.get(orphanId)!,
      labels: { 'com.other.owner': 'external' },
    });

    await expect(range.removeOrphanResource(issue!.id)).rejects.toMatchObject({
      code: 'OWNERSHIP_UNVERIFIED',
    });
    expect(provider.containers.has(orphanId)).toBe(true);
  });

  it('rejects provisioning when required isolation capability is unsupported', async () => {
    const { range, provider } = await setup();
    provider.capabilities.internalIsolatedNetworks = 'unsupported';

    const lab = range.createLab({
      name: 'Weak Provider Lab',
      subnetCidr: '10.73.0.0/24',
      targets: [
        { name: 'w-1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.73.0.10' },
      ],
    });

    await expect(range.requestLabAction(lab.id, 'provision')).rejects.toMatchObject({
      code: 'ISOLATION_VERIFICATION_FAILED',
    });
    expect(provider.networks.size).toBe(0);
    expect(provider.containers.size).toBe(0);
  });

  it('never leaks raw approval tokens into SQLite jobs or audit tables', async () => {
    const { database, range } = await setup();
    const lab = range.createLab({
      name: 'Token Secrecy Lab',
      subnetCidr: '10.74.0.0/24',
      targets: [
        { name: 'sec-1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.74.0.10' },
      ],
    });

    const ticket = await range.requestLabAction(lab.id, 'provision');
    const serializedTicket = JSON.stringify(ticket);
    expect(serializedTicket).not.toMatch(/approvalToken|rawToken/i);

    const db = database.getConnection();
    const approvalsRows = JSON.stringify(db.prepare('SELECT * FROM execution_approvals').all());
    expect(approvalsRows).toContain('token_hash');
    expect(approvalsRows).not.toContain('approvalToken');
  });
});
