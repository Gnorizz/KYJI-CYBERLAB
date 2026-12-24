import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { buildOwnershipLabels } from '@electron/range/policy';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerError, RangeManagerService } from '@electron/range/range-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('RangeManagerService + ExecutionBroker integration (test-only MockLabProvider)', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setupRange() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'range.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'range.sqlite'),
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
      digest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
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

    return { database, identity, audit, broker, provider, range };
  }

  it('executes full approval-gated lifecycle: create -> provision -> start -> health -> stop -> restart -> remove', async () => {
    const { range, provider } = await setupRange();

    const lab = range.createLab({
      name: 'Lifecycle Lab',
      description: 'End-to-end mocked lifecycle test',
      subnetCidr: '10.41.0.0/24',
      targets: [
        {
          name: 'web-01',
          targetType: 'container',
          imageReference: 'alpine:3.20.3',
          ipAddress: '10.41.0.10',
          allowedPorts: [80],
        },
      ],
    });
    expect(lab.lifecycleState).toBe('draft');
    expect(lab.providerState).toBe('not-provisioned');
    expect(provider.networks.size).toBe(0);

    // Provision
    const pTicket = await range.requestLabAction(lab.id, 'provision');
    const pOutcome = await range.confirmAndExecuteLabAction({
      jobId: pTicket.jobId,
      approvalId: pTicket.approvalId,
      decision: 'grant',
    });
    expect(pOutcome.jobState).toBe('completed');
    expect(pOutcome.lab?.lifecycleState).toBe('ready');
    expect(provider.networks.size).toBe(1);
    expect(provider.containers.size).toBe(1);

    // Start
    const sTicket = await range.requestLabAction(lab.id, 'start');
    const sOutcome = await range.confirmAndExecuteLabAction({
      jobId: sTicket.jobId,
      approvalId: sTicket.approvalId,
      decision: 'grant',
    });
    expect(sOutcome.jobState).toBe('completed');
    expect(sOutcome.lab?.lifecycleState).toBe('running');
    expect(sOutcome.lab?.verificationStatus).toBe('verified');

    // Refresh health (real metrics from provider mock)
    const afterHealth = await range.refreshLabHealth(lab.id);
    expect(afterHealth.targets[0]?.health?.healthStatus).toBe('healthy');
    expect(afterHealth.targets[0]?.health?.cpuPercent).toBe(1.5);

    // Stop
    const stopTicket = await range.requestLabAction(lab.id, 'stop');
    const stopOutcome = await range.confirmAndExecuteLabAction({
      jobId: stopTicket.jobId,
      approvalId: stopTicket.approvalId,
      decision: 'grant',
    });
    expect(stopOutcome.jobState).toBe('completed');
    expect(stopOutcome.lab?.lifecycleState).toBe('stopped');

    // Restart
    const restartTicket = await range.requestLabAction(lab.id, 'restart');
    const restartOutcome = await range.confirmAndExecuteLabAction({
      jobId: restartTicket.jobId,
      approvalId: restartTicket.approvalId,
      decision: 'grant',
    });
    expect(restartOutcome.jobState).toBe('completed');
    expect(restartOutcome.lab?.lifecycleState).toBe('running');

    // Stop then remove
    const stop2 = await range.requestLabAction(lab.id, 'stop');
    await range.confirmAndExecuteLabAction({
      jobId: stop2.jobId,
      approvalId: stop2.approvalId,
      decision: 'grant',
    });
    const remTicket = await range.requestLabAction(lab.id, 'remove');
    const remOutcome = await range.confirmAndExecuteLabAction({
      jobId: remTicket.jobId,
      approvalId: remTicket.approvalId,
      decision: 'grant',
    });
    expect(remOutcome.jobState).toBe('completed');
    expect(remOutcome.lab?.lifecycleState).toBe('destroyed');
    expect(remOutcome.lab?.cleanupStatus).toBe('verified');
    expect(provider.networks.size).toBe(0);
    expect(provider.containers.size).toBe(0);
  });

  it('refuses provisioning when local image is missing (never auto-pulls)', async () => {
    const { range, provider } = await setupRange();
    const lab = range.createLab({
      name: 'Missing Image Lab',
      subnetCidr: '10.42.0.0/24',
      targets: [
        {
          name: 'missing-01',
          targetType: 'container',
          imageReference: 'alpine:3.19.0',
          ipAddress: '10.42.0.10',
        },
      ],
    });

    const ticket = await range.requestLabAction(lab.id, 'provision');
    const outcome = await range.confirmAndExecuteLabAction({
      jobId: ticket.jobId,
      approvalId: ticket.approvalId,
      decision: 'grant',
    });
    expect(outcome.jobState).not.toBe('completed');
    expect(outcome.message).toMatch(/automatic pulls are disabled/i);
    expect(provider.networks.size).toBe(0);
    expect(provider.containers.size).toBe(0);
  });

  it('rolls back partial provisioning cleanly and surfaces cleanup_failed when rollback fails', async () => {
    const { range, provider } = await setupRange();
    const lab = range.createLab({
      name: 'Partial Fail Lab',
      subnetCidr: '10.43.0.0/24',
      targets: [
        { name: 't1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.43.0.10' },
        { name: 't2', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.43.0.11' },
      ],
    });

    provider.failOn = {
      createTarget: new Error('Simulated container create error'),
      createTargetCallNumber: 2,
      removeNetwork: new Error('Network still busy'),
    };

    const ticket = await range.requestLabAction(lab.id, 'provision');
    const outcome = await range.confirmAndExecuteLabAction({
      jobId: ticket.jobId,
      approvalId: ticket.approvalId,
      decision: 'grant',
    });

    expect(outcome.jobState).toBe('cleanup_required');
    expect(outcome.lab?.lifecycleState).toBe('error');
    expect(outcome.lab?.cleanupStatus).toBe('failed');
    expect(provider.removeTargetCalls).toBe(1);
    expect(provider.removeNetworkCalls).toBe(1);
  });

  it('detects interrupted labs and orphaned managed resources without auto-deleting them', async () => {
    const { range, provider, identity } = await setupRange();
    const lab = range.createLab({
      name: 'Interrupted Lab',
      subnetCidr: '10.44.0.0/24',
      targets: [
        { name: 't1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.44.0.10' },
      ],
    });

    // Simulate crash mid-provisioning
    identity.updateLabState(lab.id, 'provisioning', 'Simulated crash');

    // Inject an unrelated non-KYJI container (must never be touched or listed)
    provider.containers.set('ctr_foreign', {
      providerResourceId: 'ctr_foreign',
      resourceType: 'container',
      name: 'user-postgres',
      state: 'running',
      labels: { 'com.user.project': 'personal' },
    });

    // Inject a positively verified KYJI-owned orphaned container
    const orphanLabels = buildOwnershipLabels({
      labId: 'lab_old_gone',
      targetId: 'tgt_old',
      resourceType: 'container',
      configRevision: 1,
      createdAt: '2026-01-01T00:00:00.000Z',
    });
    provider.containers.set('ctr_orphan', {
      providerResourceId: 'ctr_orphan',
      resourceType: 'container',
      name: 'kyji-tgt-old',
      state: 'exited',
      labels: orphanLabels,
    });

    const report = await range.reconcile();
    expect(report.issues.some((i) => i.kind === 'interrupted-operation' && i.labId === lab.id)).toBe(true);
    const orphanIssue = report.issues.find(
      (i) => i.kind === 'orphan-managed-resource' && i.resourceId === 'ctr_orphan',
    );
    expect(orphanIssue).toBeDefined();
    expect(orphanIssue?.ownershipVerified).toBe(true);
    // Reconciliation NEVER auto-deletes
    expect(provider.containers.has('ctr_orphan')).toBe(true);
    expect(provider.containers.has('ctr_foreign')).toBe(true);

    // Explicit verified orphan cleanup removes ONLY the orphan
    const afterCleanup = await range.removeOrphanResource(orphanIssue!.id);
    expect(provider.containers.has('ctr_orphan')).toBe(false);
    expect(provider.containers.has('ctr_foreign')).toBe(true);
    expect(afterCleanup.issues.some((i) => i.resourceId === 'ctr_orphan')).toBe(false);
  });

  it('refuses deleting non-orphan or unverified issues and fails gracefully when provider is unavailable', async () => {
    const { range, provider } = await setupRange();
    const lab = range.createLab({
      name: 'Unavailable Lab',
      subnetCidr: '10.45.0.0/24',
      targets: [
        { name: 't1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.45.0.10' },
      ],
    });

    provider.availability = 'unavailable';
    provider.daemonRunning = false;
    provider.message = 'Docker CLI not installed.';

    await expect(range.requestLabAction(lab.id, 'provision')).rejects.toMatchObject({
      code: 'PROVIDER_UNAVAILABLE',
    });
    expect(provider.containers.size).toBe(0);

    await expect(range.removeOrphanResource('iss_missing')).rejects.toThrow(RangeManagerError);
  });
});
