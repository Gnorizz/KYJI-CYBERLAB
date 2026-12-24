import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { KYJI_OWNERSHIP_LABELS } from '@shared/contracts/range';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { ToolCapabilityService } from '@electron/operations/capability.service';
import { LabSessionService, LabSessionError } from '@electron/operations/lab-session.service';
import { OperationsManagerError, OperationsManagerService } from '@electron/operations/operations-manager.service';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { ToolRegistry } from '@electron/operations/tool-registry';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 5 operational security invariants', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setupSecHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'sec5.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'sec5.sqlite'),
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
    provider.localImages.set('alpine:3.20', {
      reference: 'alpine:3.20',
      presentLocally: true,
      digest: 'sha256:sec123',
      sizeBytes: 7_500_000,
    });

    const rangeAdapter = new RangeLifecycleExecutionAdapter(provider);
    const platformAdapter = new PlatformExecutionAdapter(rangeAdapter);
    const broker = new ExecutionBroker({
      database,
      identity,
      scopePolicy,
      approvals,
      supervisor,
      audit,
      adapter: platformAdapter,
      logger,
    });
    const range = new RangeManagerService({
      database,
      identity,
      scopePolicy,
      broker,
      audit,
      provider,
      adapter: rangeAdapter,
      logger,
    });
    const toolRegistry = new ToolRegistry();
    const capabilities = new ToolCapabilityService({
      registry: toolRegistry,
      provider,
      identity,
      scopePolicy,
      database,
    });
    const operations = new OperationsManagerService({
      database,
      identity,
      scopePolicy,
      broker,
      audit,
      provider,
      registry: toolRegistry,
      capabilities,
      adapter: platformAdapter,
    });
    const sessions = new LabSessionService({
      database,
      identity,
      scopePolicy,
      broker,
      provider,
      audit,
      adapter: platformAdapter,
    });

    const lab = range.createLab({
      name: 'Sec Ops Lab',
      subnetCidr: '10.80.0.0/24',
      targets: [
        {
          name: 'node-a',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '10.80.0.10',
          allowedPorts: [80],
        },
      ],
    });
    const targetId = lab.targets[0]!.id;

    const pTicket = await range.requestLabAction(lab.id, 'provision');
    await range.confirmAndExecuteLabAction({ jobId: pTicket.jobId, approvalId: pTicket.approvalId, decision: 'grant' });
    const sTicket = await range.requestLabAction(lab.id, 'start');
    await range.confirmAndExecuteLabAction({ jobId: sTicket.jobId, approvalId: sTicket.approvalId, decision: 'grant' });

    return { database, identity, scopePolicy, provider, range, capabilities, operations, sessions, labId: lab.id, targetId };
  }

  function grantOpsScope(scopePolicy: ScopePolicyService, labId: string, targetId: string, ports = [80]) {
    scopePolicy.setLabScope({
      labId,
      allowedTargetIds: [targetId],
      allowedOperations: ['lab-lifecycle', 'network-discovery', 'enumeration', 'web-assessment', 'inspect', 'health-check'],
      allowedCidrs: ['10.80.0.0/24'],
      allowedPorts: ports,
    });
  }

  it('blocks operational tools under default-deny scope and out-of-scope ports', async () => {
    const h = await setupSecHarness();

    // Default lab scope only allows lab-lifecycle
    const cap = await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });
    expect(cap.availability).toBe('policy-blocked');

    await expect(
      h.operations.requestOperation({
        labId: h.labId,
        targetId: h.targetId,
        toolId: 'http-inspection',
        params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
      }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    grantOpsScope(h.scopePolicy, h.labId, h.targetId, [80]);

    // Out-of-scope port 22 must be rejected
    await expect(
      h.operations.requestOperation({
        labId: h.labId,
        targetId: h.targetId,
        toolId: 'service-enumeration',
        params: { ports: [80, 22], connectTimeoutMs: 1000, grabBanner: false },
      }),
    ).rejects.toMatchObject({ code: 'SCOPE_VIOLATION' });
  });

  it('rejects cross-lab target references, reused approvals, and stale topology revisions', async () => {
    const h = await setupSecHarness();
    grantOpsScope(h.scopePolicy, h.labId, h.targetId, [80]);

    const otherLab = h.range.createLab({
      name: 'Other Lab',
      subnetCidr: '10.81.0.0/24',
      targets: [
        {
          name: 'node-b',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '10.81.0.10',
          allowedPorts: [80],
        },
      ],
    });
    await expect(
      h.operations.requestOperation({
        labId: h.labId,
        targetId: otherLab.targets[0]!.id,
        toolId: 'http-inspection',
        params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
      }),
    ).rejects.toMatchObject({ code: 'TARGET_NOT_FOUND' });

    // Execute once then attempt replay of the consumed approval
    const ticket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    await h.operations.confirmOperation({
      runId: ticket.runId,
      jobId: ticket.jobId,
      approvalId: ticket.approvalId,
      decision: 'grant',
    });
    await expect(
      h.operations.confirmOperation({
        runId: ticket.runId,
        jobId: ticket.jobId,
        approvalId: ticket.approvalId,
        decision: 'grant',
      }),
    ).rejects.toMatchObject({ code: 'APPROVAL_EXPIRED' });

    // Stale topology revision blocks execution
    const staleTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    h.database.getConnection().prepare('UPDATE labs SET topology_revision = topology_revision + 1 WHERE id = ?').run(h.labId);
    await expect(
      h.operations.confirmOperation({
        runId: staleTicket.runId,
        jobId: staleTicket.jobId,
        approvalId: staleTicket.approvalId,
        decision: 'grant',
      }),
    ).rejects.toMatchObject({ code: 'APPROVAL_MISMATCH' });
    expect(h.operations.getOperation(staleTicket.runId).status).toBe('blocked');
  });

  it('reports honest unavailability for missing dependency, stopped target, stopped lab, unverified isolation, and unowned containers (zero host fallback)', async () => {
    const h = await setupSecHarness();
    grantOpsScope(h.scopePolicy, h.labId, h.targetId, [80]);

    // Capability check executes zero container probes and reports 'unknown' until observed
    const beforeCapCalls = h.provider.scopedExecCalls;
    const unknownCap = await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });
    expect(unknownCap.availability).toBe('unknown');
    expect(h.provider.scopedExecCalls).toBe(beforeCapCalls);

    // Missing executable dependency observed during explicit Broker-gated run is recorded honestly
    h.provider.scopedHandler = async () => ({
      ok: false,
      executionTruth: 'not-executed',
      exitCode: 127,
      stdout: '',
      stderr: 'curl: not found',
      truncated: false,
      timedOut: false,
      cancelled: false,
      missingExecutable: 'curl',
    });
    const missingReq = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    const missingRun = await h.operations.confirmOperation({
      runId: missingReq.runId,
      jobId: missingReq.jobId,
      approvalId: missingReq.approvalId,
      decision: 'grant',
    });
    expect(missingRun.status).toBe('unavailable');

    const depMissing = await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });
    expect(depMissing.availability).toBe('dependency-missing');
    expect(depMissing.missingDependency).toBe('curl');
    h.provider.scopedHandler = undefined;

    // Unverified ownership blocks runScopedOperation directly
    const tgt = h.identity.getTarget(h.targetId)!;
    const ctr = h.provider.containers.get(tgt.providerRef!)!;
    const origLabel = ctr.labels[KYJI_OWNERSHIP_LABELS.labId];
    ctr.labels[KYJI_OWNERSHIP_LABELS.labId] = 'other-lab';
    const spoofedCheck = await h.provider.runScopedOperation({
      labId: h.labId,
      targetId: h.targetId,
      providerResourceId: tgt.providerRef!,
      networkIdOrName: `net_kyji-${h.labId.slice(0, 8)}`,
      argv: ['whoami'],
    });
    expect(spoofedCheck.ok).toBe(false);
    expect(spoofedCheck.executionTruth).toBe('not-executed');
    ctr.labels[KYJI_OWNERSHIP_LABELS.labId] = origLabel!;

    // Stopped target container
    h.provider.containers.set(tgt.providerRef!, { ...ctr, state: 'exited' });
    const targetStopped = await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });
    expect(targetStopped.availability).toBe('target-stopped');
    h.provider.containers.set(tgt.providerRef!, { ...ctr, state: 'running' });

    // Unverified isolation (non-internal provider capability)
    h.provider.capabilities.internalIsolatedNetworks = 'unsupported';
    const isoFail = await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });
    expect(isoFail.availability).toBe('isolation-unverified');
    h.provider.capabilities.internalIsolatedNetworks = 'enforced';

    // Stopped lab
    const stopTicket = await h.range.requestLabAction(h.labId, 'stop');
    await h.range.confirmAndExecuteLabAction({ jobId: stopTicket.jobId, approvalId: stopTicket.approvalId, decision: 'grant' });
    const labStopped = await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });
    expect(labStopped.availability).toBe('lab-stopped');
  });

  it('enforces Broker-gated isolated sessions, concurrency limits, command allowlisting, and topology drift', async () => {
    const h = await setupSecHarness();

    // Denied under default-deny scope before granting 'inspect'
    await expect(
      h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    grantOpsScope(h.scopePolicy, h.labId, h.targetId, [80]);

    const t1 = await h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId });
    const r1 = await h.sessions.confirmSessionOpen({
      jobId: t1.jobId,
      approvalId: t1.approvalId,
      decision: 'grant',
    });
    const s1 = r1.session!;

    const t2 = await h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId });
    const r2 = await h.sessions.confirmSessionOpen({
      jobId: t2.jobId,
      approvalId: t2.approvalId,
      decision: 'grant',
    });
    const s2 = r2.session!;
    expect(s1.state).toBe('active');
    expect(s2.state).toBe('active');

    await expect(
      h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId }),
    ).rejects.toMatchObject({ code: 'SESSION_LIMIT_EXCEEDED' });

    const beforeExecs = h.provider.scopedExecCalls;
    const rejectedMeta = await h.sessions.requestSessionCommand({
      sessionId: s1.id,
      command: 'whoami; cat /etc/shadow',
    });
    expect(rejectedMeta.status).toBe('rejected');
    expect(rejectedMeta.event?.eventKind).toBe('rejected');

    const rejectedCmd = await h.sessions.requestSessionCommand({
      sessionId: s1.id,
      command: 'curl',
    });
    expect(rejectedCmd.status).toBe('rejected');
    expect(rejectedCmd.event?.eventKind).toBe('rejected');
    expect(h.provider.scopedExecCalls).toBe(beforeExecs);

    // Topology drift invalidates session immediately on next command request
    h.database.getConnection().prepare('UPDATE labs SET topology_revision = topology_revision + 1 WHERE id = ?').run(h.labId);
    await expect(
      h.sessions.requestSessionCommand({ sessionId: s1.id, command: 'whoami' }),
    ).rejects.toMatchObject({ code: 'SESSION_CLOSED' });

    // Closed sessions reject commands
    h.sessions.closeSession({ sessionId: s2.id, reason: 'done' });
    await expect(
      h.sessions.requestSessionCommand({ sessionId: s2.id, command: 'pwd' }),
    ).rejects.toBeInstanceOf(LabSessionError);
    void OperationsManagerError;
  });
});
