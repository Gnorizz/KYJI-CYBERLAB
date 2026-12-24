import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { KYJI_APP_LABEL_VALUE, KYJI_OWNERSHIP_LABELS } from '@shared/contracts/range';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { ToolCapabilityService } from '@electron/operations/capability.service';
import { LabSessionError, LabSessionService } from '@electron/operations/lab-session.service';
import { OperationsManagerService } from '@electron/operations/operations-manager.service';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { ToolRegistry } from '@electron/operations/tool-registry';
import { DockerLabProvider } from '@electron/range/docker-provider';
import type { DockerExecFn, DockerRunResult } from '@electron/range/docker-runner';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 5.1 operational security remediation regression suite (25 scenarios)', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setupHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'rem51.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'rem51.sqlite'),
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
      digest: 'sha256:rem51',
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
    range.setLabInactiveListener((labId, reason) => {
      sessions.invalidateForLab(labId, reason);
    });

    const lab = range.createLab({
      name: 'Remediation Lab',
      subnetCidr: '10.70.0.0/24',
      targets: [
        {
          name: 'node-rem',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '10.70.0.10',
          allowedPorts: [53, 80, 443],
        },
      ],
    });
    const targetId = lab.targets[0]!.id;

    const pTicket = await range.requestLabAction(lab.id, 'provision');
    await range.confirmAndExecuteLabAction({
      jobId: pTicket.jobId,
      approvalId: pTicket.approvalId,
      decision: 'grant',
    });
    const sTicket = await range.requestLabAction(lab.id, 'start');
    await range.confirmAndExecuteLabAction({
      jobId: sTicket.jobId,
      approvalId: sTicket.approvalId,
      decision: 'grant',
    });

    return {
      database,
      identity,
      scopePolicy,
      broker,
      provider,
      range,
      capabilities,
      operations,
      sessions,
      labId: lab.id,
      targetId,
    };
  }

  function grantFullOpsScope(
    scopePolicy: ScopePolicyService,
    labId: string,
    targetId: string,
    options?: { expiresAt?: string | null; operations?: Array<'lab-lifecycle' | 'network-discovery' | 'enumeration' | 'web-assessment' | 'inspect' | 'health-check'> },
  ) {
    scopePolicy.setLabScope({
      labId,
      allowedTargetIds: [targetId],
      allowedOperations: options?.operations ?? [
        'lab-lifecycle',
        'network-discovery',
        'enumeration',
        'web-assessment',
        'inspect',
        'health-check',
      ],
      allowedCidrs: ['10.70.0.0/24'],
      allowedPorts: [53, 80, 443],
      expiresAt: options?.expiresAt ?? null,
    });
  }

  function createDockerProviderWithInspectMocks(options: {
    containerJson: string | null;
    networkJson: string | null;
  }): { provider: DockerLabProvider; scopedExecCount: () => number } {
    let execCount = 0;
    const execFn: DockerExecFn = async (operation): Promise<DockerRunResult> => {
      if (operation === 'scoped-exec') {
        execCount += 1;
        return { ok: true, stdout: 'should-never-execute\n', stderr: '', exitCode: 0 };
      }
      if (operation === 'inspect') {
        if (options.containerJson === null) {
          return { ok: false, stdout: '', stderr: 'No such object', exitCode: 1, failureKind: 'command-failed' };
        }
        return { ok: true, stdout: options.containerJson, stderr: '', exitCode: 0 };
      }
      if (operation === 'network-inspect') {
        if (options.networkJson === null) {
          return { ok: false, stdout: '', stderr: 'No such network', exitCode: 1, failureKind: 'command-failed' };
        }
        return { ok: true, stdout: options.networkJson, stderr: '', exitCode: 0 };
      }
      return { ok: false, stdout: '', stderr: 'unsupported', exitCode: 1 };
    };
    return {
      provider: new DockerLabProvider(execFn),
      scopedExecCount: () => execCount,
    };
  }

  function makeDockerInspectContainerJson(overrides?: {
    labId?: string;
    targetId?: string;
    managed?: string;
    state?: string;
    networkMode?: string | null;
    omitNetworkMode?: boolean;
    networks?: unknown;
  }): string {
    const labId = overrides?.labId ?? 'lab_1';
    const targetId = overrides?.targetId ?? 'tgt_1';
    const managed = overrides?.managed ?? 'true';
    const hostConfig = overrides?.omitNetworkMode
      ? {}
      : { NetworkMode: overrides?.networkMode === undefined ? 'net_kyji-lab_1' : overrides.networkMode };
    const networks =
      overrides?.networks !== undefined
        ? overrides.networks
        : { 'net_kyji-lab_1': { NetworkID: 'net_id_1' } };

    return JSON.stringify({
      Id: 'ctr_abc123',
      Name: '/kyji-node',
      State: { Status: overrides?.state ?? 'running', Health: { Status: 'healthy' } },
      Config: {
        Labels: {
          [KYJI_OWNERSHIP_LABELS.managed]: managed,
          [KYJI_OWNERSHIP_LABELS.app]: KYJI_APP_LABEL_VALUE,
          [KYJI_OWNERSHIP_LABELS.labId]: labId,
          [KYJI_OWNERSHIP_LABELS.targetId]: targetId,
          [KYJI_OWNERSHIP_LABELS.resourceType]: 'container',
        },
      },
      HostConfig: hostConfig,
      NetworkSettings: {
        Networks: networks,
      },
    });
  }

  function makeDockerInspectNetworkJson(overrides?: {
    id?: string;
    name?: string;
    internal?: boolean;
    managed?: string;
    labId?: string;
    omitOwnership?: boolean;
  }): string {
    return JSON.stringify({
      Id: overrides?.id ?? 'net_id_1',
      Name: overrides?.name ?? 'net_kyji-lab_1',
      Driver: 'bridge',
      Internal: overrides?.internal ?? true,
      Labels: overrides?.omitOwnership
        ? {}
        : {
            [KYJI_OWNERSHIP_LABELS.managed]: overrides?.managed ?? 'true',
            [KYJI_OWNERSHIP_LABELS.app]: KYJI_APP_LABEL_VALUE,
            [KYJI_OWNERSHIP_LABELS.labId]: overrides?.labId ?? 'lab_1',
            [KYJI_OWNERSHIP_LABELS.resourceType]: 'network',
          },
      IPAM: { Config: [{ Subnet: '10.70.0.0/24' }] },
    });
  }

  /* ---------------------------------------------------------------------- */
  /*  Finding A: Network Discovery CIDR Scope & Containment (Cases 1–3)     */
  /* ---------------------------------------------------------------------- */

  it('01. rejects network-discovery with subnetCidr outside lab subnet and outside scope with zero execs', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    const before = h.provider.scopedExecCalls;

    await expect(
      h.operations.requestOperation({
        labId: h.labId,
        targetId: h.targetId,
        toolId: 'network-discovery',
        params: { subnetCidr: '192.168.1.0/24', maxHosts: 4, probeTimeoutMs: 1000 },
      }),
    ).rejects.toMatchObject({ code: 'SCOPE_VIOLATION' });
    expect(h.provider.scopedExecCalls).toBe(before);
  });

  it('02. rejects network-discovery with broader CIDR overlapping lab subnet (10.70.0.0/23 or 10.0.0.0/8)', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    const before = h.provider.scopedExecCalls;

    await expect(
      h.operations.requestOperation({
        labId: h.labId,
        targetId: h.targetId,
        toolId: 'network-discovery',
        params: { subnetCidr: '10.70.0.0/23', maxHosts: 4, probeTimeoutMs: 1000 },
      }),
    ).rejects.toMatchObject({ code: 'SCOPE_VIOLATION' });

    await expect(
      h.operations.requestOperation({
        labId: h.labId,
        targetId: h.targetId,
        toolId: 'network-discovery',
        params: { subnetCidr: '10.0.0.0/8', maxHosts: 4, probeTimeoutMs: 1000 },
      }),
    ).rejects.toMatchObject({ code: 'SCOPE_VIOLATION' });
    expect(h.provider.scopedExecCalls).toBe(before);
  });

  it('03. rejects network-discovery with public, wildcard, or mixed public/private CIDR (172.0.0.0/8, 0.0.0.0/0, 8.8.8.0/24)', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    const before = h.provider.scopedExecCalls;

    for (const badCidr of ['172.0.0.0/8', '0.0.0.0/0', '8.8.8.0/24']) {
      await expect(
        h.operations.requestOperation({
          labId: h.labId,
          targetId: h.targetId,
          toolId: 'network-discovery',
          params: { subnetCidr: badCidr, maxHosts: 4, probeTimeoutMs: 1000 },
        }),
      ).rejects.toMatchObject({ code: 'SCOPE_VIOLATION' });
    }
    expect(h.provider.scopedExecCalls).toBe(before);
  });

  /* ---------------------------------------------------------------------- */
  /*  Finding B: Eliminate Unbrokered Session & Capability Bypasses (4–12)  */
  /* ---------------------------------------------------------------------- */

  it('04. denies LabSessionService open and command without Broker approval and active inspect scope', async () => {
    const h = await setupHarness();
    const before = h.provider.scopedExecCalls;

    // Default-deny policy blocks session open before any container call
    await expect(
      h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    // Forged confirmSessionOpen cannot succeed without a valid ticket
    await expect(
      h.sessions.confirmSessionOpen({
        jobId: 'job_forged',
        approvalId: 'apr_forged',
        decision: 'grant',
      }),
    ).rejects.toBeInstanceOf(LabSessionError);

    expect(h.provider.scopedExecCalls).toBe(before);
  });

  it('05. denies session open when inspect is omitted from scope.allowedOperations', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId, {
      operations: ['lab-lifecycle', 'network-discovery', 'web-assessment'],
    });
    const before = h.provider.scopedExecCalls;

    await expect(
      h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });
    expect(h.provider.scopedExecCalls).toBe(before);
  });

  it('06. rejects session command and invalidates session when scope is revoked between open and command', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);

    const openTicket = await h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId });
    const openRes = await h.sessions.confirmSessionOpen({
      jobId: openTicket.jobId,
      approvalId: openTicket.approvalId,
      decision: 'grant',
    });
    const sessionId = openRes.session!.id;

    h.scopePolicy.revokeLabScope(h.labId, 'Revoked mid-session');
    const before = h.provider.scopedExecCalls;

    await expect(
      h.sessions.requestSessionCommand({ sessionId, command: 'whoami' }),
    ).rejects.toMatchObject({ code: 'SESSION_CLOSED' });

    expect(h.provider.scopedExecCalls).toBe(before);
    const closedRow = h.sessions
      .listSessions({ labId: h.labId, includeClosed: true })
      .find((s) => s.id === sessionId);
    expect(closedRow?.state).toBe('invalidated');
  });

  it('07. rejects session command and invalidates session when scope has expired', async () => {
    const h = await setupHarness();
    const soon = new Date(Date.now() + 60_000).toISOString();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId, { expiresAt: soon });

    const openTicket = await h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId });
    const openRes = await h.sessions.confirmSessionOpen({
      jobId: openTicket.jobId,
      approvalId: openTicket.approvalId,
      decision: 'grant',
    });
    const sessionId = openRes.session!.id;

    // Expire scope directly in SQLite
    const expiredAt = new Date(Date.now() - 10_000).toISOString();
    h.database
      .getConnection()
      .prepare('UPDATE lab_scopes SET expires_at = ? WHERE lab_id = ?')
      .run(expiredAt, h.labId);

    const before = h.provider.scopedExecCalls;
    await expect(
      h.sessions.requestSessionCommand({ sessionId, command: 'whoami' }),
    ).rejects.toMatchObject({ code: 'POLICY_DENIED' });

    expect(h.provider.scopedExecCalls).toBe(before);
    const closedRow = h.sessions
      .listSessions({ labId: h.labId, includeClosed: true })
      .find((s) => s.id === sessionId);
    expect(closedRow?.state).toBe('invalidated');
  });

  it('08. invalidates and rejects session commands on topology revision or target identity drift', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);

    const openTicket = await h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId });
    const openRes = await h.sessions.confirmSessionOpen({
      jobId: openTicket.jobId,
      approvalId: openTicket.approvalId,
      decision: 'grant',
    });
    const sessionId = openRes.session!.id;

    // Request command BEFORE target identity drift, then bump target identity_revision
    const cmdReq = await h.sessions.requestSessionCommand({ sessionId, command: 'whoami' });
    expect(cmdReq.status).toBe('awaiting_approval');

    h.database
      .getConnection()
      .prepare('UPDATE targets SET identity_revision = identity_revision + 1 WHERE id = ?')
      .run(h.targetId);

    const before = h.provider.scopedExecCalls;
    await expect(
      h.sessions.confirmSessionCommand({
        sessionId,
        jobId: cmdReq.ticket!.jobId,
        approvalId: cmdReq.ticket!.approvalId,
        decision: 'grant',
      }),
    ).rejects.toBeTruthy();

    expect(h.provider.scopedExecCalls).toBe(before);
  });

  it('09. rejects replayed or tampered session open and session command approval tickets', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);

    const openTicket = await h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId });
    await h.sessions.confirmSessionOpen({
      jobId: openTicket.jobId,
      approvalId: openTicket.approvalId,
      decision: 'grant',
    });

    // Replay same open approval
    await expect(
      h.sessions.confirmSessionOpen({
        jobId: openTicket.jobId,
        approvalId: openTicket.approvalId,
        decision: 'grant',
      }),
    ).rejects.toBeTruthy();

    const active = h.sessions.listSessions({ labId: h.labId })[0]!;
    const cmdReq = await h.sessions.requestSessionCommand({ sessionId: active.id, command: 'id' });
    const beforeTamper = h.provider.scopedExecCalls;

    // Tamper jobId / sessionId mismatch
    await expect(
      h.sessions.confirmSessionCommand({
        sessionId: 'ses_wrong_session',
        jobId: cmdReq.ticket!.jobId,
        approvalId: cmdReq.ticket!.approvalId,
        decision: 'grant',
      }),
    ).rejects.toBeTruthy();
    expect(h.provider.scopedExecCalls).toBe(beforeTamper);

    // Valid consume once, then replay must fail with zero execs
    const execOk = await h.sessions.confirmSessionCommand({
      sessionId: active.id,
      jobId: cmdReq.ticket!.jobId,
      approvalId: cmdReq.ticket!.approvalId,
      decision: 'grant',
    });
    expect(execOk.decision).toBe('granted');
    const afterFirstExec = h.provider.scopedExecCalls;

    await expect(
      h.sessions.confirmSessionCommand({
        sessionId: active.id,
        jobId: cmdReq.ticket!.jobId,
        approvalId: cmdReq.ticket!.approvalId,
        decision: 'grant',
      }),
    ).rejects.toBeTruthy();
    expect(h.provider.scopedExecCalls).toBe(afterFirstExec);
  });

  it('10. ToolCapabilityService.checkAll and checkTool execute zero hidden container probes', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    const before = h.provider.scopedExecCalls;

    await h.capabilities.checkAll({ labId: h.labId, targetId: h.targetId });
    await h.capabilities.checkTool('network-discovery', { labId: h.labId, targetId: h.targetId });
    await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });

    expect(h.provider.scopedExecCalls).toBe(before);
  });

  it('11. Capability check reports unknown before container runtime binaries are observed at active revisions', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);

    const reports = await h.capabilities.checkAll({ labId: h.labId, targetId: h.targetId });
    expect(reports.length).toBe(5);
    for (const r of reports) {
      expect(r.availability).toBe('unknown');
      expect(r.availability).not.toBe('available');
    }
  });

  it('12. Missing real dependencies (ping, nc, curl, dig/nslookup) set run status unavailable and report dependency-missing honestly', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);

    // a) curl missing via missingExecutable
    h.provider.scopedHandler = async () => ({
      ok: false,
      executionTruth: 'not-executed',
      exitCode: 127,
      stdout: '',
      stderr: 'curl: executable file not found',
      truncated: false,
      timedOut: false,
      cancelled: false,
      missingExecutable: 'curl',
    });
    const httpTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    const httpRun = await h.operations.confirmOperation({
      runId: httpTicket.runId,
      jobId: httpTicket.jobId,
      approvalId: httpTicket.approvalId,
      decision: 'grant',
    });
    expect(httpRun.status).toBe('unavailable');
    const httpCap = await h.capabilities.checkTool('http-inspection', { labId: h.labId, targetId: h.targetId });
    expect(httpCap.availability).toBe('dependency-missing');
    expect(httpCap.missingDependency).toBe('curl');

    // b) nc missing via structured marker
    h.provider.scopedHandler = async () => ({
      ok: true,
      executionTruth: 'simulated',
      exitCode: 0,
      stdout: 'SVC|80|unknown|nc-missing|\n',
      stderr: '',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });
    const enumTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'service-enumeration',
      params: { ports: [80], connectTimeoutMs: 1000, grabBanner: false },
    });
    const enumRun = await h.operations.confirmOperation({
      runId: enumTicket.runId,
      jobId: enumTicket.jobId,
      approvalId: enumTicket.approvalId,
      decision: 'grant',
    });
    expect(enumRun.status).toBe('unavailable');
    const enumCap = await h.capabilities.checkTool('service-enumeration', { labId: h.labId, targetId: h.targetId });
    expect(enumCap.availability).toBe('dependency-missing');
    expect(enumCap.missingDependency).toBe('nc');

    // c) dig / nslookup missing via NO_SERVERS_TOOL_MISSING marker
    h.provider.scopedHandler = async () => ({
      ok: false,
      executionTruth: 'simulated',
      exitCode: 127,
      stdout: 'NO_SERVERS_TOOL_MISSING\n',
      stderr: '',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });
    const dnsTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'dns-inspection',
      params: { queryName: 'node.lab.local', recordType: 'A', resolverPort: 53 },
    });
    const dnsRun = await h.operations.confirmOperation({
      runId: dnsTicket.runId,
      jobId: dnsTicket.jobId,
      approvalId: dnsTicket.approvalId,
      decision: 'grant',
    });
    expect(dnsRun.status).toBe('unavailable');
    const dnsCap = await h.capabilities.checkTool('dns-inspection', { labId: h.labId, targetId: h.targetId });
    expect(dnsCap.availability).toBe('dependency-missing');
    expect(dnsCap.missingDependency).toBe('dig / nslookup');
  });

  /* ---------------------------------------------------------------------- */
  /*  Finding C: Live Docker Network Attachment & Isolation (Cases 13–19)   */
  /* ---------------------------------------------------------------------- */

  it('13. DockerLabProvider rejects HostConfig.NetworkMode host, bridge, default, none, and container:* before scoped-exec', async () => {
    for (const mode of ['host', 'bridge', 'default', 'none', 'container:other']) {
      const { provider, scopedExecCount } = createDockerProviderWithInspectMocks({
        containerJson: makeDockerInspectContainerJson({
          networkMode: mode,
          networks: mode === 'none' || mode.startsWith('container:') ? {} : { [mode]: { NetworkID: 'n1' } },
        }),
        networkJson: makeDockerInspectNetworkJson(),
      });
      const res = await provider.runScopedOperation({
        labId: 'lab_1',
        targetId: 'tgt_1',
        providerResourceId: 'ctr_abc123',
        networkIdOrName: 'net_kyji-lab_1',
        argv: ['whoami'],
      });
      expect(res.ok).toBe(false);
      expect(res.executionTruth).toBe('not-executed');
      expect(res.failureReason).toMatch(/prohibited network mode/i);
      expect(scopedExecCount()).toBe(0);
    }
  });

  it('14. DockerLabProvider rejects multi-homed container attached to 2 networks before scoped-exec', async () => {
    const { provider, scopedExecCount } = createDockerProviderWithInspectMocks({
      containerJson: makeDockerInspectContainerJson({
        networkMode: 'net_kyji-lab_1',
        networks: {
          'net_kyji-lab_1': { NetworkID: 'net_id_1' },
          bridge: { NetworkID: 'bridge_id' },
        },
      }),
      networkJson: makeDockerInspectNetworkJson(),
    });
    const res = await provider.runScopedOperation({
      labId: 'lab_1',
      targetId: 'tgt_1',
      providerResourceId: 'ctr_abc123',
      networkIdOrName: 'net_kyji-lab_1',
      argv: ['whoami'],
    });
    expect(res.ok).toBe(false);
    expect(res.executionTruth).toBe('not-executed');
    expect(res.failureReason).toMatch(/exactly one|multi-homed|multiple/i);
    expect(scopedExecCount()).toBe(0);
  });

  it('15. DockerLabProvider rejects container attached to unowned network before scoped-exec', async () => {
    const { provider, scopedExecCount } = createDockerProviderWithInspectMocks({
      containerJson: makeDockerInspectContainerJson(),
      networkJson: makeDockerInspectNetworkJson({ omitOwnership: true }),
    });
    const res = await provider.runScopedOperation({
      labId: 'lab_1',
      targetId: 'tgt_1',
      providerResourceId: 'ctr_abc123',
      networkIdOrName: 'net_kyji-lab_1',
      argv: ['whoami'],
    });
    expect(res.ok).toBe(false);
    expect(res.executionTruth).toBe('not-executed');
    expect(res.failureReason).toMatch(/ownership/i);
    expect(scopedExecCount()).toBe(0);
  });

  it('16. DockerLabProvider rejects container attached to non-internal network (Internal: false) before scoped-exec', async () => {
    const { provider, scopedExecCount } = createDockerProviderWithInspectMocks({
      containerJson: makeDockerInspectContainerJson(),
      networkJson: makeDockerInspectNetworkJson({ internal: false }),
    });
    const res = await provider.runScopedOperation({
      labId: 'lab_1',
      targetId: 'tgt_1',
      providerResourceId: 'ctr_abc123',
      networkIdOrName: 'net_kyji-lab_1',
      argv: ['whoami'],
    });
    expect(res.ok).toBe(false);
    expect(res.executionTruth).toBe('not-executed');
    expect(res.failureReason).toMatch(/internal/i);
    expect(scopedExecCount()).toBe(0);
  });

  it('17. DockerLabProvider rejects container attached to a different network than expected lab network', async () => {
    const { provider, scopedExecCount } = createDockerProviderWithInspectMocks({
      containerJson: makeDockerInspectContainerJson({
        networkMode: 'other_internal_net',
        networks: { other_internal_net: { NetworkID: 'other_net_id' } },
      }),
      networkJson: makeDockerInspectNetworkJson(),
    });
    const res = await provider.runScopedOperation({
      labId: 'lab_1',
      targetId: 'tgt_1',
      providerResourceId: 'ctr_abc123',
      networkIdOrName: 'net_kyji-lab_1',
      argv: ['whoami'],
    });
    expect(res.ok).toBe(false);
    expect(res.executionTruth).toBe('not-executed');
    expect(res.failureReason).toMatch(/does not match|attached to/i);
    expect(scopedExecCount()).toBe(0);
  });

  it('18. DockerLabProvider rejects detached container (Networks: {}) before scoped-exec', async () => {
    const { provider, scopedExecCount } = createDockerProviderWithInspectMocks({
      containerJson: makeDockerInspectContainerJson({
        networkMode: 'net_kyji-lab_1',
        networks: {},
      }),
      networkJson: makeDockerInspectNetworkJson(),
    });
    const res = await provider.runScopedOperation({
      labId: 'lab_1',
      targetId: 'tgt_1',
      providerResourceId: 'ctr_abc123',
      networkIdOrName: 'net_kyji-lab_1',
      argv: ['whoami'],
    });
    expect(res.ok).toBe(false);
    expect(res.executionTruth).toBe('not-executed');
    expect(res.failureReason).toMatch(/zero attached networks/i);
    expect(scopedExecCount()).toBe(0);
  });

  it('19. DockerLabProvider fails closed when HostConfig.NetworkMode or NetworkSettings.Networks JSON is missing or malformed', async () => {
    const missingMode = createDockerProviderWithInspectMocks({
      containerJson: makeDockerInspectContainerJson({ omitNetworkMode: true }),
      networkJson: makeDockerInspectNetworkJson(),
    });
    const res1 = await missingMode.provider.runScopedOperation({
      labId: 'lab_1',
      targetId: 'tgt_1',
      providerResourceId: 'ctr_abc123',
      networkIdOrName: 'net_kyji-lab_1',
      argv: ['whoami'],
    });
    expect(res1.ok).toBe(false);
    expect(res1.executionTruth).toBe('not-executed');
    expect(res1.failureReason).toMatch(/missing or malformed/i);
    expect(missingMode.scopedExecCount()).toBe(0);

    const malformedNetworks = createDockerProviderWithInspectMocks({
      containerJson: makeDockerInspectContainerJson({ networks: ['not-an-object'] }),
      networkJson: makeDockerInspectNetworkJson(),
    });
    const res2 = await malformedNetworks.provider.runScopedOperation({
      labId: 'lab_1',
      targetId: 'tgt_1',
      providerResourceId: 'ctr_abc123',
      networkIdOrName: 'net_kyji-lab_1',
      argv: ['whoami'],
    });
    expect(res2.ok).toBe(false);
    expect(res2.executionTruth).toBe('not-executed');
    expect(res2.failureReason).toMatch(/missing or malformed/i);
    expect(malformedNetworks.scopedExecCount()).toBe(0);
  });

  /* ---------------------------------------------------------------------- */
  /*  Bug 3.1: Honest Network Discovery Confidence & Outcomes (Cases 20–21) */
  /* ---------------------------------------------------------------------- */

  it('20. network-discovery with 0 ICMP responses sets confidence inconclusive and probeOutcome no-icmp-response (never offline)', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    h.provider.scopedHandler = async () => ({
      ok: true,
      executionTruth: 'simulated',
      exitCode: 0,
      stdout:
        'HOST|10.70.0.1|no-response||icmp\nHOST|10.70.0.2|no-response||icmp\n',
      stderr: '',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });

    const ticket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'network-discovery',
      params: { subnetCidr: '10.70.0.0/24', maxHosts: 2, probeTimeoutMs: 1000 },
    });
    const run = await h.operations.confirmOperation({
      runId: ticket.runId,
      jobId: ticket.jobId,
      approvalId: ticket.approvalId,
      decision: 'grant',
    });

    expect(run.confidence).toBe('inconclusive');
    expect(run.summary).toMatch(/not confirmed offline/i);
    const discoveries = h.operations.listDiscoveries({ labId: h.labId });
    expect(discoveries.hosts).toHaveLength(2);
    for (const host of discoveries.hosts) {
      expect(host.reachable).toBe(false);
      expect(host.probeOutcome).toBe('no-icmp-response');
    }
  });

  it('21. network-discovery when ping binary is missing marks run unavailable and persists ping dependency-missing', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    h.provider.scopedHandler = async () => ({
      ok: true,
      executionTruth: 'simulated',
      exitCode: 0,
      stdout: 'PROBE_TOOL_MISSING|ping\n',
      stderr: '',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });

    const ticket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'network-discovery',
      params: { subnetCidr: '10.70.0.0/24', maxHosts: 2, probeTimeoutMs: 1000 },
    });
    const run = await h.operations.confirmOperation({
      runId: ticket.runId,
      jobId: ticket.jobId,
      approvalId: ticket.approvalId,
      decision: 'grant',
    });

    expect(run.status).toBe('unavailable');
    expect(run.confidence).toBe('unavailable');

    const cap = await h.capabilities.checkTool('network-discovery', { labId: h.labId, targetId: h.targetId });
    expect(cap.availability).toBe('dependency-missing');
    expect(cap.missingDependency).toBe('ping');
  });

  /* ---------------------------------------------------------------------- */
  /*  Bug 3.2: Explicit TLS Status & Protocol Reporting (Cases 22–25)       */
  /* ---------------------------------------------------------------------- */

  it('22. HTTPS http-inspection & web-security-check extract tlsStatus protocol-identified and tlsProtocol from curl verbose output', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    h.provider.scopedHandler = async () => ({
      ok: true,
      executionTruth: 'simulated',
      exitCode: 0,
      stdout: [
        'HTTP/1.1 200 OK',
        'Strict-Transport-Security: max-age=31536000',
        'Content-Security-Policy: default-src \'self\'',
        '',
        'secure',
      ].join('\r\n'),
      stderr: '* Connected to 10.70.0.10 (10.70.0.10) port 443\n* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384\n',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });

    const httpTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'https', port: 443, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    const httpRun = await h.operations.confirmOperation({
      runId: httpTicket.runId,
      jobId: httpTicket.jobId,
      approvalId: httpTicket.approvalId,
      decision: 'grant',
    });
    expect(httpRun.status).toBe('completed');
    expect(httpRun.structuredResult?.kind).toBe('http-inspection');
    if (httpRun.structuredResult?.kind === 'http-inspection') {
      expect(httpRun.structuredResult.tlsStatus).toBe('protocol-identified');
      expect(httpRun.structuredResult.tlsProtocol).toBe('TLSv1.3');
    }

    const webTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'web-security-check',
      params: { scheme: 'https', port: 443, path: '/', checkHeaders: true, checkCookies: true, checkTlsMetadata: true },
    });
    const webRun = await h.operations.confirmOperation({
      runId: webTicket.runId,
      jobId: webTicket.jobId,
      approvalId: webTicket.approvalId,
      decision: 'grant',
    });
    expect(webRun.status).toBe('completed');
    if (webRun.structuredResult?.kind === 'web-security-check') {
      expect(webRun.structuredResult.tlsStatus).toBe('protocol-identified');
      expect(webRun.structuredResult.tlsProtocol).toBe('TLSv1.3');
      expect(webRun.structuredResult.tlsAvailable).toBe(true);
    }
  });

  it('23. HTTPS TLS handshake failure preserves structured negotiation-failed finding instead of discarding results', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    h.provider.scopedHandler = async () => ({
      ok: false,
      executionTruth: 'simulated',
      exitCode: 35,
      stdout: '',
      stderr: 'curl: (35) error:0A00010B:SSL routines::wrong version number\n',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });

    const httpTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'https', port: 443, path: '/', method: 'HEAD', maxResponseBytes: 4096 },
    });
    const httpRun = await h.operations.confirmOperation({
      runId: httpTicket.runId,
      jobId: httpTicket.jobId,
      approvalId: httpTicket.approvalId,
      decision: 'grant',
    });
    expect(httpRun.status).toBe('completed');
    expect(httpRun.confidence).toBe('confirmed');
    if (httpRun.structuredResult?.kind === 'http-inspection') {
      expect(httpRun.structuredResult.tlsStatus).toBe('negotiation-failed');
      expect(httpRun.structuredResult.tlsProtocol).toBeNull();
    }

    const webTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'web-security-check',
      params: { scheme: 'https', port: 443, path: '/', checkHeaders: true, checkCookies: true, checkTlsMetadata: true },
    });
    const webRun = await h.operations.confirmOperation({
      runId: webTicket.runId,
      jobId: webTicket.jobId,
      approvalId: webTicket.approvalId,
      decision: 'grant',
    });
    expect(webRun.status).toBe('completed');
    if (webRun.structuredResult?.kind === 'web-security-check') {
      expect(webRun.structuredResult.tlsStatus).toBe('negotiation-failed');
      expect(webRun.structuredResult.tlsAvailable).toBe(false);
      expect(webRun.structuredResult.findings.some((f) => f.id === 'tls-negotiation-failed')).toBe(true);
    }
  });

  it('24. HTTPS with HTTP status but missing verbose TLS string reports tlsStatus inconclusive and tls-metadata-inconclusive', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    h.provider.scopedHandler = async () => ({
      ok: true,
      executionTruth: 'simulated',
      exitCode: 0,
      stdout: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok',
      stderr: '',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });

    const webTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'web-security-check',
      params: { scheme: 'https', port: 443, path: '/', checkHeaders: true, checkCookies: true, checkTlsMetadata: true },
    });
    const webRun = await h.operations.confirmOperation({
      runId: webTicket.runId,
      jobId: webTicket.jobId,
      approvalId: webTicket.approvalId,
      decision: 'grant',
    });
    expect(webRun.status).toBe('completed');
    if (webRun.structuredResult?.kind === 'web-security-check') {
      expect(webRun.structuredResult.tlsStatus).toBe('inconclusive');
      expect(webRun.structuredResult.tlsProtocol).toBeNull();
      expect(webRun.structuredResult.findings.some((f) => f.id === 'tls-metadata-inconclusive')).toBe(true);
    }
  });

  it('25. HTTP scheme reports tlsStatus not-applicable-http, tlsProtocol null, tlsAvailable false, and cleartext-http finding', async () => {
    const h = await setupHarness();
    grantFullOpsScope(h.scopePolicy, h.labId, h.targetId);
    h.provider.scopedHandler = async () => ({
      ok: true,
      executionTruth: 'simulated',
      exitCode: 0,
      stdout: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok',
      stderr: '',
      truncated: false,
      timedOut: false,
      cancelled: false,
    });

    const httpTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'HEAD', maxResponseBytes: 4096 },
    });
    const httpRun = await h.operations.confirmOperation({
      runId: httpTicket.runId,
      jobId: httpTicket.jobId,
      approvalId: httpTicket.approvalId,
      decision: 'grant',
    });
    if (httpRun.structuredResult?.kind === 'http-inspection') {
      expect(httpRun.structuredResult.tlsStatus).toBe('not-applicable-http');
      expect(httpRun.structuredResult.tlsProtocol).toBeNull();
    }

    const webTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'web-security-check',
      params: { scheme: 'http', port: 80, path: '/', checkHeaders: true, checkCookies: true, checkTlsMetadata: true },
    });
    const webRun = await h.operations.confirmOperation({
      runId: webTicket.runId,
      jobId: webTicket.jobId,
      approvalId: webTicket.approvalId,
      decision: 'grant',
    });
    if (webRun.structuredResult?.kind === 'web-security-check') {
      expect(webRun.structuredResult.tlsStatus).toBe('not-applicable-http');
      expect(webRun.structuredResult.tlsProtocol).toBeNull();
      expect(webRun.structuredResult.tlsAvailable).toBe(false);
      expect(webRun.structuredResult.findings.some((f) => f.id === 'cleartext-http')).toBe(true);
    }
  });
});
