import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { UnavailableExecutionAdapter } from '@electron/execution/adapter';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { MissionCatalogueService } from '@electron/mission/catalogue.service';
import { MissionEngineService } from '@electron/mission/mission-engine.service';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import { ToolCapabilityService } from '@electron/operations/capability.service';
import { LabSessionService } from '@electron/operations/lab-session.service';
import { OperationsManagerService } from '@electron/operations/operations-manager.service';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { ToolRegistry } from '@electron/operations/tool-registry';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 5 operational lifecycle, sessions & mission integration', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createOpsHarness(options?: { enableOpsScope?: boolean }) {
    const ws = createTempWorkspace();
    workspaces.push(ws);

    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'ops.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'ops.sqlite'),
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
      digest: 'sha256:abc123',
      sizeBytes: 7_500_000,
    });

    const rangeAdapter = new RangeLifecycleExecutionAdapter(provider);
    const platformAdapter = new PlatformExecutionAdapter(rangeAdapter);
    const fallbackAdapter = new UnavailableExecutionAdapter();
    void fallbackAdapter;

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

    const missions = new MissionEngineService({
      database,
      catalogue: new MissionCatalogueService(STARTER_MISSIONS),
      range,
      audit,
      logger,
      getProviderAvailability: () => provider.availability,
    });
    missions.syncCatalog();

    // Create, provision, and start a compliant isolated lab
    const lab = range.createLab({
      name: 'Ops Integration Lab',
      subnetCidr: '10.70.0.0/24',
      targets: [
        {
          name: 'ops-node',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '10.70.0.10',
          allowedPorts: [53, 80, 443],
        },
      ],
    });
    const targetId = lab.targets[0]!.id;

    const provTicket = await range.requestLabAction(lab.id, 'provision');
    await range.confirmAndExecuteLabAction({
      jobId: provTicket.jobId,
      approvalId: provTicket.approvalId,
      decision: 'grant',
    });
    const startTicket = await range.requestLabAction(lab.id, 'start');
    await range.confirmAndExecuteLabAction({
      jobId: startTicket.jobId,
      approvalId: startTicket.approvalId,
      decision: 'grant',
    });

    if (options?.enableOpsScope !== false) {
      scopePolicy.setLabScope({
        labId: lab.id,
        allowedTargetIds: [targetId],
        allowedOperations: [
          'lab-lifecycle',
          'network-discovery',
          'enumeration',
          'web-assessment',
          'inspect',
          'health-check',
        ],
        allowedCidrs: ['10.70.0.0/24'],
        allowedPorts: [53, 80, 443],
      });
    }

    return {
      database,
      audit,
      identity,
      scopePolicy,
      broker,
      provider,
      range,
      capabilities,
      operations,
      sessions,
      missions,
      labId: lab.id,
      targetId,
    };
  }

  it('executes all 5 approval-gated tools through ExecutionBroker, persists discoveries/evidence, and integrates with mission validation', async () => {
    const h = await createOpsHarness();

    // Start mission attached to our running lab
    const missionInst = h.missions.startMission({
      missionId: 'mission-lab-discovery-enum',
      existingLabId: h.labId,
    });

    // 1. Network Discovery
    const discTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'network-discovery',
      params: { subnetCidr: '10.70.0.0/24', maxHosts: 4, probeTimeoutMs: 1000 },
    });
    const discRun = await h.operations.confirmOperation({
      runId: discTicket.runId,
      jobId: discTicket.jobId,
      approvalId: discTicket.approvalId,
      decision: 'grant',
    });
    expect(discRun.status).toBe('completed');
    expect(discRun.confidence).toBe('confirmed');
    expect(discRun.executionTruth).toBe('simulated');
    expect(discRun.evidence).toHaveLength(1);
    expect(discRun.evidence[0]?.trustClass).toBe('tool-observation');

    // 2. Service Enumeration
    const enumTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'service-enumeration',
      params: { ports: [80, 443], connectTimeoutMs: 1000, grabBanner: true },
    });
    const enumRun = await h.operations.confirmOperation({
      runId: enumTicket.runId,
      jobId: enumTicket.jobId,
      approvalId: enumTicket.approvalId,
      decision: 'grant',
    });
    expect(enumRun.status).toBe('completed');
    expect(enumRun.evidence).toHaveLength(1);

    // 3. HTTP Inspection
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
    expect(httpRun.status).toBe('completed');
    expect(httpRun.evidence).toHaveLength(1);

    // 4. DNS Inspection
    const dnsTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'dns-inspection',
      params: { queryName: 'ops-node.local', recordType: 'A', resolverPort: 53 },
    });
    const dnsRun = await h.operations.confirmOperation({
      runId: dnsTicket.runId,
      jobId: dnsTicket.jobId,
      approvalId: dnsTicket.approvalId,
      decision: 'grant',
    });
    expect(['completed', 'inconclusive']).toContain(dnsRun.status);
    expect(dnsRun.evidence).toHaveLength(1);

    // 5. Web Security Check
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
    expect(webRun.status).toBe('completed');
    expect(webRun.evidence).toHaveLength(1);

    // Verify discovered hosts & observed services persisted in SQLite
    const discoveries = h.operations.listDiscoveries({ labId: h.labId });
    expect(discoveries.hosts.length).toBeGreaterThanOrEqual(2);
    expect(discoveries.services.length).toBeGreaterThanOrEqual(2);
    expect(discoveries.services.some((s) => s.port === 80 && s.state === 'open')).toBe(true);

    // Mission objectives should validate deterministically from persisted operational evidence
    const obj1 = h.missions.submitChallenge({
      instanceId: missionInst.id,
      objectiveId: 'obj-ops-discovery',
      submission: { interactionType: 'tool-operation-check', note: 'Completed discovery' },
    });
    expect(obj1.validation.verdict).toBe('verified');
    expect(obj1.validation.trustLevel).toBe('tool-observation');

    const obj2 = h.missions.submitChallenge({
      instanceId: missionInst.id,
      objectiveId: 'obj-ops-enum',
      submission: { interactionType: 'tool-operation-check', note: 'Completed enum' },
    });
    expect(obj2.validation.verdict).toBe('verified');
    expect(obj2.instance.state).toBe('completed');
  });

  it('supports user denial, cancellation, timeout reporting, and startup reconciliation', async () => {
    const h = await createOpsHarness();

    // User denies approval
    const deniedTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    const deniedRun = await h.operations.confirmOperation({
      runId: deniedTicket.runId,
      jobId: deniedTicket.jobId,
      approvalId: deniedTicket.approvalId,
      decision: 'deny',
      reason: 'Not needed now.',
    });
    expect(deniedRun.status).toBe('cancelled');

    // User cancels queued request
    const cancelTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    const cancelled = await h.operations.cancelOperation({ runId: cancelTicket.runId });
    expect(cancelled.status).toBe('cancelled');

    // Provider reports timeout
    h.provider.scopedHandler = async () => {
      return {
        ok: false,
        executionTruth: 'simulated',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: true,
        cancelled: false,
        failureReason: 'Operation exceeded bounded timeout.',
      };
    };
    const timeoutTicket = await h.operations.requestOperation({
      labId: h.labId,
      targetId: h.targetId,
      toolId: 'http-inspection',
      params: { scheme: 'http', port: 80, path: '/', method: 'GET', maxResponseBytes: 4096 },
    });
    const timedOutRun = await h.operations.confirmOperation({
      runId: timeoutTicket.runId,
      jobId: timeoutTicket.jobId,
      approvalId: timeoutTicket.approvalId,
      decision: 'grant',
    });
    expect(timedOutRun.status).toBe('timed-out');

    // Startup reconciliation marks interrupted running operations failed
    const now = new Date().toISOString();
    h.database.getConnection().prepare(`
      INSERT INTO operational_runs (
        id, lab_id, target_id, tool_id, operation_category, parameters_json, status,
        confidence, execution_truth, topology_revision, target_identity_revision,
        raw_output, output_truncated, created_at, updated_at
      ) VALUES ('opr_stale', ?, ?, 'http-inspection', 'web-assessment', '{}', 'running', 'inconclusive', 'not-executed', 1, 1, '', 0, ?, ?)
    `).run(h.labId, h.targetId, now, now);
    expect(h.operations.reconcileOnStartup()).toBe(1);
    expect(h.operations.getOperation('opr_stale').status).toBe('failed');
  });

  it('opens isolated lab diagnostic session, executes allowlisted commands through ExecutionBroker, and invalidates on lab stop or startup', async () => {
    const h = await createOpsHarness();
    const openTicket = await h.sessions.requestSessionOpen({ labId: h.labId, targetId: h.targetId });
    const opened = await h.sessions.confirmSessionOpen({
      jobId: openTicket.jobId,
      approvalId: openTicket.approvalId,
      decision: 'grant',
    });
    expect(opened.decision).toBe('granted');
    expect(opened.session?.state).toBe('active');
    const ses = opened.session!;

    const cmdReq = await h.sessions.requestSessionCommand({ sessionId: ses.id, command: 'whoami' });
    expect(cmdReq.status).toBe('awaiting_approval');
    const whoamiRes = await h.sessions.confirmSessionCommand({
      sessionId: ses.id,
      jobId: cmdReq.ticket!.jobId,
      approvalId: cmdReq.ticket!.approvalId,
      decision: 'grant',
    });
    expect(whoamiRes.decision).toBe('granted');
    expect(whoamiRes.event?.eventKind).toBe('output');
    expect(whoamiRes.event?.outputText).toContain('labuser');

    // Stopping lab invalidates active sessions automatically via RangeManager listener
    const stopTicket = await h.range.requestLabAction(h.labId, 'stop');
    await h.range.confirmAndExecuteLabAction({
      jobId: stopTicket.jobId,
      approvalId: stopTicket.approvalId,
      decision: 'grant',
    });

    const activeSessions = h.sessions.listSessions({ labId: h.labId });
    expect(activeSessions).toHaveLength(0);
    const allSessions = h.sessions.listSessions({ labId: h.labId, includeClosed: true });
    expect(allSessions[0]?.state).toBe('invalidated');

    // Startup reconciliation also invalidates any lingering active rows
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 60_000).toISOString();
    h.database.getConnection().prepare(`
      INSERT INTO lab_sessions (
        id, lab_id, target_id, target_name, container_ref, provider_id,
        state, topology_revision, output_bytes_used, max_output_bytes,
        expires_at, created_at
      ) VALUES ('ses_stale', ?, ?, 'ops-node', 'ctr_test', 'docker', 'active', 1, 0, 65536, ?, ?)
    `).run(h.labId, h.targetId, expiresAt, now);
    expect(h.sessions.reconcileOnStartup()).toBe(1);
    expect(h.sessions.listSessions({ includeClosed: false })).toHaveLength(0);
  });
});
