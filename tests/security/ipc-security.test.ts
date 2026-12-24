import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ALL_IPC_CHANNELS, IPC_CHANNELS } from '@shared/contracts/ipc';
import { createIpcHandlers } from '@electron/ipc/register';
import {
  validateIpcSender,
  type ExpectedWindowTrust,
  type IpcEventLike,
} from '@electron/ipc/sender-validation';
import { buildContentSecurityPolicy } from '@electron/security/csp';
import { isAllowedAppUrl } from '@electron/security/navigation';
import { UnavailableExecutionAdapter } from '@electron/execution/adapter';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { AcademyService } from '@electron/academy/academy.service';
import { MissionAuthoringService } from '@electron/mission/authoring.service';
import { MissionCatalogueService } from '@electron/mission/catalogue.service';
import { MissionEngineService } from '@electron/mission/mission-engine.service';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import { ToolCapabilityService } from '@electron/operations/capability.service';
import { LabSessionService } from '@electron/operations/lab-session.service';
import { OperationsManagerService } from '@electron/operations/operations-manager.service';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { ToolRegistry } from '@electron/operations/tool-registry';
import { DefensiveManagerService } from '@electron/defensive/defensive-manager.service';
import { EnvironmentManagerService } from '@electron/environments/environment-manager.service';
import { VmProviderRegistry } from '@electron/environments/vm-providers';
import { ForensicManagerService } from '@electron/forensics/forensic-manager.service';
import { AiCredentialService } from '@electron/intelligence/credential.service';
import { GeminiProvider } from '@electron/intelligence/gemini-provider';
import { OllamaProvider } from '@electron/intelligence/ollama-provider';
import { IntelligenceManagerService } from '@electron/intelligence/intelligence-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { SettingsService } from '@electron/services/settings.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 1–6 security invariants', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setupHandlers(trust: ExpectedWindowTrust | null) {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'sec.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'sec.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
      logger,
    });
    openDbs.push(database);
    await database.initialize();
    const settings = new SettingsService(database, logger);
    const audit = new SecurityAuditService(database, logger);
    const identity = new IdentityService(database, audit);
    const scopePolicy = new ScopePolicyService(database, identity, audit);
    const approvals = new ApprovalService(database, identity, audit);
    const supervisor = new JobSupervisor({ maxConcurrentJobs: 2 });
    const adapter = new UnavailableExecutionAdapter();
    const provider = new MockLabProvider();
    const rangeAdapter = new RangeLifecycleExecutionAdapter(provider);
    const platformAdapter = new PlatformExecutionAdapter(rangeAdapter);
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
      adapter: rangeAdapter,
      logger,
    });

    const toolRegistry = new ToolRegistry();
    const toolCapabilities = new ToolCapabilityService({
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
      capabilities: toolCapabilities,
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

    const defensive = new DefensiveManagerService({
      database,
      identity,
      scopePolicy,
      broker,
      audit,
      provider,
      adapter: platformAdapter,
    });
    defensive.initialize();

    const missionCatalogue = new MissionCatalogueService(STARTER_MISSIONS);
    const missions = new MissionEngineService({
      database,
      catalogue: missionCatalogue,
      range,
      audit,
      logger,
    });
    missions.syncCatalog();

    const environments = new EnvironmentManagerService({
      database,
      provider,
      identity,
      scopePolicy,
      broker,
      audit,
    });
    const envHandlers = environments.getExecutionHandlers();
    platformAdapter.bindEnvironmentHandler(envHandlers.dispatch, envHandlers.cleanup);
    const vmProviders = new VmProviderRegistry(database);
    const forensics = new ForensicManagerService({
      database,
      identity,
      broker,
      provider,
      audit,
    });
    const forensicHandlers = forensics.getExecutionHandlers();
    platformAdapter.bindForensicAcquisitionHandler(
      forensicHandlers.dispatch,
      forensicHandlers.cleanup,
    );
    const aiCredentials = new AiCredentialService({ database, audit, env: {} });
    const intelligence = new IntelligenceManagerService({
      database,
      identity,
      audit,
      logger,
      credentials: aiCredentials,
      geminiProvider: new GeminiProvider({ credentials: aiCredentials }),
      ollamaProvider: new OllamaProvider(),
      operations,
      forensics,
    });

    const academy = new AcademyService({ database, audit, logger });
    const authoring = new MissionAuthoringService({
      database,
      engine: missions,
      bundledDefinitions: STARTER_MISSIONS,
      audit,
      logger,
    });
    intelligence.setAuthoringService(authoring);
    academy.bindMissionMetadataProviders({
      getCampaignMeta: () =>
        missions.listCampaigns().map((c) => ({
          campaignId: c.id,
          codename: c.codename,
          missionIds: c.stages.map((s) => s.missionId),
        })),
      getTotalMissionsCount: () =>
        missionCatalogue.getAllDefinitions().filter((d) => !d.retired).length,
    });
    academy.syncCurriculum();

    const handlers = createIpcHandlers({
      database,
      settings,
      logger,
      broker,
      approvals,
      audit,
      range,
      missions,
      toolRegistry,
      toolCapabilities,
      operations,
      sessions,
      defensive,
      environments,
      vmProviders,
      forensics,
      intelligence,
      academy,
      authoring,
      getAppInfo: () => ({
        productName: 'KYJI CYBERLAB',
        pronunciation: 'KAIJI',
        version: '0.1.0',
        phase: 'Phase 6 — Defensive Security',
        isPackaged: true,
        environment: 'production',
        platform: process.platform,
        arch: process.arch,
        electronVersion: '39.8.10',
        nodeVersion: process.versions.node,
        chromiumVersion: 'test',
        sqliteDriver: 'better-sqlite3',
      }),
      getSecurityBaseline: () => ({
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        cspActive: true,
        senderValidationEnabled: true,
      }),
      isConfigValid: () => true,
      getWindowTrust: () => trust,
    });

    return { handlers, settings, logger };
  }

  it('rejects missing trust registration, spoofed webContents, subframes, and untrusted origins on EVERY IPC channel', async () => {
    const trust: ExpectedWindowTrust = {
      expectedWebContentsId: 7,
      expectedFilePath: path.resolve('/app/dist/index.html'),
      expectedDevOrigin: 'http://127.0.0.1:5173',
    };

    const { handlers } = await setupHandlers(trust);
    const untrustedEvents: IpcEventLike[] = [
      { sender: { id: 999 }, senderFrame: { url: 'file:///app/dist/index.html', parent: null } },
      { sender: { id: 7 }, senderFrame: null },
      {
        sender: { id: 7 },
        senderFrame: {
          url: 'file:///app/dist/index.html',
          parent: { url: 'file:///app/dist/index.html', parent: null },
        },
      },
      { sender: { id: 7 }, senderFrame: { url: 'https://evil.example.com/', parent: null } },
      { sender: { id: 7 }, senderFrame: { url: 'file:///other/path/index.html', parent: null } },
      { sender: { id: 7 }, senderFrame: { url: 'javascript:alert(1)', parent: null } },
    ];

    for (const channel of ALL_IPC_CHANNELS) {
      for (const badEvent of untrustedEvents) {
        const res = await handlers[channel](badEvent);
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.error.code).toBe('INVALID_SENDER');
        }
      }
    }

    const noTrustResult = validateIpcSender(
      { sender: { id: 7 }, senderFrame: { url: 'file:///app/dist/index.html', parent: null } },
      null,
    );
    expect(noTrustResult.valid).toBe(false);
  });

  it('rejects invalid payloads and prohibits storing credentials in Phase 1 settings', async () => {
    const trust: ExpectedWindowTrust = {
      expectedWebContentsId: 1,
      expectedFilePath: path.resolve('/app/dist/index.html'),
    };
    const validEvent: IpcEventLike = {
      sender: { id: 1 },
      senderFrame: { url: 'file:///app/dist/index.html', parent: null },
    };
    const { handlers } = await setupHandlers(trust);

    const credRes = await handlers[IPC_CHANNELS.settingsUpdate](validEvent, {
      apiKey: 'AIzaSySecretValueMustNotBeStored',
    });
    expect(credRes.ok).toBe(false);
    if (!credRes.ok) {
      expect(credRes.error.code).toBe('FORBIDDEN_SETTING_KEY');
    }

    const unknownFieldRes = await handlers[IPC_CHANNELS.settingsUpdate](validEvent, {
      execShell: 'whoami',
    });
    expect(unknownFieldRes.ok).toBe(false);
    if (!unknownFieldRes.ok) {
      expect(unknownFieldRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const badLimitRes = await handlers[IPC_CHANNELS.logsListRecent](validEvent, {
      limit: 999999,
    });
    expect(badLimitRes.ok).toBe(false);
    if (!badLimitRes.ok) {
      expect(badLimitRes.error.code).toBe('INVALID_PAYLOAD');
    }

    // Malformed Phase 2 payloads (including actor spoofing / extra fields)
    const spoofActorRes = await handlers[IPC_CHANNELS.executionDecideApproval](validEvent, {
      approvalId: 'apr_123',
      decision: 'grant',
      actor: 'admin',
    });
    expect(spoofActorRes.ok).toBe(false);
    if (!spoofActorRes.ok) {
      expect(spoofActorRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const badCancelRes = await handlers[IPC_CHANNELS.executionCancelJob](validEvent, {
      jobId: '',
    });
    expect(badCancelRes.ok).toBe(false);
    if (!badCancelRes.ok) {
      expect(badCancelRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const badAuditFilterRes = await handlers[IPC_CHANNELS.executionListAuditEvents](validEvent, {
      eventType: 'fake.event',
      limit: 9999,
    });
    expect(badAuditFilterRes.ok).toBe(false);
    if (!badAuditFilterRes.ok) {
      expect(badAuditFilterRes.error.code).toBe('INVALID_PAYLOAD');
    }

    // Malformed Phase 3 payloads (host network, internet default, privileged, spoofed actor, unconfirmed orphan removal)
    const hostNetRes = await handlers[IPC_CHANNELS.rangeCreateLab](validEvent, {
      name: 'Unsafe Host Net',
      subnetCidr: '10.60.0.0/24',
      hostNetwork: true,
      targets: [
        {
          name: 't1',
          targetType: 'container',
          imageReference: 'alpine:3.20.3',
          ipAddress: '10.60.0.10',
        },
      ],
    });
    expect(hostNetRes.ok).toBe(false);
    if (!hostNetRes.ok) {
      expect(hostNetRes.error.code).toBe('UNSAFE_CONFIGURATION');
    }

    const unconfirmedOrphanRes = await handlers[IPC_CHANNELS.rangeRemoveOrphan](validEvent, {
      issueId: 'iss_123',
      confirmOwnership: false,
    });
    expect(unconfirmedOrphanRes.ok).toBe(false);
    if (!unconfirmedOrphanRes.ok) {
      expect(unconfirmedOrphanRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const spoofRangeActorRes = await handlers[IPC_CHANNELS.rangeConfirmAction](validEvent, {
      jobId: 'job_123',
      approvalId: 'apr_123',
      decision: 'grant',
      actor: 'root',
    });
    expect(spoofRangeActorRes.ok).toBe(false);
    if (!spoofRangeActorRes.ok) {
      expect(spoofRangeActorRes.error.code).toBe('INVALID_PAYLOAD');
    }

    // Malformed / spoofed Phase 4 mission payloads (score, completion boolean, actor injection)
    const spoofScoreRes = await handlers[IPC_CHANNELS.missionSubmitChallenge](validEvent, {
      instanceId: 'msn_fake',
      objectiveId: 'obj-1',
      score: 100,
      completed: true,
      submission: {
        interactionType: 'single-choice',
        selectedOptionId: 'opt-1',
      },
    });
    expect(spoofScoreRes.ok).toBe(false);
    if (!spoofScoreRes.ok) {
      expect(spoofScoreRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const unconfirmedResetRes = await handlers[IPC_CHANNELS.missionReset](validEvent, {
      instanceId: 'msn_fake',
      confirmReset: false,
    });
    expect(unconfirmedResetRes.ok).toBe(false);
    if (!unconfirmedResetRes.ok) {
      expect(unconfirmedResetRes.error.code).toBe('INVALID_PAYLOAD');
    }

    // Malformed / spoofed Phase 5 operational & session payloads
    const badToolReqRes = await handlers[IPC_CHANNELS.opsRequestOperation](validEvent, {
      labId: 'lab_1',
      targetId: 'tgt_1',
      toolId: 'shell-exec',
      params: {},
      actor: 'admin',
    });
    expect(badToolReqRes.ok).toBe(false);
    if (!badToolReqRes.ok) {
      expect(badToolReqRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const spoofOpActorRes = await handlers[IPC_CHANNELS.opsConfirmOperation](validEvent, {
      runId: 'opr_1',
      jobId: 'job_1',
      approvalId: 'apr_1',
      decision: 'grant',
      actor: 'root',
    });
    expect(spoofOpActorRes.ok).toBe(false);
    if (!spoofOpActorRes.ok) {
      expect(spoofOpActorRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const badSessionCmdRes = await handlers[IPC_CHANNELS.sessionRequestCommand](validEvent, {
      sessionId: '',
      command: 'whoami',
      extra: true,
    });
    expect(badSessionCmdRes.ok).toBe(false);
    if (!badSessionCmdRes.ok) {
      expect(badSessionCmdRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const spoofSessionOpenRes = await handlers[IPC_CHANNELS.sessionConfirmOpen](validEvent, {
      jobId: 'job_1',
      approvalId: 'apr_1',
      decision: 'grant',
      actor: 'admin',
    });
    expect(spoofSessionOpenRes.ok).toBe(false);
    if (!spoofSessionOpenRes.ok) {
      expect(spoofSessionOpenRes.error.code).toBe('INVALID_PAYLOAD');
    }

    // Malformed / spoofed Phase 6 defensive payloads
    const spoofRespActorRes = await handlers[IPC_CHANNELS.defensiveConfirmResponseAction](validEvent, {
      actionRecordId: 'drsp_1',
      jobId: 'job_1',
      approvalId: 'apr_1',
      decision: 'grant',
      actor: 'root',
    });
    expect(spoofRespActorRes.ok).toBe(false);
    if (!spoofRespActorRes.ok) {
      expect(spoofRespActorRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const badAlertStatusRes = await handlers[IPC_CHANNELS.defensiveTransitionAlert](validEvent, {
      alertId: 'alt_1',
      targetStatus: 'auto-remediated',
    });
    expect(badAlertStatusRes.ok).toBe(false);
    if (!badAlertStatusRes.ok) {
      expect(badAlertStatusRes.error.code).toBe('INVALID_PAYLOAD');
    }

    const badFindingKindRes = await handlers[IPC_CHANNELS.defensiveAddFinding](validEvent, {
      investigationId: 'inv_1',
      kind: 'fabricated-proof',
      title: 'Test',
      summary: 'Test summary',
    });
    expect(badFindingKindRes.ok).toBe(false);
    if (!badFindingKindRes.ok) {
      expect(badFindingKindRes.error.code).toBe('INVALID_PAYLOAD');
    }
  });

  it('exposes no shell, arbitrary command execution, bypass, or generic filesystem IPC channels', () => {
    expect(ALL_IPC_CHANNELS).toHaveLength(140);
    for (const channel of ALL_IPC_CHANNELS) {
      expect(channel).toMatch(/^kyji:v1:/);
      expect(channel).not.toMatch(
        /(shell|spawn|terminal|run-command|execute|submit-job|bypass|register-lab|delete-audit|read-file|write-file|invoke|:fs:|:exec$|docker-cli|forge-score|complete-objective)/i,
      );
    }
  });

  it('enforces strict production CSP without unsafe-inline scripts', () => {
    const prodCsp = buildContentSecurityPolicy({ isDev: false });
    expect(prodCsp).toContain("default-src 'self'");
    expect(prodCsp).toContain("script-src 'self'");
    expect(prodCsp).not.toContain("script-src 'self' 'unsafe-inline'");
    expect(prodCsp).toContain("object-src 'none'");
    expect(prodCsp).toContain("frame-ancestors 'none'");
    expect(prodCsp).toContain("form-action 'none'");
  });

  it('blocks external navigation, redirects, and non-loopback dev origins', () => {
    expect(isAllowedAppUrl('file:///app/dist/index.html')).toBe(true);
    expect(isAllowedAppUrl('http://127.0.0.1:5173/', 'http://127.0.0.1:5173')).toBe(true);
    expect(isAllowedAppUrl('https://example.com', 'http://127.0.0.1:5173')).toBe(false);
    expect(isAllowedAppUrl('http://192.168.1.5:5173', 'http://192.168.1.5:5173')).toBe(false);
    expect(isAllowedAppUrl('javascript:alert(1)')).toBe(false);
    expect(isAllowedAppUrl('data:text/html,<script>alert(1)</script>')).toBe(false);
  });

  it('verifies preload and BrowserWindow source maintain hardened Electron invariants', () => {
    const rawPreload = readFileSync(path.resolve('electron/preload/index.ts'), 'utf8');
    const preloadCode = rawPreload
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '');
    expect(preloadCode).toContain('contextBridge.exposeInMainWorld');
    expect(preloadCode).not.toMatch(/ipcRenderer\.send\b/);
    expect(preloadCode).not.toMatch(/ipcRenderer\.on\b/);
    expect(preloadCode).not.toMatch(/child_process|node:fs|fs\.readFile|eval\(/);

    const windowSource = readFileSync(path.resolve('electron/main/window.ts'), 'utf8');
    expect(windowSource).toContain('contextIsolation: true');
    expect(windowSource).toContain('nodeIntegration: false');
    expect(windowSource).toContain('sandbox: true');
    expect(windowSource).toContain('webviewTag: false');
    expect(windowSource).toContain('allowRunningInsecureContent: false');
  });
});
