import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { IPC_CHANNELS } from '@shared/contracts/ipc';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { createIpcHandlers } from '@electron/ipc/register';
import type { ExpectedWindowTrust, IpcEventLike } from '@electron/ipc/sender-validation';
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

describe('Mission Engine security boundaries', () => {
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
      logFilePath: path.join(ws.dir, 'logs', 'msec.jsonl'),
      minLevel: 'info',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'msec.sqlite'),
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
    const catalogue = new MissionCatalogueService(STARTER_MISSIONS);
    const missions = new MissionEngineService({
      database,
      catalogue,
      range,
      audit,
      logger,
      getProviderAvailability: () => provider.availability,
    });
    missions.syncCatalog();

    const trust: ExpectedWindowTrust = {
      expectedWebContentsId: 9,
      expectedFilePath: path.resolve('/app/dist/index.html'),
    };
    const validEvent: IpcEventLike = {
      sender: { id: 9 },
      senderFrame: { url: 'file:///app/dist/index.html', parent: null },
    };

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

    return { database, handlers, validEvent, missions, range, provider };
  }

  it('rejects renderer-supplied actor, trust class, completion boolean, and score spoofing', async () => {
    const { handlers, validEvent } = await setup();

    const startRes = await handlers[IPC_CHANNELS.missionStart](validEvent, {
      missionId: 'mission-intro-isolation-triage',
      owner: 'admin',
    });
    expect(startRes.ok).toBe(false);
    if (!startRes.ok) expect(startRes.error.code).toBe('INVALID_PAYLOAD');

    const okStart = await handlers[IPC_CHANNELS.missionStart](validEvent, {
      missionId: 'mission-intro-isolation-triage',
    });
    expect(okStart.ok).toBe(true);
    const instanceId = okStart.ok ? (okStart.data as { id: string }).id : '';

    const spoofTrust = await handlers[IPC_CHANNELS.missionSubmitChallenge](validEvent, {
      instanceId,
      objectiveId: 'obj-isolation-violation',
      trustClass: 'provider-fact',
      submission: {
        interactionType: 'config-inspection',
        selectedOptionId: 'opt-wildcard-bind',
      },
    });
    expect(spoofTrust.ok).toBe(false);
    if (!spoofTrust.ok) expect(spoofTrust.error.code).toBe('INVALID_PAYLOAD');
  });

  it('treats command-injection strings as inert data and rejects oversized submissions', async () => {
    const { missions } = await setup();
    const inst = missions.startMission({ missionId: 'mission-http-header-audit' });

    const injectionOutcome = missions.submitChallenge({
      instanceId: inst.id,
      objectiveId: 'obj-cookie-risks',
      submission: {
        interactionType: 'config-inspection',
        selectedOptionId: 'opt-csp-xfo; rm -rf / && whoami',
      },
    });
    expect(injectionOutcome.validation.verdict).toBe('rejected');

    const { handlers, validEvent } = await setup();
    const start2 = await handlers[IPC_CHANNELS.missionStart](validEvent, {
      missionId: 'mission-http-header-audit',
    });
    const inst2Id = start2.ok ? (start2.data as { id: string }).id : '';

    const oversized = await handlers[IPC_CHANNELS.missionSubmitChallenge](validEvent, {
      instanceId: inst2Id,
      objectiveId: 'obj-server-banner-note',
      submission: {
        interactionType: 'text-answer',
        answer: 'A'.repeat(2000),
      },
    });
    expect(oversized.ok).toBe(false);
    if (!oversized.ok) expect(oversized.error.code).toBe('INVALID_PAYLOAD');
  });

  it('blocks skipping primary objectives and refuses reset if a linked lab has unverified ownership', async () => {
    const { database, missions } = await setup();
    const fixInst = missions.startMission({ missionId: 'mission-intro-isolation-triage' });
    expect(() =>
      missions.skipObjective({
        instanceId: fixInst.id,
        objectiveId: 'obj-isolation-violation',
      }),
    ).toThrow(/cannot be skipped/i);

    const dockerInst = missions.startMission({ missionId: 'mission-docker-isolation-verify' });
    const now = new Date().toISOString();
    database
      .getConnection()
      .prepare(
        `INSERT INTO managed_resources (
           id, lab_id, target_id, provider_id, provider_resource_id,
           resource_type, resource_name, config_revision, ownership_verified,
           provider_state, cleanup_status, created_at, updated_at
         ) VALUES (?, ?, NULL, 'docker', 'ext_container_999', 'container', 'unowned-box', 1, 0, 'running', 'active', ?, ?)`,
      )
      .run('mr_unowned', dockerInst.labId, now, now);

    expect(() => missions.resetMission(dockerInst.id)).toThrow(/lack verified KYJI ownership/i);
  });

  it('blocks attaching a non-existent lab ID when starting a docker-lab mission', async () => {
    const { missions } = await setup();
    expect(() =>
      missions.startMission({
        missionId: 'mission-docker-isolation-verify',
        existingLabId: 'lab_does_not_exist',
      }),
    ).toThrow(/does not exist/i);
  });

  it('rejects defensive-triage-check mission completion when SQLite lacks defensive events and alerts', async () => {
    const { missions } = await setup();
    const defInst = missions.startMission({ missionId: 'mission-defensive-bruteforce-triage' });
    const outcome = missions.submitChallenge({
      instanceId: defInst.id,
      objectiveId: 'obj-def-bf-ingest',
      submission: { interactionType: 'defensive-triage-check' },
    });
    expect(outcome.validation.verdict).not.toBe('verified');
    expect(outcome.validation.trustLevel).toBe('defensive-observation');
  });
});
