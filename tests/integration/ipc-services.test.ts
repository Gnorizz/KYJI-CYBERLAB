import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { IPC_CHANNELS } from '@shared/contracts/ipc';
import { UnavailableExecutionAdapter } from '@electron/execution/adapter';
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

describe('IPC + services integration', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);

    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'kyji.jsonl'),
      minLevel: 'info',
      writeToFile: true,
    });

    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'kyji.sqlite'),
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
      onLabInactive: (labId, reason) => {
        sessions.invalidateForLab(labId, reason);
      },
    });
    defensive.initialize();

    range.setLabInactiveListener((labId, reason) => {
      sessions.invalidateForLab(labId, reason);
    });

    const missionCatalogue = new MissionCatalogueService(STARTER_MISSIONS);
    const missions = new MissionEngineService({
      database,
      catalogue: missionCatalogue,
      range,
      audit,
      logger,
    });
    missions.syncCatalog();

    const trust: ExpectedWindowTrust = {
      expectedWebContentsId: 42,
      expectedFilePath: path.resolve('/app/dist/index.html'),
    };
    const validEvent: IpcEventLike = {
      sender: { id: 42 },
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
        isPackaged: false,
        environment: 'development',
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

    return { handlers, validEvent, database, broker, approvals, audit };
  }

  it('serves truthful readiness, persists settings, creates backups, returns logs, and exposes honest Phase 2 status', async () => {
    const { handlers, validEvent } = await createHarness();

    const infoRes = await handlers[IPC_CHANNELS.appGetInfo](validEvent);
    expect(infoRes.ok).toBe(true);

    const readinessRes = await handlers[IPC_CHANNELS.appGetReadiness](validEvent);
    expect(readinessRes.ok).toBe(true);
    if (readinessRes.ok) {
      const readiness = readinessRes.data as { database: { status: string; schemaVersion: number } };
      expect(readiness.database.status).toBe('ready');
      expect(readiness.database.schemaVersion).toBe(11);
    }

    const updateRes = await handlers[IPC_CHANNELS.settingsUpdate](validEvent, {
      density: 'compact',
      reduceMotion: true,
    });
    expect(updateRes.ok).toBe(true);

    const getRes = await handlers[IPC_CHANNELS.settingsGet](validEvent);
    expect(getRes.ok).toBe(true);
    if (getRes.ok) {
      expect((getRes.data as { density: string }).density).toBe('compact');
      expect((getRes.data as { reduceMotion: boolean }).reduceMotion).toBe(true);
    }

    const backupRes = await handlers[IPC_CHANNELS.databaseCreateBackup](validEvent);
    expect(backupRes.ok).toBe(true);

    const listBackupsRes = await handlers[IPC_CHANNELS.databaseListBackups](validEvent);
    expect(listBackupsRes.ok).toBe(true);
    if (listBackupsRes.ok) {
      expect((listBackupsRes.data as unknown[]).length).toBe(1);
    }

    const resetRes = await handlers[IPC_CHANNELS.settingsReset](validEvent);
    expect(resetRes.ok).toBe(true);
    if (resetRes.ok) {
      expect((resetRes.data as { density: string }).density).toBe('comfortable');
    }

    const logsRes = await handlers[IPC_CHANNELS.logsListRecent](validEvent, { limit: 20 });
    expect(logsRes.ok).toBe(true);
    if (logsRes.ok) {
      expect((logsRes.data as unknown[]).length).toBeGreaterThan(0);
    }

    const execStatusRes = await handlers[IPC_CHANNELS.executionGetStatus](validEvent);
    expect(execStatusRes.ok).toBe(true);
    if (execStatusRes.ok) {
      const status = execStatusRes.data as {
        brokerState: string;
        defaultPolicy: string;
        hostExecutionFallback: boolean;
        executionProviderState: string;
        auditPersistenceState: string;
        registeredLabsCount: number;
      };
      expect(status.brokerState).toBe('ready');
      expect(status.defaultPolicy).toBe('default-deny');
      expect(status.hostExecutionFallback).toBe(false);
      expect(status.executionProviderState).toBe('none-configured');
      expect(status.auditPersistenceState).toBe('ready');
      expect(status.registeredLabsCount).toBe(0);
    }

    const approvalsRes = await handlers[IPC_CHANNELS.executionListApprovals](validEvent);
    expect(approvalsRes.ok).toBe(true);
    if (approvalsRes.ok) expect(approvalsRes.data).toEqual([]);

    const jobsRes = await handlers[IPC_CHANNELS.executionListJobs](validEvent);
    expect(jobsRes.ok).toBe(true);
    if (jobsRes.ok) expect(jobsRes.data).toEqual([]);

    const auditRes = await handlers[IPC_CHANNELS.executionListAuditEvents](validEvent);
    expect(auditRes.ok).toBe(true);
    if (auditRes.ok) expect(auditRes.data).toEqual([]);

    const providerStatusRes = await handlers[IPC_CHANNELS.rangeGetProviderStatus](validEvent);
    expect(providerStatusRes.ok).toBe(true);
    if (providerStatusRes.ok) {
      expect((providerStatusRes.data as { availability: string }).availability).toBe('available');
    }

    const labsRes = await handlers[IPC_CHANNELS.rangeListLabs](validEvent);
    expect(labsRes.ok).toBe(true);
    if (labsRes.ok) expect(labsRes.data).toEqual([]);

    const createRes = await handlers[IPC_CHANNELS.rangeCreateLab](validEvent, {
      name: 'IPC Range Lab',
      subnetCidr: '10.50.0.0/24',
      targets: [
        {
          name: 'app-01',
          targetType: 'container',
          imageReference: 'alpine:3.20.3',
          ipAddress: '10.50.0.10',
          allowedPorts: [80],
        },
      ],
    });
    expect(createRes.ok).toBe(true);

    const reconcileRes = await handlers[IPC_CHANNELS.rangeReconcile](validEvent);
    expect(reconcileRes.ok).toBe(true);

    const catRes = await handlers[IPC_CHANNELS.missionListCatalogue](validEvent);
    expect(catRes.ok).toBe(true);
    if (catRes.ok) {
      expect((catRes.data as unknown[]).length).toBe(34);
    }

    const startRes = await handlers[IPC_CHANNELS.missionStart](validEvent, {
      missionId: 'mission-intro-isolation-triage',
    });
    expect(startRes.ok).toBe(true);
    if (startRes.ok) {
      const inst = startRes.data as { id: string };
      const submitRes = await handlers[IPC_CHANNELS.missionSubmitChallenge](validEvent, {
        instanceId: inst.id,
        objectiveId: 'obj-isolation-violation',
        submission: {
          interactionType: 'config-inspection',
          selectedOptionId: 'opt-wildcard-bind',
        },
      });
      expect(submitRes.ok).toBe(true);
    }

    const toolsRes = await handlers[IPC_CHANNELS.opsListTools](validEvent);
    expect(toolsRes.ok).toBe(true);
    if (toolsRes.ok) {
      expect((toolsRes.data as unknown[]).length).toBe(5);
    }

    const discRes = await handlers[IPC_CHANNELS.opsListDiscoveries](validEvent);
    expect(discRes.ok).toBe(true);
    if (discRes.ok) {
      const disc = discRes.data as { hosts: unknown[]; services: unknown[] };
      expect(disc.hosts).toEqual([]);
      expect(disc.services).toEqual([]);
    }

    const sessionsRes = await handlers[IPC_CHANNELS.sessionList](validEvent);
    expect(sessionsRes.ok).toBe(true);
    if (sessionsRes.ok) {
      expect(sessionsRes.data).toEqual([]);
    }

    const defOverviewRes = await handlers[IPC_CHANNELS.defensiveGetOverview](validEvent);
    expect(defOverviewRes.ok).toBe(true);
    if (defOverviewRes.ok) {
      const overview = defOverviewRes.data as { totalRulesCount: number; enabledRulesCount: number };
      expect(overview.totalRulesCount).toBe(9);
      expect(overview.enabledRulesCount).toBe(9);
    }

    const defSourcesRes = await handlers[IPC_CHANNELS.defensiveListSources](validEvent);
    expect(defSourcesRes.ok).toBe(true);
    if (defSourcesRes.ok) {
      expect((defSourcesRes.data as unknown[]).length).toBe(11);
    }
  });
});
