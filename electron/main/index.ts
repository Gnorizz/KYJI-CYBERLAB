import { app, BrowserWindow, dialog, ipcMain, safeStorage, session } from 'electron';
import { registerIpcHandlers } from '../ipc/register';
import type { ExpectedWindowTrust } from '../ipc/sender-validation';
import { attachCspHeaders } from '../security/csp';
import { createAppConfig } from '../services/config.service';
import { DatabaseService } from '../services/database.service';
import { LoggerService } from '../services/logger.service';
import { SettingsService } from '../services/settings.service';
import { ApprovalService } from '../execution/approval.service';
import { SecurityAuditService } from '../execution/audit.service';
import { ExecutionBroker } from '../execution/broker.service';
import { IdentityService } from '../execution/identity.service';
import { ScopePolicyService } from '../execution/scope-policy.service';
import { JobSupervisor } from '../execution/supervision.service';
import { DockerLabProvider } from '../range/docker-provider';
import { RangeLifecycleExecutionAdapter } from '../range/range-execution-adapter';
import { RangeManagerService } from '../range/range-manager.service';
import { MissionCatalogueService } from '../mission/catalogue.service';
import { MissionEngineService } from '../mission/mission-engine.service';
import {
  loadActiveAuthoredMissions,
  mergeCatalogueWithAuthoredMissions,
  MissionAuthoringService,
} from '../mission/authoring.service';
import { STARTER_MISSIONS } from '../mission/starter-missions';
import { AcademyService } from '../academy/academy.service';
import { ToolCapabilityService } from '../operations/capability.service';
import { LabSessionService } from '../operations/lab-session.service';
import { OperationsManagerService } from '../operations/operations-manager.service';
import { PlatformExecutionAdapter } from '../operations/platform-execution-adapter';
import { ToolRegistry } from '../operations/tool-registry';
import { DefensiveManagerService } from '../defensive/defensive-manager.service';
import { EnvironmentManagerService } from '../environments/environment-manager.service';
import { VmProviderRegistry } from '../environments/vm-providers';
import { ForensicManagerService } from '../forensics/forensic-manager.service';
import { AiCredentialService } from '../intelligence/credential.service';
import { GeminiProvider } from '../intelligence/gemini-provider';
import { OllamaProvider } from '../intelligence/ollama-provider';
import { IntelligenceManagerService } from '../intelligence/intelligence-manager.service';
import { resolveBundlePaths } from './paths';
import { createMainWindow, loadMainWindowContent } from './window';

let mainWindow: BrowserWindow | null = null;
let databaseService: DatabaseService | null = null;
let loggerService: LoggerService | null = null;
let executionBroker: ExecutionBroker | null = null;
let cspActive = false;

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

async function bootstrap(): Promise<void> {
  const userDataDir = app.getPath('userData');
  const config = createAppConfig(userDataDir, process.env);
  const isDev = !app.isPackaged && Boolean(config.environment.devServerUrl);
  const devServerUrl = isDev ? config.environment.devServerUrl : undefined;

  const logger = new LoggerService({
    logFilePath: config.paths.logFilePath,
    minLevel: config.effectiveLogLevel,
    maxRecentEntries: config.maxRecentLogs,
    maxFileBytes: config.maxLogFileBytes,
    writeToFile: true,
  });
  loggerService = logger;

  logger.info('main', 'startup', 'Starting KYJI CYBERLAB desktop foundation.', {
    context: {
      version: app.getVersion(),
      platform: process.platform,
      arch: process.arch,
      isPackaged: app.isPackaged,
    },
  });

  attachCspHeaders(session.defaultSession, {
    isDev,
    devServerOrigin: devServerUrl,
  });
  cspActive = true;

  const database = new DatabaseService({
    databaseFilePath: config.paths.databaseFilePath,
    backupDir: config.paths.backupDir,
    autoBackupBeforeMigration: config.defaults.autoBackupBeforeMigration,
    maxBackupRetention: config.maxBackupRetention,
    logger,
  });
  databaseService = database;

  let configValid = true;
  try {
    await database.initialize();
  } catch (error) {
    configValid = false;
    logger.error(
      'main',
      'database-init-error',
      error instanceof Error ? error.message : 'Database initialization failed.',
      { errorCode: 'DATABASE_ERROR' },
    );
  }

  const settings = new SettingsService(database, logger);
  if (database.isReady()) {
    try {
      const storedSettings = settings.getSettings();
      if (!config.environment.logLevelOverride) {
        logger.setMinLevel(storedSettings.logLevel);
      }
    } catch {
      configValid = false;
    }
  }

  const audit = new SecurityAuditService(database, logger);
  const identity = new IdentityService(database, audit);
  const scopePolicy = new ScopePolicyService(database, identity, audit);
  const approvals = new ApprovalService(database, identity, audit);
  const supervisor = new JobSupervisor({ maxConcurrentJobs: 2 });
  const labProvider = new DockerLabProvider();
  const rangeAdapter = new RangeLifecycleExecutionAdapter(labProvider);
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
    provider: labProvider,
    adapter: rangeAdapter,
    logger,
  });
  const toolRegistry = new ToolRegistry();
  const toolCapabilities = new ToolCapabilityService({
    registry: toolRegistry,
    provider: labProvider,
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
    provider: labProvider,
    registry: toolRegistry,
    capabilities: toolCapabilities,
    adapter: platformAdapter,
  });
  const sessions = new LabSessionService({
    database,
    identity,
    scopePolicy,
    broker,
    provider: labProvider,
    audit,
    adapter: platformAdapter,
  });
  const defensive = new DefensiveManagerService({
    database,
    identity,
    scopePolicy,
    broker,
    audit,
    provider: labProvider,
    adapter: platformAdapter,
    onLabInactive: (labId, reason) => {
      sessions.invalidateForLab(labId, reason);
    },
  });
  range.setLabInactiveListener((labId, reason) => {
    sessions.invalidateForLab(labId, reason);
  });
  const environments = new EnvironmentManagerService({
    database,
    provider: labProvider,
    identity,
    scopePolicy,
    broker,
    audit,
    onEnvironmentInactive: (labId, reason) => {
      sessions.invalidateForLab(labId, reason);
    },
    onTopologyMutated: (labId, reason) => {
      sessions.invalidateForLab(labId, reason);
    },
  });
  const envHandlers = environments.getExecutionHandlers();
  platformAdapter.bindEnvironmentHandler(envHandlers.dispatch, envHandlers.cleanup);
  const vmProviders = new VmProviderRegistry(database);
  const forensics = new ForensicManagerService({
    database,
    identity,
    broker,
    provider: labProvider,
    audit,
  });
  const forensicHandlers = forensics.getExecutionHandlers();
  platformAdapter.bindForensicAcquisitionHandler(
    forensicHandlers.dispatch,
    forensicHandlers.cleanup,
  );
  const aiCredentials = new AiCredentialService({
    database,
    audit,
    safeStorage,
    env: process.env,
  });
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
  const authoredDefinitions = database.isReady() ? loadActiveAuthoredMissions(database) : [];
  const missionCatalogue = new MissionCatalogueService(
    mergeCatalogueWithAuthoredMissions(STARTER_MISSIONS, authoredDefinitions),
  );
  const academy = new AcademyService({ database, audit, logger });
  const missions = new MissionEngineService({
    database,
    catalogue: missionCatalogue,
    range,
    audit,
    logger,
    onMissionCompleted: () => {
      academy.syncMissionAchievements();
    },
  });
  const authoring = new MissionAuthoringService({
    database,
    engine: missions,
    bundledDefinitions: STARTER_MISSIONS,
    audit,
    logger,
  });
  intelligence.setAuthoringService(authoring);
  academy.bindMissionMetadataProviders({
    getCampaignMeta: () => {
      const byCampaign = new Map<string, { codename: string; missionIds: string[] }>();
      for (const c of missions.listCampaigns()) {
        byCampaign.set(c.id, {
          codename: c.codename,
          missionIds: c.stages.map((s) => s.missionId),
        });
      }
      return [...byCampaign.entries()].map(([campaignId, data]) => ({
        campaignId,
        codename: data.codename,
        missionIds: data.missionIds,
      }));
    },
    getTotalMissionsCount: () => missionCatalogue.getAllDefinitions().filter((d) => !d.retired).length,
  });
  executionBroker = broker;

  if (database.isReady()) {
    try {
      const reconciledCount = broker.reconcileOnStartup();
      if (reconciledCount > 0) {
        logger.warn(
          'broker',
          'startup-reconciled',
          `Reconciled ${reconciledCount} interrupted job(s) to cleanup_required.`,
        );
      }
    } catch (error) {
      logger.error(
        'broker',
        'startup-reconcile-error',
        error instanceof Error ? error.message : 'Failed to reconcile interrupted jobs.',
        { errorCode: 'DATABASE_ERROR' },
      );
    }

    try {
      missions.syncCatalog();
      academy.syncCurriculum();
      academy.syncMissionAchievements();
      const reconciledMissions = missions.reconcileOnStartup();
      if (reconciledMissions > 0) {
        logger.warn(
          'mission',
          'startup-reconciled',
          `Marked ${reconciledMissions} interrupted mission instance(s) recovery-required.`,
        );
      }
    } catch (error) {
      logger.error(
        'mission',
        'startup-sync-error',
        error instanceof Error ? error.message : 'Failed to sync mission catalogue or reconcile missions.',
        { errorCode: 'DATABASE_ERROR' },
      );
    }

    try {
      const reconciledOps = operations.reconcileOnStartup();
      const reconciledSessions = sessions.reconcileOnStartup();
      defensive.initialize();
      if (reconciledOps > 0 || reconciledSessions > 0) {
        logger.warn(
          'operations',
          'startup-reconciled',
          `Reconciled ${reconciledOps} interrupted operation(s) and ${reconciledSessions} stale lab session(s).`,
        );
      }
    } catch (error) {
      logger.error(
        'operations',
        'startup-reconcile-error',
        error instanceof Error ? error.message : 'Failed to reconcile operational runs or lab sessions.',
        { errorCode: 'DATABASE_ERROR' },
      );
    }

    try {
      const envRecon = await environments.reconcileOnStartup();
      if (envRecon.flaggedForRecovery > 0) {
        logger.warn(
          'environments',
          'startup-reconciled',
          `Flagged ${envRecon.flaggedForRecovery} interrupted environment(s) for recovery.`,
        );
      }
    } catch (error) {
      logger.error(
        'environments',
        'startup-reconcile-error',
        error instanceof Error ? error.message : 'Failed to reconcile environments on startup.',
        { errorCode: 'DATABASE_ERROR' },
      );
    }

    try {
      const forensicRecon = forensics.reconcileOnStartup();
      if (forensicRecon > 0) {
        logger.warn(
          'forensics',
          'startup-reconciled',
          `Reconciled ${forensicRecon} interrupted forensic acquisition job(s).`,
        );
      }
      const aiRecon = intelligence.reconcileOnStartup();
      if (aiRecon > 0) {
        logger.warn(
          'intelligence',
          'startup-reconciled',
          `Cancelled ${aiRecon} interrupted AI request(s) from prior run.`,
        );
      }
    } catch (error) {
      logger.error(
        'forensics',
        'startup-reconcile-error',
        error instanceof Error ? error.message : 'Failed to reconcile forensic jobs on startup.',
        { errorCode: 'DATABASE_ERROR' },
      );
    }
  }

  const bundlePaths = resolveBundlePaths(__dirname, app.getAppPath());

  const getWindowTrust = (): ExpectedWindowTrust | null => {
    if (!mainWindow || mainWindow.isDestroyed()) return null;
    return {
      expectedWebContentsId: mainWindow.webContents.id,
      expectedFilePath: bundlePaths.rendererIndexPath,
      expectedDevOrigin: devServerUrl,
    };
  };

  registerIpcHandlers(ipcMain, {
    database,
    settings,
    logger,
    broker,
    approvals,
    audit,
    range,
    missions,
    academy,
    authoring,
    toolRegistry,
    toolCapabilities,
    operations,
    sessions,
    defensive,
    environments,
    vmProviders,
    forensics,
    intelligence,
    getAppInfo: () => ({
      productName: 'KYJI CYBERLAB',
      pronunciation: 'KAIJI',
      version: app.getVersion(),
      phase: 'Phase 9 — Academy & Content Expansion',
      isPackaged: app.isPackaged,
      environment: isDev ? 'development' : 'production',
      platform: process.platform,
      arch: process.arch,
      electronVersion: process.versions.electron ?? 'unknown',
      nodeVersion: process.versions.node,
      chromiumVersion: process.versions.chrome ?? 'unknown',
      sqliteDriver: 'better-sqlite3',
    }),
    getSecurityBaseline: () => ({
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      cspActive,
      senderValidationEnabled: true,
    }),
    isConfigValid: () => configValid,
    getWindowTrust,
  });

  mainWindow = createMainWindow({
    bundlePaths,
    devServerUrl,
    logger,
    shouldConfirmClose: () => {
      if (!database.isReady()) return false;
      try {
        return settings.getSettings().confirmBeforeExit;
      } catch {
        return false;
      }
    },
  });

  mainWindow.on('close', (event) => {
    if (!database.isReady()) return;
    try {
      if (!settings.getSettings().confirmBeforeExit || !mainWindow) return;
      const response = dialog.showMessageBoxSync(mainWindow, {
        type: 'question',
        buttons: ['Cancel', 'Close KYJI CYBERLAB'],
        defaultId: 0,
        cancelId: 0,
        title: 'Confirm Exit',
        message: 'Close KYJI CYBERLAB?',
      });
      if (response === 0) {
        event.preventDefault();
      }
    } catch {
      // Allow closing if confirmation dialog cannot read settings.
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  await loadMainWindowContent(mainWindow, bundlePaths, devServerUrl);
}

process.on('unhandledRejection', (reason) => {
  const message = reason instanceof Error ? reason.message : String(reason);
  loggerService?.error('process', 'unhandled-rejection', message, { errorCode: 'INTERNAL_ERROR' });
});

process.on('uncaughtException', (error) => {
  loggerService?.error('process', 'uncaught-exception', error.message, {
    errorCode: 'INTERNAL_ERROR',
  });
});

app.whenReady().then(() => {
  void bootstrap().catch((error) => {
    const message = error instanceof Error ? error.message : 'Fatal startup error.';
    loggerService?.error('main', 'bootstrap-failed', message, { errorCode: 'INTERNAL_ERROR' });
    dialog.showErrorBox('KYJI CYBERLAB — Startup Error', message);
    app.quit();
  });

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      void bootstrap();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('before-quit', () => {
  executionBroker?.shutdown();
  executionBroker = null;
  databaseService?.close();
  databaseService = null;
  loggerService?.info('main', 'shutdown', 'KYJI CYBERLAB shutting down cleanly.');
});
