import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { EnvironmentManagerService } from '@electron/environments/environment-manager.service';
import {
  HyperVProvider,
  VirtualBoxProvider,
  VmProviderRegistry,
} from '@electron/environments/vm-providers';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 7 environment lifecycle, rollback, reconciliation, and optional VM providers', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createEnvHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'env.jsonl'),
      minLevel: 'info',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'kyji.db'),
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
    const environments = new EnvironmentManagerService({
      database,
      provider,
      identity,
      scopePolicy,
      broker,
      audit,
    });
    const handlers = environments.getExecutionHandlers();
    platformAdapter.bindEnvironmentHandler(handlers.dispatch, handlers.cleanup);

    // Seed local images required by tpl-three-tier-web (zero auto-pull!)
    for (const ref of [
      'kyji-local/linux-web:1.0.0',
      'kyji-local/linux-app:1.0.0',
      'kyji-local/linux-db:1.0.0',
    ]) {
      provider.localImages.set(ref, {
        reference: ref,
        presentLocally: true,
        digest: 'sha256:0000111122223333',
        sizeBytes: 1024,
      });
    }

    return { database, provider, environments, broker, identity, scopePolicy };
  }

  async function runApproved(
    environments: EnvironmentManagerService,
    envId: string,
    action: 'provision' | 'start' | 'pause' | 'resume' | 'stop' | 'restart-target' | 'remove',
    targetId?: string,
  ) {
    const ticket = await environments.requestEnvironmentAction({
      environmentId: envId,
      action,
      ...(targetId ? { targetId } : {}),
    });
    return environments.confirmEnvironmentAction({
      environmentId: envId,
      jobId: ticket.jobId,
      approvalId: ticket.approvalId,
      decision: 'grant',
    });
  }

  it('provisions, starts, verifies, pauses, resumes, restarts target, stops, and removes a 3-tier environment', async () => {
    const { environments, provider } = await createEnvHarness();
    const env = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-three-tier-web',
      name: 'Three-Tier Integration',
    });
    expect(env.state).toBe('planned');
    expect(env.networks).toHaveLength(2);
    expect(env.targets).toHaveLength(3);
    expect(env.commRules.some((r) => r.enforcementMode === 'docker-segment-isolation')).toBe(true);
    expect(env.commRules.some((r) => r.enforcementMode === 'policy-only-unverified')).toBe(true);

    const provOutcome = await runApproved(environments, env.id, 'provision');
    expect(provOutcome.environment?.state).toBe('stopped');
    expect(provider.networks.size).toBe(2);
    expect(provider.containers.size).toBe(3);

    const startOutcome = await runApproved(environments, env.id, 'start');
    expect(startOutcome.environment?.state).toBe('ready');
    expect(startOutcome.environment?.verificationStatus).toBe('verified');

    const detail = environments.getEnvironmentDetail(env.id);
    const appTarget = detail.targets.find((t) => t.role === 'app-server')!;
    expect(appTarget.multiHomedAuthorized).toBe(true);
    expect(appTarget.attachedNetworkIds).toHaveLength(2);
    expect(environments.verifyTargetInEnvironment(env.id, appTarget.targetId)).toBe(true);

    const pauseOutcome = await runApproved(environments, env.id, 'pause');
    expect(pauseOutcome.jobState).toBe('completed');

    const resumeOutcome = await runApproved(environments, env.id, 'resume');
    expect(resumeOutcome.jobState).toBe('completed');

    const restartOutcome = await runApproved(environments, env.id, 'restart-target', appTarget.targetId);
    expect(restartOutcome.jobState).toBe('completed');

    const stopOutcome = await runApproved(environments, env.id, 'stop');
    expect(stopOutcome.environment?.state).toBe('stopped');

    const rmOutcome = await runApproved(environments, env.id, 'remove');
    expect(rmOutcome.jobState).toBe('completed');
    expect(provider.containers.size).toBe(0);
    expect(provider.networks.size).toBe(0);
  });

  it('rolls back ONLY resources created in a failed provisioning run and preserves unowned resources', async () => {
    const { environments, provider } = await createEnvHarness();

    // Seed an unrelated user-owned network and container that must NEVER be touched
    provider.networks.set('foreign_net', {
      providerNetworkId: 'foreign_net',
      name: 'user-personal-net',
      driver: 'bridge',
      internal: false,
      subnetCidr: '192.168.50.0/24',
      labels: {},
    });

    const env = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-three-tier-web',
    });

    // Fail on the 2nd container creation
    provider.failOn.createTargetCallNumber = 2;
    provider.failOn.createTarget = new Error('Simulated container create failure');

    const outcome = await runApproved(environments, env.id, 'provision');
    expect(outcome.environment?.state).toBe('failed');
    expect(provider.containers.size).toBe(0);
    // Only foreign_net remains — all KYJI-created networks rolled back cleanly
    expect(provider.networks.size).toBe(1);
    expect(provider.networks.has('foreign_net')).toBe(true);

    const detail = environments.getEnvironmentDetail(env.id);
    expect(detail.provisioningRuns[0]?.rollbackStatus).toBe('verified');
  });

  it('flags interrupted provisioning environments into recovery-required on startup reconciliation', async () => {
    const { database, environments } = await createEnvHarness();
    const env = environments.createEnvironmentFromTemplate({ templateId: 'tpl-basic-web-app' });
    database
      .getConnection()
      .prepare("UPDATE environments SET state = 'provisioning' WHERE id = ?")
      .run(env.id);

    const report = await environments.reconcileOnStartup();
    expect(report.flaggedForRecovery).toBe(1);
    expect(environments.getEnvironmentDetail(env.id).state).toBe('recovery-required');
  });

  it('reports optional Hyper-V and VirtualBox honestly without blocking Docker environments', async () => {
    const { database } = await createEnvHarness();

    const hyperVLinux = new HyperVProvider({ platform: 'linux' });
    const hvStatus = await hyperVLinux.inspectStatus();
    expect(hvStatus.optional).toBe(true);
    expect(hvStatus.availability).toBe('unsupported');
    expect(hvStatus.platformSupported).toBe(false);
    expect(hvStatus.capabilities.autoInstall).toBe(false);

    const vboxMissing = new VirtualBoxProvider({
      platform: 'linux',
      exec: async () => ({ ok: false, stdout: '', stderr: '', errorCode: 'ENOENT', errorMessage: 'not found' }),
    });
    const vboxStatus = await vboxMissing.inspectStatus();
    expect(vboxStatus.availability).toBe('unavailable');
    expect(vboxStatus.capabilities.autoDownloadImages).toBe(false);

    const vboxAvailable = new VirtualBoxProvider({
      platform: 'win32',
      exec: async (_exe, args) => {
        if (args[0] === '--version') {
          return { ok: true, stdout: '7.0.18r162988\n', stderr: '' };
        }
        return { ok: true, stdout: '"lab-vm" {12345678-1234-1234-1234-1234567890ab}\n', stderr: '' };
      },
    });
    const registry = new VmProviderRegistry(database, [hyperVLinux, vboxAvailable]);
    const refreshed = await registry.refreshAll();
    expect(refreshed).toHaveLength(2);
    expect(refreshed[1]?.availability).toBe('available');
    expect(refreshed[1]?.registeredVmCount).toBe(1);
    expect(refreshed[1]?.capabilities.lifecycleControl).toBe('unsupported');
    expect(registry.listCached()).toHaveLength(2);
  });
});
