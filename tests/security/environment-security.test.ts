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
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 7 environment security invariants', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createSecHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'env-sec.jsonl'),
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
    const topologyInvalidations: string[] = [];
    const environments = new EnvironmentManagerService({
      database,
      provider,
      identity,
      scopePolicy,
      broker,
      audit,
      onTopologyMutated: (labId) => topologyInvalidations.push(labId),
    });
    const handlers = environments.getExecutionHandlers();
    platformAdapter.bindEnvironmentHandler(handlers.dispatch, handlers.cleanup);

    return { provider, environments, scopePolicy, topologyInvalidations };
  }

  it('rejects cross-lab target and network attachments', async () => {
    const { environments } = await createSecHarness();
    const envA = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-basic-web-app',
      name: 'Env A',
    });
    const envB = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-basic-web-app',
      name: 'Env B',
    });

    expect(() =>
      environments.topology.attachTargetToNetwork({
        environmentId: envA.id,
        targetId: envB.targets[0]!.targetId,
        networkId: envA.networks[0]!.id,
        ipAddress: '172.28.10.50',
      }),
    ).toThrow(/cross-lab/i);

    expect(() =>
      environments.topology.attachTargetToNetwork({
        environmentId: envA.id,
        targetId: envA.targets[0]!.targetId,
        networkId: envB.networks[0]!.id,
        ipAddress: '172.28.10.50',
      }),
    ).toThrow(/cross-lab/i);
  });

  it('rejects unauthorized multi-homing and disallowed roles (e.g. database)', async () => {
    const { environments } = await createSecHarness();
    const env = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-three-tier-web',
    });
    const dmz = env.networks.find((n) => n.segmentKey === 'dmz')!;
    const dataTier = env.networks.find((n) => n.segmentKey === 'data-tier')!;
    const dbTarget = env.targets.find((t) => t.role === 'database')!;
    const webTarget = env.targets.find((t) => t.role === 'web-server')!;

    // Without explicit authorization flag
    expect(() =>
      environments.topology.attachTargetToNetwork({
        environmentId: env.id,
        targetId: webTarget.targetId,
        networkId: dataTier.id,
        ipAddress: '172.28.21.99',
      }),
    ).toThrow(/multi-homing denied/i);

    // Even WITH flag, database role cannot be multi-homed
    expect(() =>
      environments.topology.attachTargetToNetwork({
        environmentId: env.id,
        targetId: dbTarget.targetId,
        networkId: dmz.id,
        ipAddress: '172.28.20.99',
        authorizeMultiHoming: true,
      }),
    ).toThrow(/not permitted to be multi-homed/i);
  });

  it('rejects overlapping subnets, public subnets, and :latest image tags on creation', async () => {
    const { environments } = await createSecHarness();

    expect(() =>
      environments.createEnvironment({
        name: 'Bad Overlap',
        networks: [
          { segmentKey: 'seg-a', name: 'Seg A', subnetCidr: '172.28.80.0/24', purpose: 'dmz' },
          { segmentKey: 'seg-b', name: 'Seg B', subnetCidr: '172.28.80.128/25', purpose: 'data-tier' },
        ],
        targets: [
          {
            name: 'host-1',
            targetType: 'linux-host',
            role: 'client',
            imageReference: 'kyji-local/linux-client:1.0.0',
            primarySegmentKey: 'seg-a',
            primaryIp: '172.28.80.10',
          },
        ],
      }),
    ).toThrow(/overlaps/i);

    expect(() =>
      environments.createEnvironment({
        name: 'Bad Latest Image',
        networks: [
          { segmentKey: 'seg-a', name: 'Seg A', subnetCidr: '172.28.81.0/24', purpose: 'dmz' },
        ],
        targets: [
          {
            name: 'host-1',
            targetType: 'linux-host',
            role: 'client',
            imageReference: 'alpine:latest',
            primarySegmentKey: 'seg-a',
            primaryIp: '172.28.81.10',
          },
        ],
      }),
    ).toThrow(/:latest/i);

    expect(() =>
      environments.createEnvironment({
        name: 'Bad Public Subnet',
        networks: [
          { segmentKey: 'pub', name: 'Pub', subnetCidr: '8.8.8.0/24', purpose: 'dmz' },
        ],
        targets: [
          {
            name: 'host-1',
            targetType: 'linux-host',
            role: 'client',
            imageReference: 'kyji-local/linux-client:1.0.0',
            primarySegmentKey: 'pub',
            primaryIp: '8.8.8.10',
          },
        ],
      }),
    ).toThrow(/private non-public/i);
  });

  it('enforces segment limits and bumps topology revision with invalidation when segments change', async () => {
    const { environments, topologyInvalidations } = await createSecHarness();
    const env = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-three-tier-web',
    });

    const revBefore = env.topologyRevision;
    expect(() =>
      environments.topology.addNetworkSegment({
        environmentId: env.id,
        segmentKey: 'monitoring',
        name: 'Monitoring',
        subnetCidr: '172.28.22.0/24',
        purpose: 'monitoring',
      }),
    ).toThrow(/segment limit|maxNetworks/i);
    expect(topologyInvalidations).toHaveLength(0);
    expect(environments.getEnvironmentDetail(env.id).topologyRevision).toBe(revBefore);

    const customEnv = environments.createEnvironment({
      name: 'Expandable Env',
      limits: {
        maxTargets: 4,
        maxNetworks: 3,
        maxTotalCpuCores: 2,
        maxTotalMemoryMb: 2048,
        maxTotalPids: 512,
        operationTimeoutMs: 60_000,
      },
      networks: [
        { segmentKey: 'dmz', name: 'DMZ', subnetCidr: '172.28.90.0/24', purpose: 'dmz' },
      ],
      targets: [
        {
          name: 'edge-1',
          targetType: 'linux-host',
          role: 'gateway',
          imageReference: 'kyji-local/linux-client:1.0.0',
          primarySegmentKey: 'dmz',
          primaryIp: '172.28.90.10',
        },
      ],
    });
    const customRevBefore = customEnv.topologyRevision;
    environments.topology.addNetworkSegment({
      environmentId: customEnv.id,
      segmentKey: 'monitoring',
      name: 'Monitoring',
      subnetCidr: '172.28.91.0/24',
      purpose: 'monitoring',
    });
    expect(environments.getEnvironmentDetail(customEnv.id).topologyRevision).toBeGreaterThan(
      customRevBefore,
    );
    expect(topologyInvalidations).toContain(customEnv.labId);
  });

  it('fails closed when attempting to provision with missing local images (zero auto-pull)', async () => {
    const { environments } = await createSecHarness();
    const env = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-basic-web-app',
    });

    const ticket = await environments.requestEnvironmentAction({
      environmentId: env.id,
      action: 'provision',
    });
    const outcome = await environments.confirmEnvironmentAction({
      environmentId: env.id,
      jobId: ticket.jobId,
      approvalId: ticket.approvalId,
      decision: 'grant',
    });
    expect(outcome.jobState).not.toBe('completed');
    expect(outcome.environment?.state).toBe('planned');
  });

  it('refuses environment lifecycle actions when ExecutionBroker scope is revoked', async () => {
    const { environments, scopePolicy } = await createSecHarness();
    const env = environments.createEnvironmentFromTemplate({
      templateId: 'tpl-basic-web-app',
    });

    scopePolicy.revokeLabScope(env.labId, 'test revocation');

    await expect(
      environments.requestEnvironmentAction({
        environmentId: env.id,
        action: 'provision',
      }),
    ).rejects.toThrow(/scope|policy|denied|revoked/i);
  });
});
