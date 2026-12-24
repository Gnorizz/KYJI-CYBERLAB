import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { MissionCatalogueService } from '@electron/mission/catalogue.service';
import { MissionEngineService } from '@electron/mission/mission-engine.service';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('MissionEngineService integration', () => {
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
      logFilePath: path.join(ws.dir, 'logs', 'mission.jsonl'),
      minLevel: 'info',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'mission.sqlite'),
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
    provider.localImages.set('kyji-local/web-sandbox:1.0.0', {
      reference: 'kyji-local/web-sandbox:1.0.0',
      presentLocally: true,
      digest: 'sha256:' + 'a'.repeat(64),
      sizeBytes: 1024 * 1024,
    });
    const rangeAdapter = new RangeLifecycleExecutionAdapter(provider);
    const broker = new ExecutionBroker({
      database,
      identity,
      scopePolicy,
      approvals,
      supervisor,
      audit,
      adapter: rangeAdapter,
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

    return { database, audit, provider, range, missions };
  }

  it('completes a fixture-only mission end-to-end, unlocks prerequisites, applies hint penalty, and preserves history on reset', async () => {
    const { missions, audit } = await createHarness();

    // Prerequisite-gated mission must be blocked initially.
    const initialCat = missions.listCatalogue();
    const authItem = initialCat.find((m) => m.id === 'mission-auth-log-investigation')!;
    expect(authItem.availability).toBe('prerequisites-incomplete');
    expect(() => missions.startMission({ missionId: authItem.id })).toThrow(/Prerequisites/i);

    // Start introductory fixture mission.
    const inst = missions.startMission({ missionId: 'mission-intro-isolation-triage' });
    expect(inst.state).toBe('running');
    expect(inst.objectives[0]?.state).toBe('available');
    expect(inst.objectives[1]?.state).toBe('locked');

    // Locked objective submission must fail.
    expect(() =>
      missions.submitChallenge({
        instanceId: inst.id,
        objectiveId: 'obj-hardening-flags',
        submission: {
          interactionType: 'multi-choice',
          selectedOptionIds: ['opt-priv-true', 'opt-sock-mount'],
        },
      }),
    ).toThrow(/locked/i);

    // Reveal hint (-5 pts).
    const hintRes = missions.revealHint({ instanceId: inst.id, hintId: 'hint-iso-1' });
    expect(hintRes.hint.revealed).toBe(true);
    expect(hintRes.hint.content).toBeTruthy();

    // Complete primary objective 1 (unlocks 2 & 3).
    const r1 = missions.submitChallenge({
      instanceId: inst.id,
      objectiveId: 'obj-isolation-violation',
      submission: {
        interactionType: 'config-inspection',
        selectedOptionId: 'opt-wildcard-bind',
      },
    });
    expect(r1.validation.verdict).toBe('verified');
    expect(r1.instance.objectives[1]?.state).toBe('available');

    // Complete primary objective 2 -> mission completes (40 + 40 + 10 bonus - 5 hint = 85 >= 70).
    const r2 = missions.submitChallenge({
      instanceId: inst.id,
      objectiveId: 'obj-hardening-flags',
      submission: {
        interactionType: 'multi-choice',
        selectedOptionIds: ['opt-priv-true', 'opt-sock-mount'],
      },
    });
    expect(r2.instance.state).toBe('completed');
    expect(r2.instance.score?.finalScore).toBe(85);
    expect(r2.instance.score?.hintDeductions).toBe(5);
    expect(r2.instance.score?.evidenceBonus).toBe(10);

    // Prerequisite-gated mission is now available!
    const afterCat = missions.listCatalogue();
    const authAfter = afterCat.find((m) => m.id === 'mission-auth-log-investigation')!;
    expect(authAfter.availability).toBe('available');

    // Resetting preserves completed history and creates a brand new attempt.
    const nextAttempt = missions.resetMission(inst.id);
    expect(nextAttempt.id).not.toBe(inst.id);
    const history = missions.listHistory({ missionId: 'mission-intro-isolation-triage' });
    expect(history).toHaveLength(2);
    expect(history.some((h) => h.id === inst.id && h.state === 'completed')).toBe(true);

    // Audit events emitted.
    const events = audit.list({ limit: 50 });
    expect(events.some((e) => e.eventType === 'mission.started')).toBe(true);
    expect(events.some((e) => e.eventType === 'mission.completed')).toBe(true);
    expect(events.some((e) => e.eventType === 'mission.reset')).toBe(true);
  });

  it('integrates docker-lab mission with RangeManagerService (test-only MockLabProvider) and refuses when Docker is unavailable', async () => {
    const { provider, range, missions } = await createHarness();

    // Unavailable provider must fail honestly.
    provider.availability = 'unavailable';
    expect(() =>
      missions.startMission({ missionId: 'mission-docker-isolation-verify' }),
    ).toThrow(/unavailable/i);

    // Available provider creates a DRAFT lab (zero auto-provision/pull).
    provider.availability = 'available';
    const inst = missions.startMission({ missionId: 'mission-docker-isolation-verify' });
    expect(inst.labId).toBeTruthy();
    expect(inst.labStatusSummary?.lifecycleState).toBe('draft');

    // Pass objective 1.
    const r1 = missions.submitChallenge({
      instanceId: inst.id,
      objectiveId: 'obj-docker-preflight',
      submission: {
        interactionType: 'single-choice',
        selectedOptionId: 'opt-approval-gated',
      },
    });
    expect(r1.validation.verdict).toBe('verified');

    // Live lab validation while still draft returns inconclusive (never fakes running!).
    const rDraft = missions.submitChallenge({
      instanceId: inst.id,
      objectiveId: 'obj-docker-live-verify',
      submission: { interactionType: 'lab-state-check' },
    });
    expect(rDraft.validation.verdict).toBe('inconclusive');

    // Provision + Start via approval-gated RangeManagerService / ExecutionBroker.
    const provTicket = await range.requestLabAction(inst.labId!, 'provision');
    await range.confirmAndExecuteLabAction({
      jobId: provTicket.jobId,
      approvalId: provTicket.approvalId,
      decision: 'grant',
    });
    const startTicket = await range.requestLabAction(inst.labId!, 'start');
    await range.confirmAndExecuteLabAction({
      jobId: startTicket.jobId,
      approvalId: startTicket.approvalId,
      decision: 'grant',
    });

    // Now trusted main-process metadata validation passes!
    const rVerified = missions.submitChallenge({
      instanceId: inst.id,
      objectiveId: 'obj-docker-live-verify',
      submission: { interactionType: 'lab-state-check' },
    });
    expect(rVerified.validation.verdict).toBe('verified');
    expect(rVerified.instance.state).toBe('completed');
    expect(rVerified.instance.evidence.some((e) => e.trustClass === 'trusted-lab-metadata')).toBe(
      true,
    );
  });

  it('reconciles interrupted missions and missing linked labs to recovery-required on startup', async () => {
    const { database, missions } = await createHarness();
    const inst = missions.startMission({ missionId: 'mission-intro-isolation-triage' });

    // Simulate crash mid-validation.
    database
      .getConnection()
      .prepare("UPDATE mission_instances SET state = 'validating' WHERE id = ?")
      .run(inst.id);

    const reconciled = missions.reconcileOnStartup();
    expect(reconciled).toBe(1);
    const after = missions.getInstanceDetail(inst.id);
    expect(after.state).toBe('recovery-required');
    expect(after.recoveryDetail).toContain('validating');
  });
});
