import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { DefensiveManagerService } from '@electron/defensive/defensive-manager.service';
import { MissionCatalogueService } from '@electron/mission/catalogue.service';
import { MissionEngineService } from '@electron/mission/mission-engine.service';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 6: Defensive security workflows (fixtures, live mock collection, investigations, response)', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createDefensiveHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);

    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'defensive.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'defensive.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
      logger,
    });
    openDbs.push(database);
    database.initialize();

    const audit = new SecurityAuditService(database, logger);
    const identity = new IdentityService(database, audit);
    const scopePolicy = new ScopePolicyService(database, identity, audit);
    const approvals = new ApprovalService(database, identity, audit);
    const supervisor = new JobSupervisor({ maxConcurrentJobs: 2 });
    const provider = new MockLabProvider();

    provider.localImages.set('alpine:3.20', {
      reference: 'alpine:3.20',
      presentLocally: true,
      digest: 'sha256:alpine123',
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

    const missions = new MissionEngineService({
      database,
      catalogue: new MissionCatalogueService(STARTER_MISSIONS),
      range,
      audit,
      logger,
      getProviderAvailability: () => provider.availability,
    });
    missions.syncCatalog();

    return {
      database,
      identity,
      scopePolicy,
      approvals,
      broker,
      provider,
      range,
      defensive,
      missions,
      audit,
    };
  }

  describe('Fixture Ingestion, Detection, Investigation & Mission Workflow', () => {
    it('executes complete brute-force triage drill using controlled fixture pack', async () => {
      const { defensive, missions } = await createDefensiveHarness();

      // 1. Verify available fixture packs
      const packs = defensive.listFixturePacks();
      expect(packs.length).toBe(3);
      const authPack = packs.find((p) => p.packId === 'auth-bruteforce-compromise');
      expect(authPack).toBeDefined();

      // 2. Ingest controlled fixture pack
      const loadSummary = defensive.loadFixturePack({
        packId: 'auth-bruteforce-compromise',
      });
      expect(loadSummary.status).toBe('completed');
      expect(loadSummary.executionTruth).toBe('simulated');
      expect(loadSummary.rawCount).toBe(authPack!.lineCount);
      expect(loadSummary.normalizedCount).toBeGreaterThan(0);

      // 3. Query ingested events
      const eventsPage = defensive.queryEvents({
        trustClassification: 'controlled-fixture',
        limit: 50,
      });
      expect(eventsPage.totalCount).toBe(authPack!.lineCount);
      expect(eventsPage.items.every((e) => e.trustClassification === 'controlled-fixture')).toBe(true);

      // 4. Run detection engine
      const runResult = defensive.runDetections();
      expect(runResult.rulesMatched).toBeGreaterThanOrEqual(2);

      const matchedRuleIds = runResult.outcomes
        .filter((o) => o.status === 'evaluated-matched')
        .map((o) => o.ruleId);
      expect(matchedRuleIds).toContain('rule-repeated-failed-auth');
      expect(matchedRuleIds).toContain('rule-auth-success-after-failures');
      expect(matchedRuleIds).toContain('rule-priv-esc-indicator');

      // 5. Re-running detections should update existing alerts without duplicating them
      const secondRun = defensive.runDetections();
      expect(secondRun.alertsCreated).toBe(0);
      expect(secondRun.alertsUpdated).toBeGreaterThanOrEqual(2);

      // 6. Review generated alerts
      const alerts = defensive.listAlerts();
      expect(alerts.length).toBeGreaterThanOrEqual(3);

      const criticalAlert = alerts.find((a) => a.ruleId === 'rule-auth-success-after-failures');
      expect(criticalAlert).toBeDefined();
      expect(criticalAlert?.severity).toBe('critical');
      expect(criticalAlert?.status).toBe('new');

      // 7. Transition alert: new -> acknowledged -> investigating
      const acked = defensive.transitionAlert({
        alertId: criticalAlert!.id,
        targetStatus: 'acknowledged',
        analystNote: 'Triaging clustered auth anomalies.',
      });
      expect(acked.status).toBe('acknowledged');

      const investigating = defensive.transitionAlert({
        alertId: criticalAlert!.id,
        targetStatus: 'investigating',
        analystNote: 'Promoted to active incident investigation.',
      });
      expect(investigating.status).toBe('investigating');

      // 8. Open investigation with linked alert
      const inv = defensive.createInvestigation({
        title: 'Unauthorized SSH Access & Sudo Elevation',
        summary: 'Investigation into repeated password failures followed by root escalation.',
        severity: 'critical',
        initialAlertId: criticalAlert!.id,
      });
      expect(inv.id).toBeDefined();
      expect(inv.status).toBe('open');
      expect(inv.linkedAlertCount).toBe(1);
      expect(inv.timeline.length).toBeGreaterThan(0);

      // 9. Add structured analyst findings
      const factFinding = defensive.addInvestigationFinding({
        investigationId: inv.id,
        kind: 'observed-fact',
        title: 'Clustered SSH Failures from 172.29.10.220',
        summary: 'Observed 7 consecutive failed password attempts for admin, root, and deploy.',
        linkedAlertIds: [criticalAlert!.id],
      });
      expect(factFinding.findings.length).toBe(1);

      const conclusionFinding = defensive.addInvestigationFinding({
        investigationId: inv.id,
        kind: 'analyst-conclusion',
        title: 'Compromised Deploy Account Used for Privilege Escalation',
        summary: 'Actor authenticated successfully as deploy and executed sudo bash within 15 seconds.',
      });
      expect(conclusionFinding.findings.length).toBe(2);

      // 10. Verify entity correlations and timeline epistemics
      const detail = defensive.getInvestigationDetail(inv.id);
      expect(detail.correlations.length).toBeGreaterThan(0);
      const ipCorrelation = detail.correlations.find((c) => c.basis === 'shared-source-identity');
      expect(ipCorrelation).toBeDefined();

      const timelineKinds = new Set(detail.timeline.map((t) => t.epistemicKind));
      expect(timelineKinds.has('observed-fact')).toBe(true);
      expect(timelineKinds.has('analyst-conclusion')).toBe(true);

      // 11. Complete starter mission mission-defensive-bruteforce-triage end-to-end
      const activeMission = missions.startMission({ missionId: 'mission-defensive-bruteforce-triage' });
      expect(activeMission.missionId).toBe('mission-defensive-bruteforce-triage');

      // Objective 1: ingest and detect brute-force
      const obj1Res = missions.submitChallenge({
        instanceId: activeMission.id,
        objectiveId: 'obj-def-bf-ingest',
        submission: { interactionType: 'defensive-triage-check' },
      });
      expect(obj1Res.validation.verdict).toBe('verified');

      // Objective 2: triage alert and record investigation finding
      const obj2Res = missions.submitChallenge({
        instanceId: activeMission.id,
        objectiveId: 'obj-def-bf-triage',
        submission: { interactionType: 'defensive-triage-check' },
      });
      expect(obj2Res.validation.verdict).toBe('verified');
      expect(obj2Res.instance.state).toBe('completed');
    });
  });

  describe('Live Container Telemetry Collection & Response Actions', () => {
    it('collects live container telemetry through ExecutionBroker and runs approval-gated containment', async () => {
      const { identity, range, scopePolicy, defensive, provider } =
        await createDefensiveHarness();

      // Configure provider to return structured telemetry for defensive collector scripts
      provider.scopedHandler = async (req) => {
        const scriptName = req.argv[3] ?? '';
        if (scriptName === 'kyji-collect-auth' || scriptName === 'kyji-collect-ssh') {
          return {
            ok: true,
            executionTruth: 'real',
            exitCode: 0,
            stdout: [
              'KYJI_SRC|/var/log/auth.log',
              'Mar 14 11:00:01 web-target sshd[102]: Failed password for invalid user tester from 172.29.10.99 port 41200 ssh2',
              'Mar 14 11:00:05 web-target sshd[105]: Accepted password for labuser from 172.29.10.99 port 41202 ssh2',
            ].join('\n'),
            stderr: '',
            truncated: false,
            timedOut: false,
            cancelled: false,
          };
        }
        if (scriptName === 'kyji-collect-net') {
          return {
            ok: true,
            executionTruth: 'real',
            exitCode: 0,
            stdout: [
              'KYJI_SRC|ss-net',
              'tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* (("nginx",pid=55,fd=6))',
              'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* (("node",pid=120,fd=8))',
            ].join('\n'),
            stderr: '',
            truncated: false,
            timedOut: false,
            cancelled: false,
          };
        }
        if (req.argv[3] === 'kyji-recheck-service') {
          return {
            ok: true,
            executionTruth: 'real',
            exitCode: 0,
            stdout: 'KYJI_PORT_OPEN|80\n',
            stderr: '',
            truncated: false,
            timedOut: false,
            cancelled: false,
          };
        }
        return {
          ok: true,
          executionTruth: 'real',
          exitCode: 0,
          stdout: 'KYJI_OK\n',
          stderr: '',
          truncated: false,
          timedOut: false,
          cancelled: false,
        };
      };

      // 1. Create, provision, and start an isolated lab
      const lab = await range.createLab({
        name: 'Live Defensive Test Range',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 'web-target',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.15',
            allowedPorts: [80],
          },
        ],
      });
      const target = lab.targets[0]!;

      // Provision lab
      const provTicket = await range.requestLabAction(lab.id, 'provision');
      await range.confirmAndExecuteLabAction({
        jobId: provTicket.jobId,
        approvalId: provTicket.approvalId,
        decision: 'grant',
      });

      // Start lab
      const startTicket = await range.requestLabAction(lab.id, 'start');
      await range.confirmAndExecuteLabAction({
        jobId: startTicket.jobId,
        approvalId: startTicket.approvalId,
        decision: 'grant',
      });

      // Grant defensive-query and inspect operations to lab scope
      scopePolicy.setLabScope({
        labId: lab.id,
        allowedTargetIds: [target.id],
        allowedOperations: ['lab-lifecycle', 'defensive-query', 'inspect'],
        allowedCidrs: ['172.29.10.0/24'],
        allowedPorts: [80],
      });

      // 2. Collect container telemetry for ssh-auth-events
      const runSummary = await defensive.collectFromTarget({
        labId: lab!.id,
        targetId: target.id,
        sourceType: 'ssh-auth-events',
        maxLines: 50,
      });
      expect(runSummary.status).toBe('completed');
      expect(runSummary.executionTruth).toBe('real');
      expect(runSummary.rawCount).toBe(2);
      expect(runSummary.normalizedCount).toBe(2);

      // Verify collected events in store
      const events = defensive.queryEvents({ labId: lab!.id });
      expect(events.totalCount).toBe(2);
      expect(events.items[0]?.trustClassification).toBe('real-lab-telemetry');

      // 3. Collect KYJI SQLite operational/audit telemetry
      const kyjiColSummary = defensive.collectKyjiTelemetry({ labId: lab!.id });
      expect(kyjiColSummary.status).toBe('completed');
      expect(kyjiColSummary.normalizedCount).toBeGreaterThan(0);

      // 4. Test Response Workflow: inspect-target-state
      const inspectTicket = await defensive.requestResponseAction({
        labId: lab!.id,
        targetId: target.id,
        action: 'inspect-target-state',
        rationale: 'Checking running container isolation before containment.',
      });
      expect(inspectTicket.action).toBe('inspect-target-state');
      expect(inspectTicket.riskLevel).toBe('low');

      const inspectRecord = await defensive.confirmResponseAction({
        actionRecordId: inspectTicket.actionRecordId,
        jobId: inspectTicket.jobId,
        approvalId: inspectTicket.approvalId,
        decision: 'grant',
      });
      expect(inspectRecord.status).toBe('completed');
      expect(inspectRecord.resultingStateVerified).toBe(true);
      expect(inspectRecord.verificationDetail).toContain('state="running"');
      expect(inspectRecord.verificationDetail).toContain('isolation=verified');

      // 5. Test Response Workflow: recheck-service
      const recheckTicket = await defensive.requestResponseAction({
        labId: lab!.id,
        targetId: target.id,
        action: 'recheck-service',
        servicePort: 80,
        rationale: 'Verifying web service status.',
      });
      const recheckRecord = await defensive.confirmResponseAction({
        actionRecordId: recheckTicket.actionRecordId,
        jobId: recheckTicket.jobId,
        approvalId: recheckTicket.approvalId,
        decision: 'grant',
      });
      expect(recheckRecord.status).toBe('completed');
      expect(recheckRecord.verificationDetail).toContain('OPEN');

      // 6. Test Response Workflow: record-containment-decision
      const decisionTicket = await defensive.requestResponseAction({
        labId: lab!.id,
        targetId: target.id,
        action: 'record-containment-decision',
        rationale: 'Containment justified based on confirmed malicious SSH logins.',
      });
      const decisionRecord = await defensive.confirmResponseAction({
        actionRecordId: decisionTicket.actionRecordId,
        jobId: decisionTicket.jobId,
        approvalId: decisionTicket.approvalId,
        decision: 'grant',
      });
      expect(decisionRecord.status).toBe('completed');
      expect(decisionRecord.executionTruth).toBe('not-executed');

      // 7. Test Response Workflow: stop-lab-target (High risk containment)
      const stopTicket = await defensive.requestResponseAction({
        labId: lab!.id,
        targetId: target.id,
        action: 'stop-lab-target',
        rationale: 'Stopping compromised container web-target.',
      });
      expect(stopTicket.riskLevel).toBe('high');

      const stopRecord = await defensive.confirmResponseAction({
        actionRecordId: stopTicket.actionRecordId,
        jobId: stopTicket.jobId,
        approvalId: stopTicket.approvalId,
        decision: 'grant',
      });
      expect(stopRecord.status).toBe('completed');
      expect(stopRecord.resultingStateVerified).toBe(true);
      expect(stopRecord.verificationDetail).toContain('Stopped target');

      // Verify identity state updated to stopped
      const postStopTarget = identity.getTarget(target.id);
      expect(postStopTarget?.lifecycleState).toBe('stopped');
    });
  });
});
