import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DetectionRuleDefinitionSchema,
} from '@shared/contracts/defensive';
import { ApprovalService } from '@electron/execution/approval.service';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { ExecutionBroker } from '@electron/execution/broker.service';
import { IdentityService } from '@electron/execution/identity.service';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { JobSupervisor } from '@electron/execution/supervision.service';
import { DefensiveManagerService } from '@electron/defensive/defensive-manager.service';
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { RangeLifecycleExecutionAdapter } from '@electron/range/range-execution-adapter';
import { RangeManagerService } from '@electron/range/range-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 6: Defensive security boundaries and integrity controls', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createDefensiveSecurityHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);

    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'defensive-sec.jsonl'),
      minLevel: 'debug',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'defensive-sec.sqlite'),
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

    return {
      database,
      identity,
      scopePolicy,
      approvals,
      broker,
      provider,
      range,
      defensive,
      audit,
    };
  }

  describe('Host Isolation & Default-Deny Collection Boundaries', () => {
    it('permanently rejects windows-event-log collection without reading host event logs', async () => {
      const { defensive, range } = await createDefensiveSecurityHarness();

      const lab = await range.createLab({
        name: 'Sec Lab',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 'target-1',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.10',
            allowedPorts: [],
          },
        ],
      });
      const target = lab.targets[0]!;

      await expect(
        defensive.collectFromTarget({
          labId: lab.id,
          targetId: target.id,
          sourceType: 'windows-event-log',
        }),
      ).rejects.toThrow(/Windows Event Log collection is unsupported in Phase 6/);

      // Verify source registry lists windows-event-log as unsupportedInPhase6: true
      const specs = defensive.listSourceDefinitions();
      const winSpec = specs.find((s) => s.sourceType === 'windows-event-log');
      expect(winSpec).toBeDefined();
      expect(winSpec?.supportedInPhase6).toBe(false);
      expect(winSpec?.scopeKind).toBe('unsupported-os');
    });

    it('denies container telemetry collection on a lab that lacks defensive-query scope', async () => {
      const { defensive, range } = await createDefensiveSecurityHarness();

      const lab = await range.createLab({
        name: 'Sec Scope Lab',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 'target-auth',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.12',
            allowedPorts: [],
          },
        ],
      });
      const target = lab.targets[0]!;

      // Provision & start lab (default scope only allows lab-lifecycle)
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

      // Without explicit defensive-query scope granted, submitJob must fail closed under policy
      await expect(
        defensive.collectFromTarget({
          labId: lab.id,
          targetId: target.id,
          sourceType: 'ssh-auth-events',
        }),
      ).rejects.toThrow(/Operation category "defensive-query" is not allowlisted/);
    });

    it('refuses collection on stopped or non-existent containers', async () => {
      const { defensive, range } = await createDefensiveSecurityHarness();

      const lab = await range.createLab({
        name: 'Draft Lab',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 'draft-target',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.14',
            allowedPorts: [],
          },
        ],
      });
      const target = lab.targets[0]!;

      // Lab is in 'draft' state, target is not running
      await expect(
        defensive.collectFromTarget({
          labId: lab.id,
          targetId: target.id,
          sourceType: 'ssh-auth-events',
        }),
      ).rejects.toThrow(/Live collection requires running lab/);
    });
  });

  describe('Zero Autonomous Remediation & Single-Use Approval Gates', () => {
    it('permanently rejects runtime network detachment (isolate-lab-target) as unavailable', async () => {
      const { defensive, range } = await createDefensiveSecurityHarness();

      const lab = await range.createLab({
        name: 'Isolate Lab',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 'target-iso',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.20',
            allowedPorts: [],
          },
        ],
      });
      const target = lab.targets[0]!;

      const capabilities = await defensive.listResponseCapabilities(lab.id, target.id);
      const isoCap = capabilities.find((c) => c.action === 'isolate-lab-target');
      expect(isoCap?.availability).toBe('unavailable');
      expect(isoCap?.reason).toContain('DockerLabProvider creates isolated internal networks at provision time');

      await expect(
        defensive.requestResponseAction({
          labId: lab.id,
          targetId: target.id,
          action: 'isolate-lab-target',
          rationale: 'Testing network quarantine refusal',
        }),
      ).rejects.toThrow(/Runtime network detachment \("isolate-lab-target"\) is unavailable in Phase 6/);
    });

    it('rejects confirmation with mismatched approval or job ID', async () => {
      const { defensive, range, scopePolicy } = await createDefensiveSecurityHarness();

      const lab = await range.createLab({
        name: 'Approval Mismatch Lab',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 'target-1',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.30',
            allowedPorts: [],
          },
        ],
      });
      const target = lab.targets[0]!;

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

      scopePolicy.setLabScope({
        labId: lab.id,
        allowedTargetIds: [target.id],
        allowedOperations: ['lab-lifecycle', 'defensive-query'],
        allowedCidrs: ['172.29.10.0/24'],
        allowedPorts: [],
      });

      const ticket = await defensive.requestResponseAction({
        labId: lab.id,
        targetId: target.id,
        action: 'record-containment-decision',
        rationale: 'Checking approval mismatch rejection',
      });

      await expect(
        defensive.confirmResponseAction({
          actionRecordId: ticket.actionRecordId,
          jobId: 'wrong-job-id',
          approvalId: ticket.approvalId,
          decision: 'grant',
        }),
      ).rejects.toThrow(/Provided job\/approval IDs do not match the response action record/);
    });

    it('rejects re-use of an already confirmed or denied approval token', async () => {
      const { defensive, range, scopePolicy } = await createDefensiveSecurityHarness();

      const lab = await range.createLab({
        name: 'Single Use Lab',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 'target-1',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.32',
            allowedPorts: [],
          },
        ],
      });
      const target = lab.targets[0]!;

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

      scopePolicy.setLabScope({
        labId: lab.id,
        allowedTargetIds: [target.id],
        allowedOperations: ['lab-lifecycle', 'defensive-query'],
        allowedCidrs: ['172.29.10.0/24'],
        allowedPorts: [],
      });

      const ticket = await defensive.requestResponseAction({
        labId: lab.id,
        targetId: target.id,
        action: 'record-containment-decision',
        rationale: 'Auditing containment decision for single use test',
      });

      // First confirmation succeeds
      const confirmed = await defensive.confirmResponseAction({
        actionRecordId: ticket.actionRecordId,
        jobId: ticket.jobId,
        approvalId: ticket.approvalId,
        decision: 'grant',
      });
      expect(confirmed.status).toBe('completed');

      // Attempting to confirm a second time fails closed
      await expect(
        defensive.confirmResponseAction({
          actionRecordId: ticket.actionRecordId,
          jobId: ticket.jobId,
          approvalId: ticket.approvalId,
          decision: 'grant',
        }),
      ).rejects.toThrow(/already in terminal state/);
    });
  });

  describe('Cross-Lab Link Denial (CROSS_LAB_LINK_DENIED)', () => {
    it('prohibits linking an alert from Lab A into an investigation scoped to Lab B', async () => {
      const { defensive, range } = await createDefensiveSecurityHarness();

      const labA = await range.createLab({
        name: 'Lab Alpha',
        subnetCidr: '172.29.10.0/24',
        targets: [
          {
            name: 't1',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.10.10',
            allowedPorts: [],
          },
        ],
      });
      const labB = await range.createLab({
        name: 'Lab Beta',
        subnetCidr: '172.29.20.0/24',
        targets: [
          {
            name: 't2',
            targetType: 'container',
            imageReference: 'alpine:3.20',
            ipAddress: '172.29.20.10',
            allowedPorts: [],
          },
        ],
      });

      // Ingest fixture into Lab A
      defensive.loadFixturePack({ packId: 'auth-bruteforce-compromise', labId: labA.id });
      defensive.runDetections({ labId: labA.id });

      const labAAlerts = defensive.listAlerts({ labId: labA.id });
      expect(labAAlerts.length).toBeGreaterThan(0);
      const alertA = labAAlerts[0]!;

      // Attempt to open investigation for Lab B with initial alert from Lab A
      expect(() =>
        defensive.createInvestigation({
          labId: labB.id,
          title: 'Cross-Lab Attack Triage',
          initialAlertId: alertA.id,
        }),
      ).toThrow(/Cannot link an alert from a different lab or fixture scope/);

      // Create valid investigation for Lab B
      const invB = defensive.createInvestigation({
        labId: labB.id,
        title: 'Lab Beta Investigation',
      });

      // Attempt to link alert from Lab A into Lab B investigation
      expect(() =>
        defensive.linkInvestigationItem({
          investigationId: invB.id,
          alertId: alertA.id,
        }),
      ).toThrow(/Cross-lab alert linking is prohibited/);
    });
  });

  describe('Non-Executable Detection Rule Schema Integrity', () => {
    it('rejects rules with arbitrary code injection or unsupported operators', () => {
      // Reject attempt to include executable scripts or eval fields
      const maliciousRule = {
        id: 'rule-exploit',
        version: '1.0.0',
        name: 'Malicious Injected Rule',
        description: 'Attempts code injection',
        severity: 'high',
        category: 'authentication',
        kind: 'field-match',
        provenance: 'user-configured',
        enabled: true,
        requiredSources: ['ssh-auth-events'],
        requiredCategories: ['authentication'],
        windowSeconds: 60,
        thresholdCount: 1,
        groupByField: 'sourceIp',
        predicates: [
          {
            field: 'category',
            op: 'eq',
            value: 'authentication',
          },
        ],
        explanationTemplate: 'Matched repeated authentication events for review.',
        remediationGuidance: 'Verify source IP and review target auth logs.',
        falsePositiveNotes: 'May trigger during scheduled credential rotation.',
        updatedAt: '2026-03-14T00:00:00.000Z',
        script: 'console.log("pwned")', // Illegal key
      };

      // Strict Zod schema rejects unknown executable keys outright
      expect(() => DetectionRuleDefinitionSchema.parse(maliciousRule)).toThrow(/Unrecognized key/);

      // Reject invalid operator
      const invalidOpRule = {
        ...maliciousRule,
        predicates: [{ field: 'category', op: 'eval-regex', value: '.*' }],
      };
      delete (invalidOpRule as Record<string, unknown>)['script'];

      expect(() => DetectionRuleDefinitionSchema.parse(invalidOpRule)).toThrow();
    });
  });
});
