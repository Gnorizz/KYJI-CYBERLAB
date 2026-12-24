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
import { PlatformExecutionAdapter } from '@electron/operations/platform-execution-adapter';
import { ForensicManagerService } from '@electron/forensics/forensic-manager.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 8 forensic investigation lifecycle & brokered acquisition integration', () => {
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
      logFilePath: path.join(ws.dir, 'logs', 'for-int.jsonl'),
      minLevel: 'info',
      maxRecentEntries: 100,
      maxFileBytes: 1024 * 1024,
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'for-int.sqlite'),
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
    provider.localImages.set('alpine:3.20.3', {
      reference: 'alpine:3.20.3',
      presentLocally: true,
      digest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      sizeBytes: 8_000_000,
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
    const forensics = new ForensicManagerService({
      database,
      identity,
      broker,
      provider,
      audit,
    });
    const fh = forensics.getExecutionHandlers();
    platformAdapter.bindForensicAcquisitionHandler(fh.dispatch, fh.cleanup);

    return { database, identity, scopePolicy, range, forensics, provider };
  }

  it('loads corporate case pack, correlates IOCs, builds timeline, records finding, and exports JSON & PDF reports', async () => {
    const { forensics } = await setup();
    const detail = forensics.loadCasePack('pack-black-ledger', 'local-user');

    expect(detail.summary.organisation).toBe('Meridian Financial Group');
    expect(detail.evidence.length).toBeGreaterThanOrEqual(2);
    expect(detail.captures.length).toBeGreaterThanOrEqual(1);
    expect(detail.iocs.length).toBeGreaterThan(0);
    expect(detail.timeline.length).toBeGreaterThan(0);

    // Loading same pack twice is idempotent
    const reloaded = forensics.loadCasePack('pack-black-ledger', 'local-user');
    expect(reloaded.summary.id).toBe(detail.summary.id);

    // Verify integrity of every artefact
    for (const ev of detail.evidence) {
      const check = forensics.evidence.verifyIntegrity(detail.summary.id, ev.id, 'local-user');
      expect(check.integrityStatus).toBe('verified');
    }

    // Record finding linked to first artefact
    const finding = forensics.addFinding(
      {
        caseId: detail.summary.id,
        title: 'Anomalous staging DNS and HTTP transfer',
        category: 'exfiltration',
        severity: 'high',
        confidence: 'medium',
        epistemicClass: 'derived-finding',
        statement: 'Preserved logs and PCAP corroborate outbound contact with the staging host.',
        limitations: 'TLS application body remains opaque.',
        supportingEvidenceIds: [detail.evidence[0]!.id],
      },
      'local-user',
    );
    expect(finding.id).toMatch(/^fnd-/);

    // Generate immutable report snapshot and export both JSON and PDF
    const report = forensics.generateReport(detail.summary.id, 'local-user', 'Black Ledger Report');
    expect(report.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(report.findingCount).toBe(1);

    const jsonExp = forensics.exportReport(report.id, 'json', 'local-user');
    expect(jsonExp.mimeType).toBe('application/json');
    expect(Buffer.from(jsonExp.contentBase64, 'base64').toString('utf8')).toContain('Black Ledger Report');

    const pdfExp = forensics.exportReport(report.id, 'pdf', 'local-user');
    expect(pdfExp.mimeType).toBe('application/pdf');
    expect(Buffer.from(pdfExp.contentBase64, 'base64').toString('latin1').startsWith('%PDF-1.4')).toBe(true);
  });

  it('executes Broker-gated forensic evidence acquisition strictly against an authorized lab target', async () => {
    const { range, forensics, scopePolicy } = await setup();

    const lab = range.createLab(
      {
        name: 'Forensics Lab Alpha',
        description: 'Authorized lab for forensic acquisition integration test.',
        subnetCidr: '172.30.40.0/24',
        targets: [
          {
            name: 'gw-01',
            hostname: 'gw-01.internal',
            targetType: 'container',
            imageReference: 'alpine:3.20.3',
            ipAddress: '172.30.40.10',
            allowedPorts: [80],
            resourceLimits: { memoryMb: 256, cpuCores: 0.5, pidsLimit: 64, storageMb: null, operationTimeoutMs: 15_000 },
          },
        ],
      },
      'local-user',
    );

    const provTicket = await range.requestLabAction(lab.id, 'provision');
    const provOutcome = await range.confirmAndExecuteLabAction(
      { approvalId: provTicket.approvalId, jobId: provTicket.jobId, decision: 'grant' },
      'local-user',
    );
    expect(provOutcome.jobState).toBe('completed');
    const startTicket = await range.requestLabAction(lab.id, 'start');
    const startOutcome = await range.confirmAndExecuteLabAction(
      { approvalId: startTicket.approvalId, jobId: startTicket.jobId, decision: 'grant' },
      'local-user',
    );
    expect(startOutcome.jobState).toBe('completed');

    const kase = forensics.createCase(
      {
        title: 'Live Gateway Acquisition',
        organisation: 'Helios Energy Partners',
        severity: 'medium',
        labId: lab.id,
      },
      'local-user',
    );

    // Default-deny: lab without explicit evidence-read scope MUST reject acquisition
    await expect(
      forensics.requestAcquisition(
        {
          caseId: kase.id,
          labId: lab.id,
          targetId: lab.targets[0]!.id,
          kind: 'system-logs',
        },
        'local-user',
      ),
    ).rejects.toThrow(/evidence-read/i);

    // Grant evidence-read explicitly on the lab scope policy
    scopePolicy.setLabScope({
      labId: lab.id,
      allowedTargetIds: [lab.targets[0]!.id],
      allowedOperations: ['lab-lifecycle', 'inspect', 'evidence-read'],
      allowedCidrs: ['172.30.40.0/24'],
      allowedPorts: [80],
    });

    const ticket = await forensics.requestAcquisition(
      {
        caseId: kase.id,
        labId: lab.id,
        targetId: lab.targets[0]!.id,
        kind: 'system-logs',
      },
      'local-user',
    );
    expect(ticket.approvalId).toBeTruthy();

    const outcome = await forensics.confirmAcquisition(
      {
        acquisitionJobId: ticket.acquisitionJobId,
        approvalId: ticket.approvalId,
        decision: 'grant',
      },
      'local-user',
    );
    expect(outcome.decision).toBe('granted');
    expect(['completed', 'unavailable']).toContain(outcome.acquisitionJob.status);
  });
});
