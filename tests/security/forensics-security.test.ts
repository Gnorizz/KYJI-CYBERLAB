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
import { FORENSIC_LIMITS } from '@shared/contracts/forensics';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { MockLabProvider } from '../fixtures/mock-lab-provider';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 8 forensic security invariants', () => {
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
      logFilePath: path.join(ws.dir, 'logs', 'for-sec.jsonl'),
      minLevel: 'info',
      maxRecentEntries: 100,
      maxFileBytes: 1024 * 1024,
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'for-sec.sqlite'),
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

    return { database, range, forensics };
  }

  it('denies cross-case evidence linking and cross-case findings', async () => {
    const { forensics } = await setup();
    const c1 = forensics.createCase({ title: 'Case One', organisation: 'Org A', severity: 'low' }, 'local-user');
    const c2 = forensics.createCase({ title: 'Case Two', organisation: 'Org B', severity: 'low' }, 'local-user');

    const ev1 = forensics.importEvidence(
      {
        caseId: c1.id,
        filename: 'note.txt',
        contentBase64: Buffer.from('alpha evidence').toString('base64'),
      },
      'local-user',
    );

    expect(() =>
      forensics.addFinding(
        {
          caseId: c2.id,
          title: 'Cross case attempt',
          category: 'test',
          severity: 'high',
          confidence: 'medium',
          epistemicClass: 'derived-finding',
          statement: 'Attempt to reference evidence from another case.',
          supportingEvidenceIds: [ev1.id],
        },
        'local-user',
      ),
    ).toThrow();
  });

  it('rejects oversized evidence imports and enforces Windows/path-traversal denials on acquisition', async () => {
    const { range, forensics } = await setup();
    const lab = range.createLab(
      {
        name: 'Sec Lab',
        description: 'Security test lab',
        subnetCidr: '172.30.50.0/24',
        targets: [
          {
            name: 'app-01',
            hostname: 'app-01.internal',
            targetType: 'container',
            imageReference: 'alpine:3.20.3',
            ipAddress: '172.30.50.10',
            allowedPorts: [80],
            resourceLimits: { memoryMb: 256, cpuCores: 0.5, pidsLimit: 64, storageMb: null, operationTimeoutMs: 15_000 },
          },
        ],
      },
      'local-user',
    );

    const kase = forensics.createCase(
      { title: 'Security Boundaries', organisation: 'Vanguard Biometrics', severity: 'high', labId: lab.id },
      'local-user',
    );

    const tooBig = Buffer.alloc(FORENSIC_LIMITS.maxEvidenceBytes + 1024, 65).toString('base64');
    expect(() =>
      forensics.importEvidence({ caseId: kase.id, filename: 'huge.log', contentBase64: tooBig }, 'local-user'),
    ).toThrow();

    await expect(
      forensics.requestAcquisition(
        {
          caseId: kase.id,
          labId: lab.id,
          targetId: lab.targets[0]!.id,
          kind: 'selected-file',
          requestedPath: 'C:\\Windows\\System32\\config\\SAM',
        },
        'local-user',
      ),
    ).rejects.toThrow();

    await expect(
      forensics.requestAcquisition(
        {
          caseId: kase.id,
          labId: lab.id,
          targetId: lab.targets[0]!.id,
          kind: 'selected-file',
          requestedPath: '/var/log/../../etc/shadow',
        },
        'local-user',
      ),
    ).rejects.toThrow();
  });

  it('enforces SQLite immutability triggers on forensic_evidence and forensic_reports and detects tampering if bypassed', async () => {
    const { database, forensics } = await setup();
    const kase = forensics.createCase({ title: 'Immutability Case', organisation: 'Helios Energy Partners', severity: 'medium' }, 'local-user');
    const ev = forensics.importEvidence(
      {
        caseId: kase.id,
        filename: 'auth.log',
        contentBase64: Buffer.from('2026-11-04T02:00:00Z sshd accepted').toString('base64'),
      },
      'local-user',
    );
    const rep = forensics.generateReport(kase.id, 'local-user', 'Immutable Report');

    const db = database.getConnection();
    expect(() =>
      db.prepare('UPDATE forensic_evidence SET sha256 = ? WHERE id = ?').run('0'.repeat(64), ev.id),
    ).toThrow();
    expect(() =>
      db.prepare('UPDATE forensic_reports SET payload_json = ? WHERE id = ?').run('{}', rep.id),
    ).toThrow();

    // Simulate out-of-band tampering with raw bytes after dropping trigger
    db.exec('DROP TRIGGER trg_forensic_evidence_immutable_provenance');
    db.prepare('UPDATE forensic_evidence SET raw_content_b64 = ? WHERE id = ?').run(
      Buffer.from('tampered').toString('base64'),
      ev.id,
    );

    const verify = forensics.evidence.verifyIntegrity(kase.id, ev.id, 'local-user');
    expect(verify.integrityStatus).toBe('mismatch');
  });

  it('redacts secret-like tokens in generated reports', async () => {
    const { forensics } = await setup();
    const kase = forensics.createCase({ title: 'Redaction Case', organisation: 'Meridian Financial Group', severity: 'high' }, 'local-user');
    const ev = forensics.importEvidence(
      {
        caseId: kase.id,
        filename: 'config.log',
        contentBase64: Buffer.from('api_key=sk-supersecret1234567890abcd\nstatus=ok').toString('base64'),
      },
      'local-user',
    );
    forensics.addFinding(
      {
        caseId: kase.id,
        title: 'Credential exposure in config',
        category: 'secret',
        severity: 'high',
        confidence: 'high',
        epistemicClass: 'observed-fact',
        statement: 'Observed secret token api_key=sk-supersecret1234567890abcd in preserved log.',
        supportingEvidenceIds: [ev.id],
      },
      'local-user',
    );

    const report = forensics.generateReport(kase.id, 'local-user');
    expect(report.payloadJson).not.toContain('sk-supersecret1234567890abcd');
  });
});
