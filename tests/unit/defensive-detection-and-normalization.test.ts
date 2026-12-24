import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  canTransitionAlert,
  DetectionRuleDefinitionSchema,
  type SecurityEvent,
} from '@shared/contracts/defensive';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { DefensiveAlertService } from '@electron/defensive/alert.service';
import { BUNDLED_DETECTION_RULES } from '@electron/defensive/bundled-rules';
import { DefensiveDetectionEngine } from '@electron/defensive/detection-engine.service';
import { normalizeRawTelemetryLine } from '@electron/defensive/event-normalizer';
import { SecurityEventStore } from '@electron/defensive/event-store.service';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 6: Defensive telemetry normalization, secret redaction, and detection engine', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  function createTestDb(): DatabaseService {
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

    const now = new Date().toISOString();
    database.getConnection().prepare(`
      INSERT INTO labs (id, name, provider_id, lifecycle_state, topology_revision, owner, provenance, created_at, updated_at)
      VALUES ('lab-alpha', 'Lab Alpha', 'docker', 'running', 1, 'admin', 'system-test', ?, ?)
    `).run(now, now);
    database.getConnection().prepare(`
      INSERT INTO targets (id, lab_id, name, target_type, provider_ref, lifecycle_state, ip_address, hostname, allowed_ports_json, identity_revision, created_at, updated_at)
      VALUES ('target-auth', 'lab-alpha', 'target-auth', 'container', 'mock-auth', 'ready', '172.29.10.15', 'target-auth', '[]', 1, ?, ?)
    `).run(now, now);

    return database;
  }

  describe('Event Normalizer & Secret Redaction', () => {
    it('normalizes failed SSH login and extracts actorUser, sourceIp, and failure outcome', () => {
      const line =
        'Mar 14 10:15:02 lab-target sshd[2041]: Failed password for invalid user root from 172.29.10.220 port 49152 ssh2';
      const event = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-auth',
        collectionRunId: 'run-1',
        sourceType: 'ssh-auth-events',
        sourceRef: '/var/log/auth.log',
        rawLine: line,
        trustClassification: 'real-lab-telemetry',
        ingestedAt: '2026-03-14T10:15:03.000Z',
      });

      expect(event.category).toBe('authentication');
      expect(event.severity).toBe('medium');
      expect(event.actorUser).toBe('root');
      expect(event.sourceIp).toBe('172.29.10.220');
      expect(event.destinationPort).toBe(49152);
      expect(event.protocol).toBe('ssh');
      expect(event.processName).toBe('sshd');
      expect(event.actionOutcome).toBe('failure');
      expect(event.timestampValid).toBe(true);
      expect(event.contentHash).toMatch(/^[a-f0-9]{64}$/);
      expect(event.fingerprint).toMatch(/^[a-f0-9]{64}$/);
    });

    it('normalizes sudo command invocations and flags high-risk shell indicators', () => {
      const line =
        'Mar 14 10:20:10 lab-target sudo: analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/bin/bash';
      const event = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-auth',
        collectionRunId: 'run-2',
        sourceType: 'linux-auth-log',
        sourceRef: '/var/log/auth.log',
        rawLine: line,
        trustClassification: 'real-lab-telemetry',
      });

      expect(event.category).toBe('privilege-escalation');
      expect(event.severity).toBe('high');
      expect(event.actorUser).toBe('analyst');
      expect(event.actionOutcome).toBe('elevated');
      expect(event.normalizedAttributes['highRiskCommand']).toBe(true);
      expect(event.normalizedAttributes['targetUser']).toBe('root');
    });

    it('normalizes HTTP access logs and classifies path traversal as web-attack-indicator', () => {
      const attackLine =
        '172.29.10.220 - - [14/Mar/2026:10:25:01 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 162';
      const attackEvent = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-web',
        collectionRunId: 'run-3',
        sourceType: 'http-access-log',
        sourceRef: '/var/log/nginx/access.log',
        rawLine: attackLine,
        trustClassification: 'real-lab-telemetry',
      });

      expect(attackEvent.category).toBe('web-attack-indicator');
      expect(attackEvent.severity).toBe('high');
      expect(attackEvent.sourceIp).toBe('172.29.10.220');
      expect(attackEvent.httpMethod).toBe('GET');
      expect(attackEvent.httpStatus).toBe(403);
      expect(attackEvent.actionOutcome).toBe('denied');
      expect(attackEvent.normalizedAttributes['hasWebAttackIndicator']).toBe(true);
    });

    it('normalizes DNS query and flags high-entropy or TXT subdomains', () => {
      const line = 'Mar 14 10:30:00 dnsmasq[512]: query[TXT] a83f91c2deadbeef.tunnel.local from 172.29.10.50';
      const event = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-dns',
        collectionRunId: 'run-4',
        sourceType: 'dns-activity',
        sourceRef: '/var/log/dnsmasq.log',
        rawLine: line,
        trustClassification: 'controlled-fixture',
      });

      expect(event.category).toBe('dns-query');
      expect(event.severity).toBe('medium');
      expect(event.sourceIp).toBe('172.29.10.50');
      expect(event.dnsQuery).toBe('a83f91c2deadbeef.tunnel.local');
      expect(event.normalizedAttributes['queryType']).toBe('TXT');
      expect(event.normalizedAttributes['suspiciousDnsPattern']).toBe(true);
    });

    it('normalizes network sockets for LISTEN and outbound SYN-SENT states', () => {
      const listenLine = 'tcp LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* (("nc",pid=3124,fd=3))';
      const listenEvent = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-net',
        collectionRunId: 'run-5',
        sourceType: 'network-connections',
        sourceRef: 'ss -tlpn',
        rawLine: listenLine,
        trustClassification: 'real-lab-telemetry',
      });

      expect(listenEvent.category).toBe('network-connection');
      expect(listenEvent.severity).toBe('high');
      expect(listenEvent.destinationPort).toBe(4444);
      expect(listenEvent.actionOutcome).toBe('listening');
      expect(listenEvent.processName).toBe('nc');
      expect(listenEvent.normalizedAttributes['unexpectedPort']).toBe(true);

      const egressLine = 'tcp SYN-SENT 0 1 10.50.0.10:52134 198.51.100.55:443';
      const egressEvent = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-net',
        collectionRunId: 'run-5',
        sourceType: 'network-connections',
        sourceRef: 'ss -tn',
        rawLine: egressLine,
        trustClassification: 'real-lab-telemetry',
      });

      expect(egressEvent.category).toBe('network-connection');
      expect(egressEvent.severity).toBe('high');
      expect(egressEvent.destinationIp).toBe('198.51.100.55');
      expect(egressEvent.actionOutcome).toBe('syn-sent');
      expect(egressEvent.normalizedAttributes['externalDestination']).toBe(true);
    });

    it('redacts secrets from HTTP headers and query strings before hashing and storage', () => {
      const secretRaw =
        '172.29.10.14 - - [14/Mar/2026:10:35:00 +0000] "GET /api/v1/data?apiKey=supersecretkey1234567890 HTTP/1.1" 200 45 "Authorization: Bearer mySecretTokenValueABC"';
      const event = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-web',
        collectionRunId: 'run-6',
        sourceType: 'http-access-log',
        sourceRef: 'access.log',
        rawLine: secretRaw,
        trustClassification: 'real-lab-telemetry',
      });

      expect(event.redacted).toBe(true);
      expect(event.rawExcerpt).not.toContain('supersecretkey1234567890');
      expect(event.rawExcerpt).not.toContain('mySecretTokenValueABC');
      expect(event.message).not.toContain('supersecretkey1234567890');
      expect(event.contentHash).not.toContain('supersecretkey1234567890');
    });

    it('falls back safely on unparseable timestamps and flags timestampValid: false', () => {
      const garbageLine = 'NOT_A_TIMESTAMP weird syslog fragment without date';
      const fallbackIso = '2026-03-14T12:00:00.000Z';
      const event = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-auth',
        collectionRunId: 'run-7',
        sourceType: 'linux-syslog',
        sourceRef: '/var/log/syslog',
        rawLine: garbageLine,
        trustClassification: 'real-lab-telemetry',
        ingestedAt: fallbackIso,
      });

      expect(event.eventTimestamp).toBe(fallbackIso);
      expect(event.timestampValid).toBe(false);

      const badIsoLine = '2026-99-99T99:99:99Z weird syslog fragment with invalid ISO timestamp';
      const badIsoEvent = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-auth',
        collectionRunId: null,
        sourceType: 'linux-syslog',
        sourceRef: '/var/log/syslog',
        rawLine: badIsoLine,
        trustClassification: 'real-lab-telemetry',
        ingestedAt: fallbackIso,
      });

      expect(badIsoEvent.eventTimestamp).toBe(fallbackIso);
      expect(badIsoEvent.timestampValid).toBe(false);
      expect(badIsoEvent.normalizedAttributes['rawTimestamp']).toBe('2026-99-99T99:99:99Z');
    });
  });

  describe('Security Event Store: Deduplication & Retention Ceiling', () => {
    it('deduplicates identical events on (scope_key, fingerprint)', () => {
      const db = createTestDb();
      const store = new SecurityEventStore(db, 100);

      const raw =
        'Mar 14 10:15:02 lab-target sshd[2041]: Failed password for invalid user root from 172.29.10.220 port 49152 ssh2';
      const ev1 = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-auth',
        collectionRunId: null,
        sourceType: 'ssh-auth-events',
        sourceRef: '/var/log/auth.log',
        rawLine: raw,
        trustClassification: 'real-lab-telemetry',
        ingestedAt: '2026-03-14T10:15:03.000Z',
      });
      const ev2 = normalizeRawTelemetryLine({
        scopeKey: 'lab-alpha',
        labId: 'lab-alpha',
        targetId: 'target-auth',
        collectionRunId: null,
        sourceType: 'ssh-auth-events',
        sourceRef: '/var/log/auth.log',
        rawLine: raw,
        trustClassification: 'real-lab-telemetry',
        ingestedAt: '2026-03-14T10:15:03.000Z',
      });

      const firstBatch = store.persistBatch([ev1]);
      expect(firstBatch.insertedCount).toBe(1);
      expect(firstBatch.deduplicatedCount).toBe(0);

      const secondBatch = store.persistBatch([ev2]);
      expect(secondBatch.insertedCount).toBe(0);
      expect(secondBatch.deduplicatedCount).toBe(1);

      const page = store.queryEvents({ labId: 'lab-alpha' });
      expect(page.totalCount).toBe(1);
    });

    it('prunes unpinned/unlinked events above retention ceiling while preserving pinned events', () => {
      const db = createTestDb();
      const smallCeiling = 20;
      const store = new SecurityEventStore(db, smallCeiling);

      const events: SecurityEvent[] = [];
      for (let i = 0; i < 25; i++) {
        const line = `Mar 14 10:00:${String(i).padStart(2, '0')} lab-target sshd[${1000 + i}]: Failed password for user test${i} from 10.0.0.${i} port 50000 ssh2`;
        const ev = normalizeRawTelemetryLine({
          scopeKey: 'lab-alpha',
          labId: 'lab-alpha',
          targetId: 'target-auth',
          collectionRunId: null,
          sourceType: 'ssh-auth-events',
          sourceRef: '/var/log/auth.log',
          rawLine: line,
          trustClassification: 'real-lab-telemetry',
          ingestedAt: `2026-03-14T10:00:${String(i).padStart(2, '0')}.000Z`,
        });
        if (i === 0) {
          // Pin the first event to protect it from retention pruning
          (ev as { pinnedForInvestigation: boolean }).pinnedForInvestigation = true;
        }
        events.push(ev);
      }

      const res = store.persistBatch(events);
      expect(res.insertedCount).toBe(25);
      expect(res.prunedCount).toBe(5);

      const page = store.queryEvents({ labId: 'lab-alpha', limit: 50 });
      expect(page.totalCount).toBe(20);

      // Verify the pinned event (event 0) was preserved
      const pinnedEv = store.getEvent(events[0]!.id);
      expect(pinnedEv).not.toBeNull();
      expect(pinnedEv?.pinnedForInvestigation).toBe(true);
    });
  });

  describe('Detection Engine: Bundled Rules & Epistemic Honesty', () => {
    it('validates all bundled rules against strict Zod schema', () => {
      expect(BUNDLED_DETECTION_RULES.length).toBe(9);
      for (const rule of BUNDLED_DETECTION_RULES) {
        expect(() => DetectionRuleDefinitionSchema.parse(rule)).not.toThrow();
        expect(rule.provenance).toBe('kyji-bundled');
        expect(rule.windowSeconds).toBeGreaterThan(0);
        expect(rule.thresholdCount).toBeGreaterThan(0);
        expect(rule.predicates.length).toBeGreaterThan(0);
      }
    });

    it('reports skipped-missing-telemetry honestly when required source telemetry is absent', () => {
      const db = createTestDb();
      const logger = new LoggerService({ logFilePath: '', minLevel: 'debug', writeToFile: false });
      const audit = new SecurityAuditService(db, logger);
      const alerts = new DefensiveAlertService(db, audit);
      const engine = new DefensiveDetectionEngine(db, alerts, audit);
      engine.syncBundledRules();

      // No events in database yet
      const runResult = engine.runDetections();
      expect(runResult.rulesEvaluated).toBe(0);
      expect(runResult.rulesSkippedMissingTelemetry).toBe(9);
      expect(runResult.alertsCreated).toBe(0);
      expect(runResult.honestyNote).toContain('missing logs are never reported as clean');

      const outcome = runResult.outcomes[0]!;
      expect(outcome.status).toBe('skipped-missing-telemetry');
      expect(outcome.missingRequiredSources.length).toBeGreaterThan(0);
    });

    it('triggers threshold-window rule on repeated failed SSH attempts', () => {
      const db = createTestDb();
      const logger = new LoggerService({ logFilePath: '', minLevel: 'debug', writeToFile: false });
      const audit = new SecurityAuditService(db, logger);
      const alerts = new DefensiveAlertService(db, audit);
      const engine = new DefensiveDetectionEngine(db, alerts, audit);
      const store = new SecurityEventStore(db, 100);
      engine.syncBundledRules();

      // Insert 5 failed auth events from 172.29.10.220 within 2 minutes
      const events: SecurityEvent[] = [];
      for (let i = 0; i < 5; i++) {
        const line = `Mar 14 10:01:0${i} lab-target sshd[204${i}]: Failed password for invalid user admin from 172.29.10.220 port ${50000 + i} ssh2`;
        events.push(
          normalizeRawTelemetryLine({
            scopeKey: 'lab-alpha',
            labId: 'lab-alpha',
            targetId: 'target-auth',
            collectionRunId: null,
            sourceType: 'ssh-auth-events',
            sourceRef: '/var/log/auth.log',
            rawLine: line,
            trustClassification: 'real-lab-telemetry',
            ingestedAt: `2026-03-14T10:01:0${i}.000Z`,
          }),
        );
      }
      store.persistBatch(events);

      const runResult = engine.runDetections({ labId: 'lab-alpha' });
      expect(runResult.rulesMatched).toBeGreaterThanOrEqual(1);

      const bruteForceOutcome = runResult.outcomes.find(
        (o) => o.ruleId === 'rule-repeated-failed-auth',
      );
      expect(bruteForceOutcome?.status).toBe('evaluated-matched');
      expect(bruteForceOutcome?.matchGroupsCount).toBe(1);

      const createdAlerts = alerts.listAlerts({ labId: 'lab-alpha' });
      expect(createdAlerts.length).toBeGreaterThanOrEqual(1);
      const alert = createdAlerts.find((a) => a.ruleId === 'rule-repeated-failed-auth');
      expect(alert).toBeDefined();
      expect(alert?.severity).toBe('high');
      expect(alert?.status).toBe('new');
      expect(alert?.hitCount).toBe(5);
    });

    it('triggers sequence rule on failed attempts followed by login success for same user', () => {
      const db = createTestDb();
      const logger = new LoggerService({ logFilePath: '', minLevel: 'debug', writeToFile: false });
      const audit = new SecurityAuditService(db, logger);
      const alerts = new DefensiveAlertService(db, audit);
      const engine = new DefensiveDetectionEngine(db, alerts, audit);
      const store = new SecurityEventStore(db, 100);
      engine.syncBundledRules();

      const events: SecurityEvent[] = [];
      for (let i = 0; i < 3; i++) {
        const line = `Mar 14 10:01:0${i} lab-target sshd[204${i}]: Failed password for service_admin from 172.29.10.220 port ${50000 + i} ssh2`;
        events.push(
          normalizeRawTelemetryLine({
            scopeKey: 'lab-alpha',
            labId: 'lab-alpha',
            targetId: 'target-auth',
            collectionRunId: null,
            sourceType: 'ssh-auth-events',
            sourceRef: '/var/log/auth.log',
            rawLine: line,
            trustClassification: 'real-lab-telemetry',
            ingestedAt: `2026-03-14T10:01:0${i}.000Z`,
          }),
        );
      }
      // Followed by success for same user
      const successLine =
        'Mar 14 10:01:30 lab-target sshd[2050]: Accepted password for service_admin from 172.29.10.220 port 50010 ssh2';
      events.push(
        normalizeRawTelemetryLine({
          scopeKey: 'lab-alpha',
          labId: 'lab-alpha',
          targetId: 'target-auth',
          collectionRunId: null,
          sourceType: 'ssh-auth-events',
          sourceRef: '/var/log/auth.log',
          rawLine: successLine,
          trustClassification: 'real-lab-telemetry',
          ingestedAt: '2026-03-14T10:01:30.000Z',
        }),
      );
      store.persistBatch(events);

      const runResult = engine.runDetections({ labId: 'lab-alpha' });
      const seqOutcome = runResult.outcomes.find(
        (o) => o.ruleId === 'rule-auth-success-after-failures',
      );
      expect(seqOutcome?.status).toBe('evaluated-matched');

      const alert = alerts
        .listAlerts({ labId: 'lab-alpha' })
        .find((a) => a.ruleId === 'rule-auth-success-after-failures');
      expect(alert).toBeDefined();
      expect(alert?.severity).toBe('critical');
    });

    it('enforces allowed alert lifecycle transitions and rejects invalid state changes', () => {
      expect(canTransitionAlert('new', 'acknowledged')).toBe(true);
      expect(canTransitionAlert('new', 'investigating')).toBe(true);
      expect(canTransitionAlert('new', 'reopened')).toBe(false); // Illegal: cannot reopen an alert that was never closed
      expect(canTransitionAlert('investigating', 'resolved')).toBe(true);
      expect(canTransitionAlert('resolved', 'reopened')).toBe(true);
      expect(canTransitionAlert('resolved', 'acknowledged')).toBe(false);
    });
  });
});
