import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type Database from 'better-sqlite3';
import { afterEach, describe, expect, it } from 'vitest';
import { MIGRATIONS } from '@database/migrations/index';
import type { MigrationDefinition } from '@database/schema/types';
import { DatabaseService } from '@electron/services/database.service';
import { SettingsService } from '@electron/services/settings.service';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('DatabaseService (better-sqlite3)', () => {
  const workspaces: TempWorkspace[] = [];
  const openServices: DatabaseService[] = [];

  afterEach(() => {
    while (openServices.length > 0) {
      openServices.pop()?.close();
    }
    while (workspaces.length > 0) {
      workspaces.pop()?.cleanup();
    }
  });

  function makePaths() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    return {
      ws,
      dbPath: path.join(ws.dir, 'data', 'kyji.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
    };
  }

  it('initializes SQLite with WAL mode, applies migrations 001–011, and reports healthy status', async () => {
    const { dbPath, backupDir } = makePaths();
    const service = new DatabaseService({ databaseFilePath: dbPath, backupDir });
    openServices.push(service);

    await service.initialize();
    const health = service.getHealth();
    expect(health.status).toBe('ready');
    expect(health.driver).toBe('better-sqlite3');
    expect(health.schemaVersion).toBe(11);
    expect(health.appliedMigrations).toBe(11);
    expect(health.integrityCheck).toBe('ok');
    expect(health.journalMode).toBe('wal');
  });

  it('upgrades a Phase 1 v1 database to v3 preserving data and creating a pre-migration backup', async () => {
    const { dbPath, backupDir } = makePaths();
    const v1Migration = MIGRATIONS.filter((m) => m.version === 1);
    const initial = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: v1Migration,
    });
    await initial.initialize();
    const v1Settings = new SettingsService(initial);
    v1Settings.updateSettings({ density: 'compact', logLevel: 'warn' });
    initial.upsertMetadata('install_note', 'preserve-me');
    initial.close();

    const upgraded = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: MIGRATIONS,
      autoBackupBeforeMigration: true,
    });
    openServices.push(upgraded);
    await upgraded.initialize();

    expect(upgraded.getCurrentSchemaVersion()).toBe(11);
    expect(upgraded.getMetadata('install_note')).toBe('preserve-me');
    const upgradedSettings = new SettingsService(upgraded);
    expect(upgradedSettings.getSettings().density).toBe('compact');
    expect(upgradedSettings.getSettings().logLevel).toBe('warn');

    const backups = upgraded.listBackups();
    expect(backups).toHaveLength(1);
    expect(backups[0]?.reason).toBe('pre-migration');
    expect(backups[0]?.schemaVersion).toBe(1);
  });

  it('upgrades a Phase 2 v2 database to v3 preserving labs, targets, and audit rows', async () => {
    const { dbPath, backupDir } = makePaths();
    const v2Migrations = MIGRATIONS.filter((m) => m.version <= 2);
    const initial = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: v2Migrations,
    });
    await initial.initialize();
    const db = initial.getConnection();
    db.prepare(`
      INSERT INTO labs (
        id, name, provider_id, lifecycle_state, topology_revision, owner, provenance, created_at, updated_at
      ) VALUES ('lab_v2', 'Legacy Phase 2 Lab', 'docker', 'draft', 1, 'local-user', 'user-created', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO security_audit_events (
        id, timestamp, event_type, actor, outcome, message
      ) VALUES ('aud_v2', '2026-01-01T00:00:00.000Z', 'lab.registered', 'local-user', 'ok', 'phase 2 record')
    `).run();
    initial.close();

    const upgraded = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: MIGRATIONS,
      autoBackupBeforeMigration: true,
    });
    openServices.push(upgraded);
    await upgraded.initialize();

    expect(upgraded.getCurrentSchemaVersion()).toBe(11);
    const labRow = upgraded
      .getConnection()
      .prepare('SELECT name FROM labs WHERE id = ?')
      .get('lab_v2') as { name: string } | undefined;
    expect(labRow?.name).toBe('Legacy Phase 2 Lab');

    const auditRow = upgraded
      .getConnection()
      .prepare('SELECT message FROM security_audit_events WHERE id = ?')
      .get('aud_v2') as { message: string } | undefined;
    expect(auditRow?.message).toBe('phase 2 record');

    const backups = upgraded.listBackups();
    expect(backups).toHaveLength(1);
    expect(backups[0]?.schemaVersion).toBe(2);
  });

  it('upgrades a Phase 3 v3 database to v4 preserving labs, networks, and audit rows', async () => {
    const { dbPath, backupDir } = makePaths();
    const v3Migrations = MIGRATIONS.filter((m) => m.version <= 3);
    const initial = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: v3Migrations,
    });
    await initial.initialize();
    const db = initial.getConnection();
    db.prepare(`
      INSERT INTO labs (
        id, name, provider_id, lifecycle_state, topology_revision, owner, provenance, created_at, updated_at
      ) VALUES ('lab_v3', 'Phase 3 Range Lab', 'docker', 'draft', 1, 'local-user', 'user-created', '2026-01-02T00:00:00.000Z', '2026-01-02T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO security_audit_events (
        id, timestamp, event_type, actor, outcome, message
      ) VALUES ('aud_v3', '2026-01-02T00:00:00.000Z', 'range.lab_created', 'local-user', 'ok', 'phase 3 preserved')
    `).run();
    initial.close();

    const upgraded = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: MIGRATIONS,
      autoBackupBeforeMigration: true,
    });
    openServices.push(upgraded);
    await upgraded.initialize();

    expect(upgraded.getCurrentSchemaVersion()).toBe(11);
    const labRow = upgraded
      .getConnection()
      .prepare('SELECT name FROM labs WHERE id = ?')
      .get('lab_v3') as { name: string } | undefined;
    expect(labRow?.name).toBe('Phase 3 Range Lab');
    const auditRow = upgraded
      .getConnection()
      .prepare('SELECT message FROM security_audit_events WHERE id = ?')
      .get('aud_v3') as { message: string } | undefined;
    expect(auditRow?.message).toBe('phase 3 preserved');

    const missionTable = upgraded
      .getConnection()
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'mission_instances'")
      .get() as { name: string } | undefined;
    expect(missionTable?.name).toBe('mission_instances');

    const backups = upgraded.listBackups();
    expect(backups).toHaveLength(1);
    expect(backups[0]?.reason).toBe('pre-migration');
    expect(backups[0]?.schemaVersion).toBe(3);
  });

  it('upgrades a Phase 4 v4 database to v5 preserving missions, labs, and audit rows while adding Phase 5 tables', async () => {
    const { dbPath, backupDir } = makePaths();
    const v4Migrations = MIGRATIONS.filter((m) => m.version <= 4);
    const initial = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: v4Migrations,
    });
    await initial.initialize();
    const db = initial.getConnection();
    db.prepare(`
      INSERT INTO labs (
        id, name, provider_id, lifecycle_state, topology_revision, owner, provenance, created_at, updated_at
      ) VALUES ('lab_v4', 'Phase 4 Range Lab', 'docker', 'running', 2, 'local-user', 'user-created', '2026-01-03T00:00:00.000Z', '2026-01-03T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO mission_catalog_versions (
        mission_id, version, content_sha256, title, category, difficulty, environment_mode, retired, loaded_at
      ) VALUES ('mission-intro-isolation-triage', '1.0.0', 'abc', 'Intro', 'network-security', 'introductory', 'fixture-only', 0, '2026-01-03T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO mission_instances (
        id, mission_id, mission_version, state, lab_id, last_lab_topology_rev, owner, started_at, updated_at
      ) VALUES ('msn_v4', 'mission-intro-isolation-triage', '1.0.0', 'running', 'lab_v4', 2, 'local-user', '2026-01-03T00:00:00.000Z', '2026-01-03T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO security_audit_events (
        id, timestamp, event_type, actor, outcome, message
      ) VALUES ('aud_v4', '2026-01-03T00:00:00.000Z', 'mission.started', 'local-user', 'ok', 'phase 4 preserved')
    `).run();
    initial.close();

    const upgraded = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: MIGRATIONS,
      autoBackupBeforeMigration: true,
    });
    openServices.push(upgraded);
    await upgraded.initialize();

    expect(upgraded.getCurrentSchemaVersion()).toBe(11);
    const conn = upgraded.getConnection();
    expect(
      (conn.prepare('SELECT name FROM labs WHERE id = ?').get('lab_v4') as { name: string } | undefined)?.name,
    ).toBe('Phase 4 Range Lab');
    expect(
      (conn.prepare('SELECT mission_id FROM mission_instances WHERE id = ?').get('msn_v4') as { mission_id: string } | undefined)?.mission_id,
    ).toBe('mission-intro-isolation-triage');
    expect(
      (conn.prepare('SELECT message FROM security_audit_events WHERE id = ?').get('aud_v4') as { message: string } | undefined)?.message,
    ).toBe('phase 4 preserved');

    for (const table of [
      'operational_runs',
      'operational_evidence',
      'discovered_hosts',
      'observed_services',
      'lab_sessions',
      'lab_session_events',
    ]) {
      const row = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
        .get(table) as { name: string } | undefined;
      expect(row?.name).toBe(table);
    }

    const backups = upgraded.listBackups();
    expect(backups).toHaveLength(1);
    expect(backups[0]?.reason).toBe('pre-migration');
    expect(backups[0]?.schemaVersion).toBe(4);
  });

  it('upgrades a Phase 5 v5 database to v6 backfilling discovered_hosts probe_outcome cleanly', async () => {
    const { dbPath, backupDir } = makePaths();
    const v5Migrations = MIGRATIONS.filter((m) => m.version <= 5);
    const initial = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: v5Migrations,
    });
    await initial.initialize();
    const db = initial.getConnection();
    db.prepare(`
      INSERT INTO labs (
        id, name, provider_id, lifecycle_state, topology_revision, owner, provenance, created_at, updated_at
      ) VALUES ('lab_v5', 'Phase 5 Lab', 'docker', 'running', 1, 'local-user', 'user-created', '2026-01-04T00:00:00.000Z', '2026-01-04T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO targets (
        id, lab_id, name, target_type, lifecycle_state, allowed_ports_json, identity_revision, created_at, updated_at
      ) VALUES ('tgt_v5', 'lab_v5', 'node-1', 'container', 'ready', '[80]', 1, '2026-01-04T00:00:00.000Z', '2026-01-04T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO operational_runs (
        id, lab_id, target_id, tool_id, operation_category, parameters_json, status,
        confidence, execution_truth, topology_revision, target_identity_revision,
        raw_output, output_truncated, created_at, updated_at
      ) VALUES ('opr_v5', 'lab_v5', 'tgt_v5', 'network-discovery', 'network-discovery', '{}', 'completed', 'confirmed', 'simulated', 1, 1, '', 0, '2026-01-04T00:00:00.000Z', '2026-01-04T00:00:00.000Z')
    `).run();
    db.prepare(`
      INSERT INTO discovered_hosts (
        id, lab_id, run_id, ip_address, hostname, reachable, latency_ms, method, observed_at
      ) VALUES
        ('dh_up', 'lab_v5', 'opr_v5', '10.10.0.10', NULL, 1, 1.2, 'icmp-ping', '2026-01-04T00:00:00.000Z'),
        ('dh_nr', 'lab_v5', 'opr_v5', '10.10.0.11', NULL, 0, NULL, 'icmp-ping', '2026-01-04T00:00:00.000Z')
    `).run();
    initial.close();

    const upgraded = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: MIGRATIONS,
      autoBackupBeforeMigration: true,
    });
    openServices.push(upgraded);
    await upgraded.initialize();

    expect(upgraded.getCurrentSchemaVersion()).toBe(11);
    const conn = upgraded.getConnection();
    const upRow = conn
      .prepare('SELECT probe_outcome FROM discovered_hosts WHERE id = ?')
      .get('dh_up') as { probe_outcome: string } | undefined;
    const nrRow = conn
      .prepare('SELECT probe_outcome FROM discovered_hosts WHERE id = ?')
      .get('dh_nr') as { probe_outcome: string } | undefined;
    expect(upRow?.probe_outcome).toBe('icmp-response-received');
    expect(nrRow?.probe_outcome).toBe('no-icmp-response');

    const backups = upgraded.listBackups();
    expect(backups).toHaveLength(1);
    expect(backups[0]?.reason).toBe('pre-migration');
    expect(backups[0]?.schemaVersion).toBe(5);
  });

  it('upgrades a v6 database to v7 preserving Phase 5 rows and adding all Phase 6 defensive tables', async () => {
    const { dbPath, backupDir } = makePaths();
    const v6Migrations = MIGRATIONS.filter((m) => m.version <= 6);
    const initial = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: v6Migrations,
    });
    await initial.initialize();
    const db = initial.getConnection();
    db.prepare(`
      INSERT INTO labs (
        id, name, provider_id, lifecycle_state, topology_revision, owner, provenance, created_at, updated_at
      ) VALUES ('lab_v6', 'Phase 6 Upgrade Lab', 'docker', 'running', 1, 'local-user', 'user-created', '2026-02-01T00:00:00.000Z', '2026-02-01T00:00:00.000Z')
    `).run();
    initial.close();

    const upgraded = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: MIGRATIONS,
      autoBackupBeforeMigration: true,
    });
    openServices.push(upgraded);
    await upgraded.initialize();

    expect(upgraded.getCurrentSchemaVersion()).toBe(11);
    const conn = upgraded.getConnection();
    expect(
      (conn.prepare('SELECT name FROM labs WHERE id = ?').get('lab_v6') as { name: string } | undefined)?.name,
    ).toBe('Phase 6 Upgrade Lab');

    for (const table of [
      'defensive_collection_runs',
      'security_events',
      'detection_rules',
      'detection_runs',
      'defensive_alerts',
      'defensive_alert_events',
      'investigations',
      'investigation_alerts',
      'investigation_events',
      'investigation_findings',
      'incident_timeline_entries',
      'defensive_response_actions',
    ]) {
      const row = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
        .get(table) as { name: string } | undefined;
      expect(row?.name).toBe(table);
    }

    const backups = upgraded.listBackups();
    expect(backups).toHaveLength(1);
    expect(backups[0]?.reason).toBe('pre-migration');
    expect(backups[0]?.schemaVersion).toBe(6);
  });

  it('creates a pre-migration backup automatically before applying a new migration to an existing DB', async () => {
    const { dbPath, backupDir } = makePaths();
    const initial = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: MIGRATIONS,
    });
    await initial.initialize();
    initial.upsertMetadata('install_note', 'preserve-me-v11');
    initial.close();

    const migration012: MigrationDefinition = {
      version: 12,
      name: '012_test_marker',
      description: 'Test sequential migration adding a non-sensitive marker table.',
      destructive: false,
      up(db: Database.Database) {
        db.exec('CREATE TABLE test_marker (id INTEGER PRIMARY KEY NOT NULL);');
      },
    };

    const upgraded = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: [...MIGRATIONS, migration012],
      autoBackupBeforeMigration: true,
    });
    openServices.push(upgraded);
    await upgraded.initialize();

    expect(upgraded.getCurrentSchemaVersion()).toBe(12);
    expect(upgraded.getMetadata('install_note')).toBe('preserve-me-v11');
    const backups = upgraded.listBackups();
    expect(backups).toHaveLength(1);
    expect(backups[0]?.reason).toBe('pre-migration');
    expect(backups[0]?.schemaVersion).toBe(11);
  });

  it('enforces append-oriented triggers blocking UPDATE and DELETE on security_audit_events', async () => {
    const { dbPath, backupDir } = makePaths();
    const service = new DatabaseService({ databaseFilePath: dbPath, backupDir });
    openServices.push(service);
    await service.initialize();

    const db = service.getConnection();
    db.prepare(`
      INSERT INTO security_audit_events (
        id, timestamp, event_type, actor, outcome, message
      ) VALUES ('aud_test_1', '2026-01-01T00:00:00.000Z', 'job.proposed', 'test', 'ok', 'initial')
    `).run();

    expect(() =>
      db.prepare("UPDATE security_audit_events SET message = 'tampered' WHERE id = 'aud_test_1'").run(),
    ).toThrow(/append-oriented/i);

    expect(() =>
      db.prepare("DELETE FROM security_audit_events WHERE id = 'aud_test_1'").run(),
    ).toThrow(/append-oriented/i);
  });

  it('rejects mismatched migration names at an already-applied version', async () => {
    const { dbPath, backupDir } = makePaths();
    const first = new DatabaseService({ databaseFilePath: dbPath, backupDir });
    await first.initialize();
    first.close();

    const conflicting: MigrationDefinition = {
      version: 1,
      name: '001_renamed_conflict',
      description: 'Conflicting name',
      destructive: false,
      up() {
        // should never run
      },
    };

    const second = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      migrations: [conflicting],
    });
    openServices.push(second);
    await expect(second.initialize()).rejects.toThrow(/name mismatch/i);
  });

  it('fails closed without deleting or recreating a corrupted existing database file', async () => {
    const { dbPath, backupDir } = makePaths();
    const serviceInit = new DatabaseService({ databaseFilePath: dbPath, backupDir });
    await serviceInit.initialize();
    serviceInit.close();

    const corruptBytes = Buffer.from('NOT-A-VALID-SQLITE-DATABASE-FILE-CONTENT');
    writeFileSync(dbPath, corruptBytes);

    const reopened = new DatabaseService({ databaseFilePath: dbPath, backupDir });
    openServices.push(reopened);
    await expect(reopened.initialize()).rejects.toThrow();
    expect(existsSync(dbPath)).toBe(true);
    expect(readFileSync(dbPath).equals(corruptBytes)).toBe(true);
    expect(reopened.getHealth().status).toBe('unavailable');
  });

  it('creates verified online backups, restores data cleanly, and rejects tampered backups', async () => {
    const { dbPath, backupDir } = makePaths();
    const service = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      maxBackupRetention: 2,
    });
    openServices.push(service);
    await service.initialize();

    const settings = new SettingsService(service);
    settings.updateSettings({ density: 'compact', logLevel: 'warn' });

    const backup = await service.createBackup('manual');
    expect(backup.sha256).toHaveLength(64);
    expect(backup.sizeBytes).toBeGreaterThan(0);

    // Mutate state after backup
    settings.updateSettings({ density: 'comfortable', logLevel: 'debug' });
    expect(settings.getSettings().density).toBe('comfortable');

    // Restore back to snapshot
    await service.restoreFromBackup(backup.id);
    expect(settings.getSettings().density).toBe('compact');
    expect(settings.getSettings().logLevel).toBe('warn');

    // Tamper with backup file and confirm restore rejects hash mismatch
    const backupFile = path.join(backupDir, backup.fileName);
    writeFileSync(backupFile, Buffer.from('tampered-data'));
    await expect(service.restoreFromBackup(backup.id)).rejects.toThrow(/SHA-256/i);
  });

  it('prunes backups beyond configured retention ceiling', async () => {
    const { dbPath, backupDir } = makePaths();
    const service = new DatabaseService({
      databaseFilePath: dbPath,
      backupDir,
      maxBackupRetention: 2,
    });
    openServices.push(service);
    await service.initialize();

    await service.createBackup('manual');
    await service.createBackup('manual');
    await service.createBackup('manual');

    expect(service.listBackups()).toHaveLength(2);
  });
});
