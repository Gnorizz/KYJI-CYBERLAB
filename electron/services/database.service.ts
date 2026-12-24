import { createHash, randomUUID } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  unlinkSync,
} from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import { MIGRATIONS } from '@database/migrations/index';
import type {
  AppliedMigrationRow,
  BackupRecordRow,
  MigrationDefinition,
} from '@database/schema/types';
import type { BackupRecord, DatabaseHealth } from '@shared/contracts/app';
import type { LoggerService } from './logger.service';

export interface DatabaseServiceOptions {
  readonly databaseFilePath: string;
  readonly backupDir: string;
  readonly migrations?: readonly MigrationDefinition[];
  readonly autoBackupBeforeMigration?: boolean;
  readonly maxBackupRetention?: number;
  readonly logger?: LoggerService;
}

export class DatabaseError extends Error {
  readonly code: 'DATABASE_ERROR' | 'DATABASE_UNAVAILABLE' | 'BACKUP_FAILED';

  constructor(
    code: 'DATABASE_ERROR' | 'DATABASE_UNAVAILABLE' | 'BACKUP_FAILED',
    message: string,
    cause?: unknown,
  ) {
    super(message, { cause });
    this.name = 'DatabaseError';
    this.code = code;
  }
}

function sha256File(filePath: string): string {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  return hash.digest('hex');
}

function computeMigrationChecksum(migration: MigrationDefinition): string {
  const hash = createHash('sha256');
  hash.update(`${migration.version}:${migration.name}:${migration.description}:${migration.up.toString()}`);
  return hash.digest('hex');
}

function resolveInsideDirectory(baseDir: string, fileName: string): string {
  const resolvedBase = path.resolve(baseDir);
  const candidate = path.resolve(resolvedBase, path.basename(fileName));
  if (candidate !== path.join(resolvedBase, fileName) || !candidate.startsWith(resolvedBase + path.sep)) {
    throw new DatabaseError('BACKUP_FAILED', 'Backup file path escaped controlled backup directory.');
  }
  return candidate;
}

export class DatabaseService {
  private readonly databaseFilePath: string;
  private readonly backupDir: string;
  private readonly migrations: readonly MigrationDefinition[];
  private readonly autoBackupBeforeMigration: boolean;
  private readonly maxBackupRetention: number;
  private readonly logger?: LoggerService;

  private db: Database.Database | null = null;
  private integrityStatus: 'ok' | 'failed' | 'unchecked' = 'unchecked';
  private initError: string | null = null;

  constructor(options: DatabaseServiceOptions) {
    this.databaseFilePath = path.resolve(options.databaseFilePath);
    this.backupDir = path.resolve(options.backupDir);
    this.migrations = options.migrations ?? MIGRATIONS;
    this.autoBackupBeforeMigration = options.autoBackupBeforeMigration ?? true;
    this.maxBackupRetention = options.maxBackupRetention ?? 20;
    this.logger = options.logger;
  }

  /**
   * Opens SQLite, configures safe pragmas, verifies integrity, and runs pending migrations.
   * Never silently deletes or recreates an existing database if opening or validation fails.
   */
  async initialize(): Promise<void> {
    if (this.db) return;

    try {
      mkdirSync(path.dirname(this.databaseFilePath), { recursive: true });
      mkdirSync(this.backupDir, { recursive: true });

      const existedBefore = existsSync(this.databaseFilePath);
      const db = new Database(this.databaseFilePath, { timeout: 5000 });

      db.pragma('journal_mode = WAL');
      db.pragma('foreign_keys = ON');
      db.pragma('synchronous = FULL');
      db.pragma('busy_timeout = 5000');

      const integrityRow = db.pragma('integrity_check', { simple: true }) as string;
      if (integrityRow !== 'ok') {
        this.integrityStatus = 'failed';
        db.close();
        this.initError = `SQLite integrity check returned: ${integrityRow}`;
        this.logger?.error('database', 'integrity-failed', this.initError, {
          errorCode: 'DATABASE_ERROR',
        });
        throw new DatabaseError('DATABASE_ERROR', this.initError);
      }

      this.integrityStatus = 'ok';
      this.db = db;

      this.ensureMigrationsTable(db);
      const pending = this.getPendingMigrations(db);

      if (existedBefore && pending.length > 0 && this.autoBackupBeforeMigration) {
        const currentSchemaVersion = this.getCurrentSchemaVersionInternal(db);
        const hasExistingSchema = currentSchemaVersion > 0;
        const hasDestructiveMigration = pending.some((m) => m.destructive);
        if (hasExistingSchema || hasDestructiveMigration) {
          await this.createBackup('pre-migration');
        }
      }

      this.applyMigrations(db, pending);
      this.upsertMetadata('app_schema_managed_by', 'kyji-cyberlab');
      this.initError = null;

      this.logger?.info('database', 'initialized', 'SQLite database initialized and verified.', {
        context: {
          schemaVersion: this.getCurrentSchemaVersion(),
          appliedMigrations: this.getAppliedMigrations().length,
          existedBefore,
        },
      });
    } catch (error) {
      if (this.db) {
        try {
          this.db.close();
        } catch {
          // Ignore close failure during rollback.
        }
        this.db = null;
      }
      const message = error instanceof Error ? error.message : 'Unknown database initialization error.';
      this.initError = message;
      if (error instanceof DatabaseError) {
        throw error;
      }
      this.logger?.error('database', 'init-failed', message, {
        errorCode: 'DATABASE_ERROR',
      });
      throw new DatabaseError('DATABASE_ERROR', `Failed to initialize SQLite database: ${message}`, error);
    }
  }

  private ensureMigrationsTable(db: Database.Database): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY NOT NULL,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL,
        applied_at TEXT NOT NULL,
        checksum TEXT NOT NULL
      );
    `);
  }

  private getPendingMigrations(db: Database.Database): MigrationDefinition[] {
    const applied = db
      .prepare('SELECT version, name, description, applied_at, checksum FROM schema_migrations ORDER BY version ASC')
      .all() as AppliedMigrationRow[];

    const appliedByVersion = new Map<number, AppliedMigrationRow>();
    for (const row of applied) {
      appliedByVersion.set(row.version, row);
    }

    const sorted = [...this.migrations].sort((a, b) => a.version - b.version);
    const pending: MigrationDefinition[] = [];

    for (const migration of sorted) {
      const existing = appliedByVersion.get(migration.version);
      if (existing) {
        if (existing.name !== migration.name) {
          throw new DatabaseError(
            'DATABASE_ERROR',
            `Migration version ${migration.version} name mismatch (db: ${existing.name}, code: ${migration.name}).`,
          );
        }
        continue;
      }
      pending.push(migration);
    }

    return pending;
  }

  private applyMigrations(db: Database.Database, pending: readonly MigrationDefinition[]): void {
    const insertMigration = db.prepare(`
      INSERT INTO schema_migrations (version, name, description, applied_at, checksum)
      VALUES (?, ?, ?, ?, ?)
    `);

    const runOne = db.transaction((migration: MigrationDefinition) => {
      migration.up(db);
      insertMigration.run(
        migration.version,
        migration.name,
        migration.description,
        new Date().toISOString(),
        computeMigrationChecksum(migration),
      );
    });

    for (const migration of pending) {
      runOne(migration);
      this.logger?.info('database', 'migration-applied', `Applied migration ${migration.name}.`, {
        context: { version: migration.version, destructive: migration.destructive },
      });
    }
  }

  getConnection(): Database.Database {
    if (!this.db) {
      throw new DatabaseError(
        'DATABASE_UNAVAILABLE',
        this.initError ?? 'SQLite database is not initialized.',
      );
    }
    return this.db;
  }

  isReady(): boolean {
    return this.db !== null && this.integrityStatus === 'ok';
  }

  private getCurrentSchemaVersionInternal(db: Database.Database): number {
    const row = db
      .prepare('SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations')
      .get() as { version: number };
    return row.version;
  }

  getCurrentSchemaVersion(): number {
    const db = this.getConnection();
    return this.getCurrentSchemaVersionInternal(db);
  }

  getAppliedMigrations(): AppliedMigrationRow[] {
    const db = this.getConnection();
    return db
      .prepare('SELECT version, name, description, applied_at, checksum FROM schema_migrations ORDER BY version ASC')
      .all() as AppliedMigrationRow[];
  }

  upsertMetadata(key: string, value: string): void {
    const db = this.getConnection();
    db.prepare(`
      INSERT INTO app_metadata (key, value, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
    `).run(key, value, new Date().toISOString());
  }

  getMetadata(key: string): string | null {
    const db = this.getConnection();
    const row = db.prepare('SELECT value FROM app_metadata WHERE key = ?').get(key) as
      | { value: string }
      | undefined;
    return row?.value ?? null;
  }

  async createBackup(reason: 'manual' | 'pre-migration' = 'manual'): Promise<BackupRecord> {
    const db = this.getConnection();
    mkdirSync(this.backupDir, { recursive: true });

    const id = randomUUID();
    const timestamp = new Date().toISOString();
    const safeStamp = timestamp.replace(/[:.]/g, '-');
    const schemaVersion = this.getCurrentSchemaVersionInternal(db);
    const fileName = `kyji-backup-v${schemaVersion}-${safeStamp}-${id.slice(0, 8)}.sqlite`;
    const destination = resolveInsideDirectory(this.backupDir, fileName);

    try {
      await db.backup(destination);
      const stats = statSync(destination);
      const sha256 = sha256File(destination);

      // Verify the backup file itself passes SQLite integrity_check.
      const verifyDb = new Database(destination, { readonly: true });
      try {
        const check = verifyDb.pragma('integrity_check', { simple: true }) as string;
        if (check !== 'ok') {
          throw new Error(`Backup integrity check failed: ${check}`);
        }
      } finally {
        verifyDb.close();
      }

      const record: BackupRecord = {
        id,
        fileName,
        createdAt: timestamp,
        reason,
        schemaVersion,
        sizeBytes: stats.size,
        sha256,
      };

      const hasBackupTable = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'backup_records'")
        .get();

      if (hasBackupTable) {
        db.prepare(`
          INSERT INTO backup_records (id, file_name, created_at, reason, schema_version, size_bytes, sha256)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(
          record.id,
          record.fileName,
          record.createdAt,
          record.reason,
          record.schemaVersion,
          record.sizeBytes,
          record.sha256,
        );
        this.pruneOldBackups(db);
      }

      this.logger?.info('database', 'backup-created', 'Created and verified SQLite backup.', {
        context: { reason, schemaVersion, sizeBytes: stats.size },
      });

      return record;
    } catch (error) {
      if (existsSync(destination)) {
        try {
          unlinkSync(destination);
        } catch {
          // Ignore cleanup failure for incomplete temp backup.
        }
      }
      const message = error instanceof Error ? error.message : 'Backup creation failed.';
      this.logger?.error('database', 'backup-failed', message, { errorCode: 'BACKUP_FAILED' });
      throw new DatabaseError('BACKUP_FAILED', `Failed to create database backup: ${message}`, error);
    }
  }

  private pruneOldBackups(db: Database.Database): void {
    const rows = db
      .prepare('SELECT id, file_name FROM backup_records ORDER BY created_at DESC')
      .all() as Array<{ id: string; file_name: string }>;

    if (rows.length <= this.maxBackupRetention) return;

    const excess = rows.slice(this.maxBackupRetention);
    const deleteStmt = db.prepare('DELETE FROM backup_records WHERE id = ?');

    for (const row of excess) {
      try {
        const filePath = resolveInsideDirectory(this.backupDir, row.file_name);
        if (existsSync(filePath)) {
          unlinkSync(filePath);
        }
        deleteStmt.run(row.id);
      } catch {
        // Keep metadata if file deletion fails so discrepancy stays visible.
      }
    }
  }

  listBackups(): BackupRecord[] {
    const db = this.getConnection();
    const rows = db
      .prepare(
        'SELECT id, file_name, created_at, reason, schema_version, size_bytes, sha256 FROM backup_records ORDER BY created_at DESC',
      )
      .all() as BackupRecordRow[];

    return rows.map((row) => ({
      id: row.id,
      fileName: row.file_name,
      createdAt: row.created_at,
      reason: row.reason,
      schemaVersion: row.schema_version,
      sizeBytes: row.size_bytes,
      sha256: row.sha256,
    }));
  }

  /**
   * Restores the active database from a verified backup inside the controlled backup directory.
   * Preserves a safety copy of the pre-restore file before swapping.
   */
  async restoreFromBackup(backupId: string): Promise<void> {
    const db = this.getConnection();
    const row = db
      .prepare('SELECT file_name, sha256 FROM backup_records WHERE id = ?')
      .get(backupId) as { file_name: string; sha256: string } | undefined;

    if (!row) {
      throw new DatabaseError('BACKUP_FAILED', 'Requested backup record was not found.');
    }

    const backupPath = resolveInsideDirectory(this.backupDir, row.file_name);
    if (!existsSync(backupPath)) {
      throw new DatabaseError('BACKUP_FAILED', 'Backup file is missing from backup directory.');
    }

    const actualHash = sha256File(backupPath);
    if (actualHash !== row.sha256) {
      throw new DatabaseError('BACKUP_FAILED', 'Backup SHA-256 verification failed.');
    }

    const existingCatalogRows = db
      .prepare(
        'SELECT id, file_name, created_at, reason, schema_version, size_bytes, sha256 FROM backup_records',
      )
      .all() as BackupRecordRow[];

    const preRestoreCopy = `${this.databaseFilePath}.pre-restore-${Date.now()}.bak`;
    this.close();

    try {
      if (existsSync(this.databaseFilePath)) {
        copyFileSync(this.databaseFilePath, preRestoreCopy);
      }
      copyFileSync(backupPath, this.databaseFilePath);

      // Remove stale WAL/SHM sidecar files before reopening restored file.
      for (const suffix of ['-wal', '-shm']) {
        const sidecar = `${this.databaseFilePath}${suffix}`;
        if (existsSync(sidecar)) {
          unlinkSync(sidecar);
        }
      }

      await this.initialize();

      // Re-index backup metadata that existed prior to restore so snapshots taken after
      // the restored point remain discoverable and verifiable.
      const restoredDb = this.getConnection();
      const insertBackup = restoredDb.prepare(`
        INSERT OR IGNORE INTO backup_records
          (id, file_name, created_at, reason, schema_version, size_bytes, sha256)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `);
      const syncCatalog = restoredDb.transaction((rows: BackupRecordRow[]) => {
        for (const entry of rows) {
          insertBackup.run(
            entry.id,
            entry.file_name,
            entry.created_at,
            entry.reason,
            entry.schema_version,
            entry.size_bytes,
            entry.sha256,
          );
        }
      });
      syncCatalog(existingCatalogRows);

      this.logger?.info('database', 'backup-restored', 'Database restored from verified backup.', {
        context: { backupId },
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Restore failed.';
      this.logger?.error('database', 'restore-failed', message, { errorCode: 'BACKUP_FAILED' });
      throw new DatabaseError('BACKUP_FAILED', `Failed to restore database backup: ${message}`, error);
    }
  }

  getHealth(): DatabaseHealth {
    const fileName = path.basename(this.databaseFilePath);
    if (!this.db) {
      return {
        status: 'unavailable',
        driver: 'better-sqlite3',
        sqliteVersion: null,
        schemaVersion: 0,
        appliedMigrations: 0,
        databaseFileName: fileName,
        backupCount: 0,
        lastBackupAt: null,
        integrityCheck: this.integrityStatus,
        journalMode: null,
        sizeBytes: existsSync(this.databaseFilePath) ? statSync(this.databaseFilePath).size : null,
      };
    }

    const sqliteVersion = (
      this.db.prepare('SELECT sqlite_version() AS version').get() as { version: string }
    ).version;
    const journalMode = this.db.pragma('journal_mode', { simple: true }) as string;
    const schemaVersion = this.getCurrentSchemaVersionInternal(this.db);
    const appliedMigrations = (
      this.db.prepare('SELECT COUNT(*) AS count FROM schema_migrations').get() as { count: number }
    ).count;
    const backupStats = this.db
      .prepare('SELECT COUNT(*) AS count, MAX(created_at) AS lastBackupAt FROM backup_records')
      .get() as { count: number; lastBackupAt: string | null };
    const sizeBytes = existsSync(this.databaseFilePath) ? statSync(this.databaseFilePath).size : null;

    return {
      status: this.integrityStatus === 'ok' ? 'ready' : 'degraded',
      driver: 'better-sqlite3',
      sqliteVersion,
      schemaVersion,
      appliedMigrations,
      databaseFileName: fileName,
      backupCount: backupStats.count,
      lastBackupAt: backupStats.lastBackupAt,
      integrityCheck: this.integrityStatus,
      journalMode,
      sizeBytes,
    };
  }

  close(): void {
    if (!this.db) return;
    try {
      this.db.close();
      this.logger?.info('database', 'closed', 'SQLite database connection closed cleanly.');
    } finally {
      this.db = null;
    }
  }
}
