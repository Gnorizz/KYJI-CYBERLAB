import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Phase 1 baseline schema.
 *
 * Scope is strictly limited to desktop foundation tables:
 * - schema_migrations: tracks applied versioned migrations and checksums
 * - app_metadata: key/value installation & format metadata (secret-free)
 * - app_settings: validated, secret-free user preferences
 * - app_state: non-sensitive local application lifecycle state
 * - backup_records: metadata and SHA-256 checksums for controlled SQLite backups
 *
 * Future domains (labs, missions, execution jobs, evidence, security audit)
 * are intentionally deferred to their respective implementation phases.
 */
export const migration001InitialFoundation: MigrationDefinition = {
  version: 1,
  name: '001_initial_foundation',
  description: 'Create Phase 1 foundation tables for metadata, settings, app state, and backups.',
  destructive: false,
  up(db: Database.Database): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS app_metadata (
        key TEXT PRIMARY KEY NOT NULL,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY NOT NULL,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS app_state (
        key TEXT PRIMARY KEY NOT NULL,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS backup_records (
        id TEXT PRIMARY KEY NOT NULL,
        file_name TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        reason TEXT NOT NULL CHECK (reason IN ('manual', 'pre-migration')),
        schema_version INTEGER NOT NULL CHECK (schema_version >= 0),
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        sha256 TEXT NOT NULL CHECK (length(sha256) = 64)
      );
    `);
  },
};
