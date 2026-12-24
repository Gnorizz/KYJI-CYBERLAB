import type Database from 'better-sqlite3';

export interface MigrationDefinition {
  readonly version: number;
  readonly name: string;
  readonly description: string;
  readonly destructive: boolean;
  up(db: Database.Database): void;
}

export interface AppliedMigrationRow {
  version: number;
  name: string;
  description: string;
  applied_at: string;
  checksum: string;
}

export interface AppMetadataRow {
  key: string;
  value: string;
  updated_at: string;
}

export interface AppSettingRow {
  key: string;
  value_json: string;
  updated_at: string;
}

export interface AppStateRow {
  key: string;
  value_json: string;
  updated_at: string;
}

export interface BackupRecordRow {
  id: string;
  file_name: string;
  created_at: string;
  reason: 'manual' | 'pre-migration';
  schema_version: number;
  size_bytes: number;
  sha256: string;
}
