import { z } from 'zod';
import { LogLevelSchema } from './settings';

export const AppInfoSchema = z
  .object({
    productName: z.string().min(1),
    pronunciation: z.literal('KAIJI'),
    version: z.string().min(1),
    phase: z.enum([
      'Phase 1 — Desktop Foundation',
      'Phase 2 — Execution & Isolation Foundation',
      'Phase 3 — Cyber Range Engine',
      'Phase 4 — Mission & Challenge Engine',
      'Phase 5 — First Real Operations',
      'Phase 6 — Defensive Security',
      'Phase 7 — Advanced Environments',
      'Phase 8 — Intelligence & Forensics',
      'Phase 9 — Academy & Content Expansion',
    ]),
    isPackaged: z.boolean(),
    environment: z.enum(['development', 'production']),
    platform: z.string().min(1),
    arch: z.string().min(1),
    electronVersion: z.string().min(1),
    nodeVersion: z.string().min(1),
    chromiumVersion: z.string().min(1),
    sqliteDriver: z.literal('better-sqlite3'),
  })
  .strict();

export type AppInfo = z.infer<typeof AppInfoSchema>;

export const DatabaseHealthSchema = z
  .object({
    status: z.enum(['ready', 'degraded', 'unavailable']),
    driver: z.literal('better-sqlite3'),
    sqliteVersion: z.string().nullable(),
    schemaVersion: z.number().int().nonnegative(),
    appliedMigrations: z.number().int().nonnegative(),
    databaseFileName: z.string().min(1),
    backupCount: z.number().int().nonnegative(),
    lastBackupAt: z.string().nullable(),
    integrityCheck: z.enum(['ok', 'failed', 'unchecked']),
    journalMode: z.string().nullable(),
    sizeBytes: z.number().int().nonnegative().nullable(),
  })
  .strict();

export type DatabaseHealth = z.infer<typeof DatabaseHealthSchema>;

export const SystemReadinessSchema = z
  .object({
    database: DatabaseHealthSchema,
    configValid: z.boolean(),
    loggingActive: z.boolean(),
    electronSecurityBaseline: z
      .object({
        contextIsolation: z.literal(true),
        nodeIntegration: z.literal(false),
        sandbox: z.boolean(),
        cspActive: z.boolean(),
        senderValidationEnabled: z.literal(true),
      })
      .strict(),
    checkedAt: z.string().min(1),
  })
  .strict();

export type SystemReadiness = z.infer<typeof SystemReadinessSchema>;

export const BackupRecordSchema = z
  .object({
    id: z.string().min(1),
    fileName: z.string().min(1),
    createdAt: z.string().min(1),
    reason: z.enum(['manual', 'pre-migration']),
    schemaVersion: z.number().int().nonnegative(),
    sizeBytes: z.number().int().nonnegative(),
    sha256: z.string().length(64),
  })
  .strict();

export type BackupRecord = z.infer<typeof BackupRecordSchema>;

export const LogEntrySchema = z
  .object({
    id: z.string().min(1),
    timestamp: z.string().min(1),
    level: LogLevelSchema,
    source: z.string().min(1),
    event: z.string().min(1),
    message: z.string().min(1),
    context: z.record(z.string(), z.unknown()).optional(),
    errorCode: z.string().optional(),
  })
  .strict();

export type LogEntry = z.infer<typeof LogEntrySchema>;

export const LogsQuerySchema = z
  .object({
    minLevel: LogLevelSchema.optional(),
    limit: z.number().int().min(1).max(200).optional(),
  })
  .strict();

export type LogsQuery = z.infer<typeof LogsQuerySchema>;
