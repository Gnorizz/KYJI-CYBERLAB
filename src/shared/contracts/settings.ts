import { z } from 'zod';
import { WORKSPACE_DEFINITIONS, type WorkspaceId } from './workspaces';

export const FORBIDDEN_CREDENTIAL_KEY_PATTERN =
  /(api[_-]?key|secret|password|passwd|token|credential|private[_-]?key|auth[_-]?header|bearer)/i;

export const LogLevelSchema = z.enum(['debug', 'info', 'warn', 'error']);
export type LogLevel = z.infer<typeof LogLevelSchema>;

export const WorkspaceIdSchema = z.enum(
  WORKSPACE_DEFINITIONS.map((ws) => ws.id) as [WorkspaceId, ...WorkspaceId[]],
);

export const DensityModeSchema = z.enum(['comfortable', 'compact']);
export type DensityMode = z.infer<typeof DensityModeSchema>;

/**
 * Phase 1 settings are strictly secret-free.
 * Credentials, API keys, passwords, and tokens must never be stored here.
 * OS-protected credential storage is scheduled for Phase 8.
 */
export const AppSettingsSchema = z
  .object({
    defaultWorkspace: WorkspaceIdSchema,
    density: DensityModeSchema,
    reduceMotion: z.boolean(),
    sidebarCollapsed: z.boolean(),
    logLevel: LogLevelSchema,
    confirmBeforeExit: z.boolean(),
    autoBackupBeforeMigration: z.boolean(),
  })
  .strict();

export type AppSettings = z.infer<typeof AppSettingsSchema>;

export const DEFAULT_APP_SETTINGS: AppSettings = {
  defaultWorkspace: 'command-centre',
  density: 'comfortable',
  reduceMotion: false,
  sidebarCollapsed: false,
  logLevel: 'info',
  confirmBeforeExit: false,
  autoBackupBeforeMigration: true,
};

export const AppSettingsPatchSchema = AppSettingsSchema.partial().strict();
export type AppSettingsPatch = z.infer<typeof AppSettingsPatchSchema>;

export function containsForbiddenCredentialKey(input: Record<string, unknown>): string | null {
  for (const key of Object.keys(input)) {
    if (FORBIDDEN_CREDENTIAL_KEY_PATTERN.test(key)) {
      return key;
    }
  }
  return null;
}

export const SETTING_DESCRIPTIONS: Record<keyof AppSettings, { label: string; description: string }> = {
  defaultWorkspace: {
    label: 'Default workspace',
    description: 'Workspace opened automatically when launching KYJI CYBERLAB.',
  },
  density: {
    label: 'Interface density',
    description: 'Controls table and panel spacing across desktop views.',
  },
  reduceMotion: {
    label: 'Reduce motion',
    description: 'Minimises interface transitions for accessibility and lower-power hardware.',
  },
  sidebarCollapsed: {
    label: 'Collapse navigation sidebar',
    description: 'Starts with a compact navigation rail to preserve horizontal workspace width.',
  },
  logLevel: {
    label: 'Application log level',
    description: 'Minimum severity recorded in non-sensitive local diagnostic logs.',
  },
  confirmBeforeExit: {
    label: 'Confirm before closing',
    description: 'Prompts before exiting the desktop application window.',
  },
  autoBackupBeforeMigration: {
    label: 'Backup before schema migration',
    description: 'Creates a verified SQLite backup copy before applying pending database migrations.',
  },
};
