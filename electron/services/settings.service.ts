import type { AppSettingRow } from '@database/schema/types';
import {
  AppSettingsPatchSchema,
  AppSettingsSchema,
  DEFAULT_APP_SETTINGS,
  containsForbiddenCredentialKey,
  type AppSettings,
  type AppSettingsPatch,
} from '@shared/contracts/settings';
import type { DatabaseService } from './database.service';
import type { LoggerService } from './logger.service';

export class ForbiddenSettingKeyError extends Error {
  readonly key: string;

  constructor(key: string) {
    super(`Credential-like setting key "${key}" is prohibited in Phase 1 settings storage.`);
    this.name = 'ForbiddenSettingKeyError';
    this.key = key;
  }
}

export class SettingsService {
  private readonly database: DatabaseService;
  private readonly logger?: LoggerService;

  constructor(database: DatabaseService, logger?: LoggerService) {
    this.database = database;
    this.logger = logger;
  }

  getSettings(): AppSettings {
    const db = this.database.getConnection();
    const rows = db.prepare('SELECT key, value_json, updated_at FROM app_settings').all() as AppSettingRow[];

    const merged: Record<string, unknown> = { ...DEFAULT_APP_SETTINGS };
    for (const row of rows) {
      if (!(row.key in DEFAULT_APP_SETTINGS)) continue;
      try {
        merged[row.key] = JSON.parse(row.value_json);
      } catch {
        // Ignore corrupt single setting value and fall back to default safely.
        this.logger?.warn('settings', 'invalid-stored-value', `Ignored invalid JSON for setting "${row.key}".`);
      }
    }

    const parsed = AppSettingsSchema.safeParse(merged);
    if (!parsed.success) {
      this.logger?.warn('settings', 'fallback-defaults', 'Stored settings failed validation; using defaults.');
      return { ...DEFAULT_APP_SETTINGS };
    }
    return parsed.data;
  }

  updateSettings(rawPatch: unknown): AppSettings {
    if (rawPatch && typeof rawPatch === 'object' && !Array.isArray(rawPatch)) {
      const forbiddenKey = containsForbiddenCredentialKey(rawPatch as Record<string, unknown>);
      if (forbiddenKey) {
        this.logger?.warn('settings', 'forbidden-key-rejected', 'Rejected credential-like setting key.', {
          context: { key: forbiddenKey },
          errorCode: 'FORBIDDEN_SETTING_KEY',
        });
        throw new ForbiddenSettingKeyError(forbiddenKey);
      }
    }

    const patch: AppSettingsPatch = AppSettingsPatchSchema.parse(rawPatch);
    const db = this.database.getConnection();
    const now = new Date().toISOString();

    const upsert = db.prepare(`
      INSERT INTO app_settings (key, value_json, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
    `);

    const applyPatch = db.transaction((entries: Array<[string, unknown]>) => {
      for (const [key, value] of entries) {
        if (value === undefined) continue;
        upsert.run(key, JSON.stringify(value), now);
      }
    });

    applyPatch(Object.entries(patch));

    const updated = this.getSettings();
    if (patch.logLevel) {
      this.logger?.setMinLevel(updated.logLevel);
    }
    this.logger?.info('settings', 'updated', 'Updated application preferences.', {
      context: { changedKeys: Object.keys(patch) },
    });

    return updated;
  }

  resetSettings(): AppSettings {
    const db = this.database.getConnection();
    db.prepare('DELETE FROM app_settings').run();
    this.logger?.setMinLevel(DEFAULT_APP_SETTINGS.logLevel);
    this.logger?.info('settings', 'reset', 'Reset application preferences to defaults.');
    return { ...DEFAULT_APP_SETTINGS };
  }
}
