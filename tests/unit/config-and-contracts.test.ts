import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AppSettingsPatchSchema,
  AppSettingsSchema,
  DEFAULT_APP_SETTINGS,
  containsForbiddenCredentialKey,
} from '@shared/contracts/settings';
import { WORKSPACE_DEFINITIONS } from '@shared/contracts/workspaces';
import {
  createAppConfig,
  parseBuildEnvironment,
  resolveRuntimePaths,
} from '@electron/services/config.service';
import { resolveBundlePaths } from '@electron/main/paths';

describe('Configuration service & shared contracts', () => {
  it('exposes exactly all nine approved workspaces with all nine available in Phase 8', () => {
    expect(WORKSPACE_DEFINITIONS).toHaveLength(9);
    const available = WORKSPACE_DEFINITIONS.filter((ws) => ws.availability === 'available');
    expect(available.map((ws) => ws.id)).toEqual([
      'command-centre',
      'lab-manager',
      'offensive-security',
      'defensive-security',
      'network-analysis',
      'digital-forensics',
      'academy',
      'ai-assistant',
      'reports-research',
    ]);

    const ids = new Set(WORKSPACE_DEFINITIONS.map((ws) => ws.id));
    expect(ids.size).toBe(9);
    expect(ids.has('lab-manager')).toBe(true);
    expect(ids.has('offensive-security')).toBe(true);
    expect(ids.has('defensive-security')).toBe(true);
    expect(ids.has('network-analysis')).toBe(true);
    expect(ids.has('digital-forensics')).toBe(true);
    expect(ids.has('academy')).toBe(true);
    expect(ids.has('ai-assistant')).toBe(true);
    expect(ids.has('reports-research')).toBe(true);
  });

  it('validates default settings strictly and rejects unknown keys', () => {
    expect(AppSettingsSchema.parse(DEFAULT_APP_SETTINGS)).toEqual(DEFAULT_APP_SETTINGS);
    expect(() =>
      AppSettingsPatchSchema.parse({ unknownKey: true }),
    ).toThrow();
  });

  it('detects prohibited credential-like keys in settings payloads', () => {
    expect(containsForbiddenCredentialKey({ density: 'compact' })).toBeNull();
    expect(containsForbiddenCredentialKey({ apiKey: '123' })).toBe('apiKey');
    expect(containsForbiddenCredentialKey({ gemini_api_key: '123' })).toBe('gemini_api_key');
    expect(containsForbiddenCredentialKey({ password: 'abc' })).toBe('password');
    expect(containsForbiddenCredentialKey({ accessToken: 'xyz' })).toBe('accessToken');
    expect(containsForbiddenCredentialKey({ client_secret: 's' })).toBe('client_secret');
  });

  it('accepts loopback dev server URLs and rejects remote origins', () => {
    expect(
      parseBuildEnvironment({
        NODE_ENV: 'development',
        KYJI_DEV_SERVER_URL: 'http://127.0.0.1:5173',
      }),
    ).toEqual({
      nodeEnv: 'development',
      devServerUrl: 'http://127.0.0.1:5173',
      logLevelOverride: undefined,
    });

    expect(() =>
      parseBuildEnvironment({
        NODE_ENV: 'development',
        KYJI_DEV_SERVER_URL: 'https://evil.example.com',
      }),
    ).toThrow();

    expect(() =>
      parseBuildEnvironment({
        NODE_ENV: 'production',
        KYJI_LOG_LEVEL: 'verbose',
      }),
    ).toThrow();
  });

  it('resolves controlled runtime and bundle paths deterministically', () => {
    const userData = path.resolve('/tmp/kyji-user-data');
    const paths = resolveRuntimePaths(userData);
    expect(paths.databaseFilePath).toBe(path.join(userData, 'data', 'kyji-cyberlab.sqlite'));
    expect(paths.backupDir).toBe(path.join(userData, 'backups'));
    expect(paths.logFilePath).toBe(path.join(userData, 'logs', 'kyji-app.jsonl'));

    const config = createAppConfig(userData, { NODE_ENV: 'production', KYJI_LOG_LEVEL: 'warn' });
    expect(config.effectiveLogLevel).toBe('warn');

    const bundle = resolveBundlePaths('/app/dist-electron/main', '/app');
    expect(bundle.preloadScriptPath).toBe(path.resolve('/app/dist-electron/preload/index.cjs'));
    expect(bundle.rendererIndexPath).toBe(path.resolve('/app/dist/index.html'));
  });
});
