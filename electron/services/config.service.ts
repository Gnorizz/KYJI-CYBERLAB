import path from 'node:path';
import { z } from 'zod';
import {
  DEFAULT_APP_SETTINGS,
  LogLevelSchema,
  type AppSettings,
  type LogLevel,
} from '@shared/contracts/settings';

export const BuildEnvironmentSchema = z
  .object({
    nodeEnv: z.enum(['development', 'production', 'test']),
    devServerUrl: z.string().url().optional(),
    logLevelOverride: LogLevelSchema.optional(),
  })
  .strict();

export type BuildEnvironmentConfig = z.infer<typeof BuildEnvironmentSchema>;

export interface RuntimePaths {
  readonly userDataDir: string;
  readonly dataDir: string;
  readonly databaseFilePath: string;
  readonly backupDir: string;
  readonly logDir: string;
  readonly logFilePath: string;
}

export interface AppConfig {
  readonly defaults: Readonly<AppSettings>;
  readonly environment: BuildEnvironmentConfig;
  readonly paths: RuntimePaths;
  readonly databaseFileName: string;
  readonly maxRecentLogs: number;
  readonly maxLogFileBytes: number;
  readonly maxBackupRetention: number;
  readonly effectiveLogLevel: LogLevel;
}

export const APPLICATION_DEFAULTS = {
  databaseFileName: 'kyji-cyberlab.sqlite',
  maxRecentLogs: 200,
  maxLogFileBytes: 5 * 1024 * 1024, // 5 MB rotation ceiling
  maxBackupRetention: 20,
} as const;

export function parseBuildEnvironment(env: NodeJS.ProcessEnv): BuildEnvironmentConfig {
  const rawNodeEnv = env['NODE_ENV'];
  const nodeEnv: 'development' | 'production' | 'test' =
    rawNodeEnv === 'development' || rawNodeEnv === 'test' ? rawNodeEnv : 'production';

  const rawDevUrl = env['KYJI_DEV_SERVER_URL'];
  let devServerUrl: string | undefined;
  if (rawDevUrl && rawDevUrl.trim().length > 0) {
    const parsed = new URL(rawDevUrl.trim());
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
    ) {
      devServerUrl = parsed.origin;
    } else {
      throw new Error('KYJI_DEV_SERVER_URL must be an http:// loopback origin.');
    }
  }

  const rawLogLevel = env['KYJI_LOG_LEVEL'];
  const logLevelOverride =
    rawLogLevel && rawLogLevel.trim().length > 0
      ? LogLevelSchema.parse(rawLogLevel.trim().toLowerCase())
      : undefined;

  return BuildEnvironmentSchema.parse({
    nodeEnv,
    devServerUrl,
    logLevelOverride,
  });
}

export function resolveRuntimePaths(userDataDir: string): RuntimePaths {
  const resolvedUserData = path.resolve(userDataDir);
  const dataDir = path.join(resolvedUserData, 'data');
  const backupDir = path.join(resolvedUserData, 'backups');
  const logDir = path.join(resolvedUserData, 'logs');

  return {
    userDataDir: resolvedUserData,
    dataDir,
    databaseFilePath: path.join(dataDir, APPLICATION_DEFAULTS.databaseFileName),
    backupDir,
    logDir,
    logFilePath: path.join(logDir, 'kyji-app.jsonl'),
  };
}

export function createAppConfig(
  userDataDir: string,
  env: NodeJS.ProcessEnv = process.env,
  userSettings?: Partial<AppSettings>,
): AppConfig {
  const environment = parseBuildEnvironment(env);
  const paths = resolveRuntimePaths(userDataDir);
  const effectiveLogLevel =
    environment.logLevelOverride ?? userSettings?.logLevel ?? DEFAULT_APP_SETTINGS.logLevel;

  return {
    defaults: DEFAULT_APP_SETTINGS,
    environment,
    paths,
    databaseFileName: APPLICATION_DEFAULTS.databaseFileName,
    maxRecentLogs: APPLICATION_DEFAULTS.maxRecentLogs,
    maxLogFileBytes: APPLICATION_DEFAULTS.maxLogFileBytes,
    maxBackupRetention: APPLICATION_DEFAULTS.maxBackupRetention,
    effectiveLogLevel,
  };
}
