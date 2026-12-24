import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { promisify } from 'node:util';
import { redactString } from '../security/redaction';

const execFileAsync = promisify(execFile);

/**
 * Explicitly allowlisted Docker CLI subcommands used by KYJI CYBERLAB's narrow adapter.
 * No generic command execution, no `pull`, no `run --privileged`, no shell.
 * `scoped-exec` is strictly internal to `DockerLabProvider.runScopedOperation()`
 * after verifying KYJI ownership labels, running state, and internal network isolation.
 */
export const ALLOWED_DOCKER_OPERATIONS = new Set([
  'version',
  'info',
  'image-inspect',
  'network-create',
  'network-inspect',
  'network-connect',
  'network-disconnect',
  'network-rm',
  'network-ls',
  'create',
  'start',
  'stop',
  'pause',
  'unpause',
  'restart',
  'inspect',
  'stats',
  'rm',
  'ps',
  'scoped-exec',
]);

export type DockerRunnerFailureKind =
  | 'not-installed'
  | 'daemon-stopped'
  | 'inaccessible'
  | 'timeout'
  | 'unsupported'
  | 'command-failed';

export interface DockerRunResult {
  readonly ok: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number | null;
  readonly failureKind?: DockerRunnerFailureKind;
  readonly errorMessage?: string;
}

export interface DockerRunnerOptions {
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
  readonly maxOutputBytes?: number;
}

export type DockerExecFn = (
  operation: string,
  args: readonly string[],
  options?: DockerRunnerOptions,
) => Promise<DockerRunResult>;

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BUFFER = 512 * 1024; // 512 KB bounded stdout/stderr

/**
 * Resolves the Docker CLI executable from fixed standard paths or `docker` / `docker.exe`.
 * Never invokes a shell to search PATH.
 */
export function resolveDockerExecutable(platform: NodeJS.Platform = process.platform): string {
  const candidates =
    platform === 'win32'
      ? [
          'C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe',
          'C:\\ProgramData\\DockerDesktop\\version-bin\\docker.exe',
        ]
      : ['/usr/bin/docker', '/usr/local/bin/docker', '/opt/homebrew/bin/docker'];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return platform === 'win32' ? 'docker.exe' : 'docker';
}

/**
 * Builds a minimal safe environment excluding arbitrary user secrets or overrides.
 */
function buildMinimalEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  const allowedKeys =
    process.platform === 'win32'
      ? ['SYSTEMROOT', 'WINDIR', 'PATH', 'TEMP', 'TMP', 'USERPROFILE', 'PROGRAMDATA']
      : ['PATH', 'HOME', 'TMPDIR', 'DOCKER_HOST', 'XDG_RUNTIME_DIR'];

  for (const key of allowedKeys) {
    const val = process.env[key];
    if (val !== undefined) {
      env[key] = val;
    }
  }
  return env;
}

export function classifyDockerFailure(
  error: unknown,
  stderr = '',
): { kind: DockerRunnerFailureKind; message: string } {
  const combined = `${error instanceof Error ? error.message : String(error)} ${stderr}`.trim();
  const code = (error as NodeJS.ErrnoException | undefined)?.code;

  if (code === 'ENOENT' || /not recognized|executable file not found|ENOENT/i.test(combined)) {
    return {
      kind: 'not-installed',
      message: 'Docker CLI is not installed or not accessible in standard locations.',
    };
  }
  if (
    code === 'ETIMEDOUT' ||
    (error as { killed?: boolean } | undefined)?.killed ||
    /timed out|AbortError|aborted/i.test(combined)
  ) {
    return {
      kind: 'timeout',
      message: 'Docker operation timed out or was cancelled.',
    };
  }
  if (
    /permission denied|access is denied|EACCES|EPERM|got permission denied while trying to connect/i.test(
      combined,
    )
  ) {
    return {
      kind: 'inaccessible',
      message: 'Docker daemon is inaccessible due to insufficient permissions.',
    };
  }
  if (
    /cannot connect to the docker daemon|is the docker daemon running|error during connect|npipe:\/\/\/\/\.\/pipe\/docker_engine|connection refused/i.test(
      combined,
    )
  ) {
    return {
      kind: 'daemon-stopped',
      message: 'Docker daemon is not running or cannot be reached.',
    };
  }
  if (/unknown flag|not supported|requires API version/i.test(combined)) {
    return {
      kind: 'unsupported',
      message: redactString(combined).slice(0, 300) || 'Docker capability is unsupported.',
    };
  }

  return {
    kind: 'command-failed',
    message: redactString(stderr || (error instanceof Error ? error.message : 'Docker command failed.')).slice(
      0,
      300,
    ),
  };
}

/**
 * Creates a strictly allowlisted Docker CLI runner backed by `child_process.execFile`.
 *
 * Security invariants:
 * - `shell: false` always; argument arrays only (no string concatenation or shell parsing).
 * - Rejects operations outside ALLOWED_DOCKER_OPERATIONS.
 * - Rejects null bytes or newline injection inside any argument.
 * - Enforces bounded timeout and bounded stdout/stderr buffers.
 * - Redacts secrets from returned error text.
 */
export function createDockerRunner(executablePath = resolveDockerExecutable()): DockerExecFn {
  return async (
    operation: string,
    args: readonly string[],
    options: DockerRunnerOptions = {},
  ): Promise<DockerRunResult> => {
    if (!ALLOWED_DOCKER_OPERATIONS.has(operation)) {
      return {
        ok: false,
        stdout: '',
        stderr: '',
        exitCode: null,
        failureKind: 'unsupported',
        errorMessage: `Operation "${operation}" is not in the Docker adapter allowlist.`,
      };
    }

    for (const arg of args) {
      if (typeof arg !== 'string' || arg.includes('\0') || arg.includes('\n') || arg.includes('\r')) {
        return {
          ok: false,
          stdout: '',
          stderr: '',
          exitCode: null,
          failureKind: 'command-failed',
          errorMessage: 'Rejected Docker argument containing control characters.',
        };
      }
    }

    const timeoutMs = Math.min(Math.max(options.timeoutMs ?? DEFAULT_TIMEOUT_MS, 500), 120_000);
    const maxBuffer = Math.min(Math.max(options.maxOutputBytes ?? DEFAULT_MAX_BUFFER, 4096), 2 * 1024 * 1024);

    try {
      const result = await execFileAsync(executablePath, [...args], {
        shell: false,
        windowsHide: true,
        timeout: timeoutMs,
        maxBuffer,
        signal: options.signal,
        env: buildMinimalEnv(),
      });
      return {
        ok: true,
        stdout: result.stdout,
        stderr: result.stderr,
        exitCode: 0,
      };
    } catch (error) {
      const errObj = error as { stdout?: string; stderr?: string; code?: number | string };
      const stderr = typeof errObj?.stderr === 'string' ? errObj.stderr : '';
      const stdout = typeof errObj?.stdout === 'string' ? errObj.stdout : '';
      const classified = classifyDockerFailure(error, stderr);
      return {
        ok: false,
        stdout,
        stderr,
        exitCode: typeof errObj?.code === 'number' ? errObj.code : null,
        failureKind: classified.kind,
        errorMessage: classified.message,
      };
    }
  };
}
