import {
  KYJI_OWNERSHIP_LABELS,
  type CapabilityEnforcementState,
  type ProviderCapabilities,
  type ProviderStatus,
  type TargetHealthMetrics,
} from '@shared/contracts/range';
import { redactString } from '../security/redaction';
import { createDockerRunner, type DockerExecFn } from './docker-runner';
import {
  assertIsolationCapabilitiesEnforceable,
  isIpInCidr,
  validateHardeningSpec,
  validateImageReference,
  validateLabNetworkPolicy,
  verifyContainerIsolatedAttachment,
  verifyOwnershipLabels,
} from './policy';
import {
  ProviderError,
  type LabProvider,
  type LocalImageInspection,
  type ProviderAttachedNetwork,
  type ProviderContainerSpec,
  type ProviderNetworkInfo,
  type ProviderNetworkSpec,
  type ProviderOperationOptions,
  type ProviderResourceSummary,
  type ScopedOperationRequest,
  type ScopedOperationResult,
} from './provider';

const UNKNOWN_CAPABILITIES: ProviderCapabilities = {
  internalIsolatedNetworks: 'unknown',
  cpuLimits: 'unknown',
  memoryLimits: 'unknown',
  pidLimits: 'unknown',
  storageQuotas: 'unknown',
  readOnlyRootFs: 'unknown',
  capDropAll: 'unknown',
  noNewPrivileges: 'unknown',
  rootlessMode: 'unknown',
  containerStats: 'unknown',
};

function parseJsonSafe<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function parseMemoryMbFromStats(memUsageRaw: string | undefined): {
  usageMb: number | null;
  limitMb: number | null;
} {
  if (!memUsageRaw || typeof memUsageRaw !== 'string') {
    return { usageMb: null, limitMb: null };
  }
  const parts = memUsageRaw.split('/');
  if (parts.length !== 2) return { usageMb: null, limitMb: null };

  const parseUnit = (val: string): number | null => {
    const match = val.trim().match(/^([0-9]+(?:\.[0-9]+)?)\s*(B|KiB|MiB|GiB|kB|MB|GB)$/i);
    if (!match) return null;
    const n = Number(match[1]);
    if (!Number.isFinite(n)) return null;
    const unit = match[2]!.toLowerCase();
    switch (unit) {
      case 'b':
        return Math.round((n / (1024 * 1024)) * 100) / 100;
      case 'kib':
      case 'kb':
        return Math.round((n / 1024) * 100) / 100;
      case 'mib':
      case 'mb':
        return Math.round(n * 100) / 100;
      case 'gib':
      case 'gb':
        return Math.round(n * 1024 * 100) / 100;
      default:
        return null;
    }
  };

  return {
    usageMb: parseUnit(parts[0]!),
    limitMb: parseUnit(parts[1]!),
  };
}

function parseDockerLabels(rawLabels: unknown): Record<string, string> {
  if (!rawLabels || typeof rawLabels !== 'object' || Array.isArray(rawLabels)) {
    return {};
  }
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(rawLabels as Record<string, unknown>)) {
    if (typeof value === 'string') {
      out[key] = value;
    }
  }
  return out;
}

function parseLineJsonLabels(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const pair of raw.split(',')) {
    const eq = pair.indexOf('=');
    if (eq > 0) {
      out[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
    }
  }
  return out;
}

/**
 * Initial Phase 3 LabProvider backed by a narrowly allowlisted Docker CLI runner.
 *
 * Security invariants:
 * - Zero shell parsing; uses `execFile` with fixed executable resolution & arg arrays.
 * - Never installs Docker Desktop, never pulls images, never runs privileged containers,
 *   never uses host networking, never mounts Docker socket or sensitive host paths.
 * - Never mutates or deletes any resource unless KYJI ownership labels are verified.
 * - Fails closed when Docker is unavailable, stopped, inaccessible, unsupported, or
 *   returns malformed inspection payloads.
 */
export class DockerLabProvider implements LabProvider {
  readonly providerId = 'docker';
  readonly providerKind = 'docker' as const;
  readonly displayName = 'Docker Engine / Desktop';

  private readonly exec: DockerExecFn;
  private cachedStatus: ProviderStatus | null = null;
  private cachedAtMs = 0;
  private readonly statusCacheTtlMs: number;

  constructor(execFn?: DockerExecFn, statusCacheTtlMs = 15_000) {
    this.exec = execFn ?? createDockerRunner();
    this.statusCacheTtlMs = statusCacheTtlMs;
  }

  private markCached(status: ProviderStatus): ProviderStatus {
    this.cachedStatus = status;
    this.cachedAtMs = Date.now();
    return status;
  }

  async inspectStatus(options: ProviderOperationOptions = {}): Promise<ProviderStatus> {
    if (
      this.cachedStatus &&
      Date.now() - this.cachedAtMs < this.statusCacheTtlMs &&
      !options.signal
    ) {
      return this.cachedStatus;
    }

    const checkedAt = new Date().toISOString();
    const versionRes = await this.exec(
      'version',
      ['version', '--format', '{{json .}}'],
      { timeoutMs: options.timeoutMs ?? 5_000, signal: options.signal },
    );

    if (!versionRes.ok) {
      if (versionRes.failureKind === 'not-installed') {
        return this.markCached({
          providerId: this.providerId,
          providerKind: this.providerKind,
          displayName: this.displayName,
          availability: 'unavailable',
          daemonRunning: false,
          version: null,
          apiVersion: null,
          capabilities: UNKNOWN_CAPABILITIES,
          message: versionRes.errorMessage ?? 'Docker CLI is not installed.',
          guidance:
            'Install Docker Desktop (Windows) or Docker Engine manually if you want local container labs. KYJI CYBERLAB never installs Docker automatically.',
          checkedAt,
          isStale: false,
        });
      }
      if (versionRes.failureKind === 'inaccessible') {
        return this.markCached({
          providerId: this.providerId,
          providerKind: this.providerKind,
          displayName: this.displayName,
          availability: 'inaccessible',
          daemonRunning: false,
          version: null,
          apiVersion: null,
          capabilities: UNKNOWN_CAPABILITIES,
          message: versionRes.errorMessage ?? 'Docker daemon is inaccessible.',
          guidance:
            'Check local Docker permissions (e.g., docker-users group on Windows) before retrying.',
          checkedAt,
          isStale: false,
        });
      }
      if (versionRes.failureKind === 'daemon-stopped') {
        return this.markCached({
          providerId: this.providerId,
          providerKind: this.providerKind,
          displayName: this.displayName,
          availability: 'stopped',
          daemonRunning: false,
          version: null,
          apiVersion: null,
          capabilities: UNKNOWN_CAPABILITIES,
          message: versionRes.errorMessage ?? 'Docker daemon is not running.',
          guidance:
            'Start Docker Desktop or the Docker service manually, then click Refresh provider status.',
          checkedAt,
          isStale: false,
        });
      }
      return this.markCached({
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        availability: versionRes.failureKind === 'unsupported' ? 'unsupported' : 'unknown',
        daemonRunning: false,
        version: null,
        apiVersion: null,
        capabilities: UNKNOWN_CAPABILITIES,
        message: versionRes.errorMessage ?? 'Unable to verify Docker availability.',
        guidance: 'Confirm Docker CLI works locally and retry inspection.',
        checkedAt,
        isStale: false,
      });
    }

    const parsedVersion = parseJsonSafe<{
      Server?: { Version?: string; ApiVersion?: string };
      Client?: { Version?: string; ApiVersion?: string };
    }>(versionRes.stdout.trim());

    if (!parsedVersion) {
      return this.markCached({
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        availability: 'unsupported',
        daemonRunning: false,
        version: null,
        apiVersion: null,
        capabilities: UNKNOWN_CAPABILITIES,
        message: 'Docker CLI returned malformed version output that could not be parsed.',
        guidance: 'Confirm a supported Docker CLI is installed and retry inspection.',
        checkedAt,
        isStale: false,
      });
    }

    if (!parsedVersion.Server?.Version) {
      return this.markCached({
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        availability: 'stopped',
        daemonRunning: false,
        version: parsedVersion.Client?.Version ?? null,
        apiVersion: null,
        capabilities: UNKNOWN_CAPABILITIES,
        message: 'Docker CLI responded, but daemon version information was missing.',
        guidance: 'Ensure the Docker daemon is running and accessible.',
        checkedAt,
        isStale: false,
      });
    }

    const infoRes = await this.exec(
      'info',
      ['info', '--format', '{{json .}}'],
      { timeoutMs: options.timeoutMs ?? 6_000, signal: options.signal },
    );

    if (!infoRes.ok) {
      return this.markCached({
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        availability: 'unsupported',
        daemonRunning: true,
        version: parsedVersion.Server.Version,
        apiVersion: parsedVersion.Server.ApiVersion ?? null,
        capabilities: UNKNOWN_CAPABILITIES,
        message: infoRes.errorMessage ?? 'Docker daemon capabilities could not be verified.',
        guidance: 'Provider failed closed because isolation capabilities could not be verified.',
        checkedAt,
        isStale: false,
      });
    }

    const info = parseJsonSafe<{
      MemoryLimit?: boolean;
      CpuCfsQuota?: boolean;
      PidsLimit?: boolean;
      SecurityOptions?: string[];
      Driver?: string;
    }>(infoRes.stdout.trim());

    if (!info || typeof info !== 'object') {
      return this.markCached({
        providerId: this.providerId,
        providerKind: this.providerKind,
        displayName: this.displayName,
        availability: 'unsupported',
        daemonRunning: true,
        version: parsedVersion.Server.Version,
        apiVersion: parsedVersion.Server.ApiVersion ?? null,
        capabilities: UNKNOWN_CAPABILITIES,
        message: 'Docker returned malformed capability inspection JSON.',
        guidance: 'Refusing to assume isolation guarantees from malformed output.',
        checkedAt,
        isStale: false,
      });
    }

    const secOpts = Array.isArray(info.SecurityOptions)
      ? info.SecurityOptions.map((s) => String(s).toLowerCase())
      : [];
    const rootless = secOpts.some((s) => s.includes('rootless'));

    const capState = (supported: boolean | undefined): CapabilityEnforcementState =>
      supported === true ? 'enforced' : supported === false ? 'unsupported' : 'unknown';

    const capabilities: ProviderCapabilities = {
      internalIsolatedNetworks: 'enforced',
      cpuLimits: capState(info.CpuCfsQuota),
      memoryLimits: capState(info.MemoryLimit),
      pidLimits: capState(info.PidsLimit),
      storageQuotas: 'unsupported',
      readOnlyRootFs: 'enforced',
      capDropAll: 'enforced',
      noNewPrivileges: 'enforced',
      rootlessMode: rootless ? 'enforced' : 'supported-not-configured',
      containerStats: 'enforced',
    };

    const isolationOk =
      capabilities.cpuLimits === 'enforced' &&
      capabilities.memoryLimits === 'enforced' &&
      capabilities.pidLimits === 'enforced';

    return this.markCached({
      providerId: this.providerId,
      providerKind: this.providerKind,
      displayName: this.displayName,
      availability: isolationOk ? 'available' : 'unsupported',
      daemonRunning: true,
      version: parsedVersion.Server.Version,
      apiVersion: parsedVersion.Server.ApiVersion ?? null,
      capabilities,
      message: isolationOk
        ? `Docker ${parsedVersion.Server.Version} reachable with isolation and resource controls verified.`
        : `Docker ${parsedVersion.Server.Version} lacks required CPU/memory/PID enforcement capabilities.`,
      guidance: rootless
        ? null
        : 'Docker is not reporting rootless mode. Daemon administrators retain host-level privileges; keep labs strictly isolated.',
      checkedAt,
      isStale: false,
    });
  }

  async inspectLocalImage(
    reference: string,
    options: ProviderOperationOptions = {},
  ): Promise<LocalImageInspection> {
    validateImageReference(reference);

    const res = await this.exec(
      'image-inspect',
      ['image', 'inspect', '--format', '{{json .}}', reference],
      { timeoutMs: options.timeoutMs ?? 6_000, signal: options.signal },
    );

    if (!res.ok) {
      if (res.failureKind === 'not-installed' || res.failureKind === 'daemon-stopped' || res.failureKind === 'inaccessible') {
        throw new ProviderError('PROVIDER_UNAVAILABLE', this.providerId, res.errorMessage ?? 'Docker unavailable.');
      }
      return {
        reference,
        presentLocally: false,
        digest: null,
        sizeBytes: null,
        error: 'Image is not present locally. KYJI CYBERLAB never auto-pulls images in Phase 3.',
      };
    }

    const parsed = parseJsonSafe<{
      Id?: string;
      RepoDigests?: string[];
      Size?: number;
    }>(res.stdout.trim());

    if (!parsed) {
      return {
        reference,
        presentLocally: false,
        digest: null,
        sizeBytes: null,
        error: 'Malformed Docker image inspection response.',
      };
    }

    const firstDigest =
      Array.isArray(parsed.RepoDigests) && parsed.RepoDigests.length > 0
        ? parsed.RepoDigests[0]!.split('@')[1] ?? null
        : null;

    return {
      reference,
      presentLocally: true,
      digest: firstDigest ?? parsed.Id ?? null,
      sizeBytes: typeof parsed.Size === 'number' ? parsed.Size : null,
    };
  }

  async createNetwork(
    spec: ProviderNetworkSpec,
    options: ProviderOperationOptions = {},
  ): Promise<ProviderNetworkInfo> {
    validateLabNetworkPolicy({
      subnetCidr: spec.subnetCidr,
      allowInternet: spec.allowInternet,
      hostNetwork: false,
      targetIps: [],
    });

    const args = [
      'network',
      'create',
      '--driver',
      'bridge',
      '--internal',
      '--subnet',
      spec.subnetCidr,
    ];
    for (const [k, v] of Object.entries(spec.labels)) {
      args.push('--label', `${k}=${v}`);
    }
    args.push(spec.name);

    const res = await this.exec('network-create', args, {
      timeoutMs: options.timeoutMs ?? 15_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        res.errorMessage ?? 'Failed to create isolated Docker network.',
      );
    }

    const inspected = await this.inspectNetwork(spec.name, options);
    if (!inspected || !inspected.internal) {
      // Fail closed if Docker failed to enforce `--internal`.
      throw new ProviderError(
        'ISOLATION_VERIFICATION_FAILED',
        this.providerId,
        'Created Docker network failed internal isolation verification.',
      );
    }
    return inspected;
  }

  async inspectNetwork(
    networkIdOrName: string,
    options: ProviderOperationOptions = {},
  ): Promise<ProviderNetworkInfo | null> {
    const res = await this.exec(
      'network-inspect',
      ['network', 'inspect', '--format', '{{json .}}', networkIdOrName],
      { timeoutMs: options.timeoutMs ?? 6_000, signal: options.signal },
    );
    if (!res.ok) {
      if (res.failureKind === 'timeout' || res.failureKind === 'inaccessible' || res.failureKind === 'daemon-stopped') {
        throw new ProviderError('PROVIDER_UNAVAILABLE', this.providerId, res.errorMessage ?? 'Docker network inspect failed.');
      }
      return null;
    }

    const parsed = parseJsonSafe<{
      Id?: string;
      Name?: string;
      Driver?: string;
      Internal?: boolean;
      Labels?: Record<string, unknown>;
      IPAM?: { Config?: Array<{ Subnet?: string }> };
    }>(res.stdout.trim());

    if (!parsed || !parsed.Id || !parsed.Name) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        'Malformed Docker network inspection payload.',
      );
    }

    return {
      providerNetworkId: parsed.Id,
      name: parsed.Name,
      driver: parsed.Driver ?? 'unknown',
      internal: parsed.Internal === true,
      subnetCidr: parsed.IPAM?.Config?.[0]?.Subnet ?? null,
      labels: parseDockerLabels(parsed.Labels),
    };
  }

  async removeNetwork(
    networkIdOrName: string,
    options: ProviderOperationOptions = {},
  ): Promise<void> {
    const existing = await this.inspectNetwork(networkIdOrName, options);
    if (!existing) return;

    if (!verifyOwnershipLabels(existing.labels, { resourceType: 'network' })) {
      throw new ProviderError(
        'OWNERSHIP_UNVERIFIED',
        this.providerId,
        `Refusing to remove network "${existing.name}" because KYJI ownership labels could not be verified.`,
      );
    }

    const res = await this.exec('network-rm', ['network', 'rm', existing.providerNetworkId], {
      timeoutMs: options.timeoutMs ?? 15_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'CLEANUP_FAILED',
        this.providerId,
        res.errorMessage ?? `Failed to remove Docker network "${existing.name}".`,
      );
    }
  }

  async createTarget(
    spec: ProviderContainerSpec,
    options: ProviderOperationOptions = {},
  ): Promise<ProviderResourceSummary> {
    validateImageReference(spec.imageReference);
    const hardening = validateHardeningSpec(spec.hardening);
    assertIsolationCapabilitiesEnforceable(spec.capabilities, hardening);

    // Ensure published ports cannot bind broadly
    for (const port of spec.publishedPorts) {
      if (port.hostIp !== '127.0.0.1' && port.hostIp !== '::1') {
        throw new ProviderError(
          'UNSAFE_CONFIGURATION',
          this.providerId,
          'Only loopback host bindings are permitted for published ports.',
        );
      }
    }

    // Refuse implicit image download — image MUST exist locally
    const localImage = await this.inspectLocalImage(spec.imageReference, options);
    if (!localImage.presentLocally) {
      throw new ProviderError(
        'IMAGE_UNAVAILABLE',
        this.providerId,
        `Image "${spec.imageReference}" is not present locally. Automatic image pulls are disabled.`,
      );
    }

    const args = [
      'create',
      '--name',
      spec.name,
      '--network',
      spec.networkName,
      '--ip',
      spec.ipAddress,
      '--pull=never',
      '--cpus',
      String(spec.resourceLimits.cpuCores),
      '--memory',
      `${spec.resourceLimits.memoryMb}m`,
      '--pids-limit',
      String(spec.resourceLimits.pidsLimit),
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
    ];

    if (spec.hostname) {
      args.push('--hostname', spec.hostname);
    }
    if (hardening.readOnlyRootFs) {
      args.push('--read-only');
    }
    if (hardening.nonRootUser) {
      args.push('--user', hardening.nonRootUser);
    }
    for (const tmpfs of hardening.tmpfsPaths) {
      args.push('--tmpfs', `${tmpfs}:rw,noexec,nosuid,size=16m`);
    }
    for (const mount of hardening.mounts) {
      args.push(
        '--mount',
        `type=bind,source=${mount.sourcePath},target=${mount.targetPath},readonly`,
      );
    }
    for (const port of spec.publishedPorts) {
      args.push(
        '--publish',
        `${port.hostIp}:${port.hostPort}:${port.containerPort}/${port.protocol}`,
      );
    }
    for (const [k, v] of Object.entries(spec.labels)) {
      args.push('--label', `${k}=${v}`);
    }
    args.push(spec.imageReference);

    const res = await this.exec('create', args, {
      timeoutMs: options.timeoutMs ?? spec.resourceLimits.operationTimeoutMs,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        res.errorMessage ?? `Failed to create container "${spec.name}".`,
      );
    }

    const createdId = res.stdout.trim();
    const inspected = await this.inspectTarget(createdId || spec.name, options);
    if (!inspected) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        `Created container "${spec.name}" could not be verified via inspect.`,
      );
    }
    return inspected;
  }

  private async assertOwnedContainer(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<ProviderResourceSummary> {
    const existing = await this.inspectTarget(providerResourceId, options);
    if (!existing) {
      throw new ProviderError(
        'TARGET_NOT_FOUND',
        this.providerId,
        `Managed container "${providerResourceId}" was not found in Docker.`,
      );
    }
    if (!verifyOwnershipLabels(existing.labels, { resourceType: 'container' })) {
      throw new ProviderError(
        'OWNERSHIP_UNVERIFIED',
        this.providerId,
        `Refusing operation on container "${existing.name}": KYJI ownership labels could not be verified.`,
      );
    }
    return existing;
  }

  async startTarget(providerResourceId: string, options: ProviderOperationOptions = {}): Promise<void> {
    const owned = await this.assertOwnedContainer(providerResourceId, options);
    const res = await this.exec('start', ['start', owned.providerResourceId], {
      timeoutMs: options.timeoutMs ?? 20_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        res.errorMessage ?? `Failed to start container "${owned.name}".`,
      );
    }
  }

  async stopTarget(providerResourceId: string, options: ProviderOperationOptions = {}): Promise<void> {
    const owned = await this.assertOwnedContainer(providerResourceId, options);
    const res = await this.exec('stop', ['stop', '--time', '5', owned.providerResourceId], {
      timeoutMs: options.timeoutMs ?? 20_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'CLEANUP_FAILED',
        this.providerId,
        res.errorMessage ?? `Failed to stop container "${owned.name}".`,
      );
    }
  }

  async restartTarget(providerResourceId: string, options: ProviderOperationOptions = {}): Promise<void> {
    const owned = await this.assertOwnedContainer(providerResourceId, options);
    const res = await this.exec('restart', ['restart', '--time', '5', owned.providerResourceId], {
      timeoutMs: options.timeoutMs ?? 25_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        res.errorMessage ?? `Failed to restart container "${owned.name}".`,
      );
    }
  }

  async inspectTarget(
    providerResourceId: string,
    options: ProviderOperationOptions = {},
  ): Promise<ProviderResourceSummary | null> {
    const res = await this.exec(
      'inspect',
      ['inspect', '--format', '{{json .}}', providerResourceId],
      { timeoutMs: options.timeoutMs ?? 6_000, signal: options.signal },
    );
    if (!res.ok) {
      if (res.failureKind === 'timeout' || res.failureKind === 'inaccessible' || res.failureKind === 'daemon-stopped') {
        throw new ProviderError('PROVIDER_UNAVAILABLE', this.providerId, res.errorMessage ?? 'Docker inspect failed.');
      }
      return null;
    }

    const parsed = parseJsonSafe<{
      Id?: string;
      Name?: string;
      State?: { Status?: string; Health?: { Status?: string } };
      Config?: { Labels?: Record<string, unknown> };
      HostConfig?: { NetworkMode?: unknown };
      NetworkSettings?: { Networks?: unknown };
    }>(res.stdout.trim());

    if (!parsed || !parsed.Id) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        'Malformed Docker container inspect payload.',
      );
    }

    const rawHealth = parsed.State?.Health?.Status?.toLowerCase();
    const state = parsed.State?.Status?.toLowerCase() ?? 'unknown';
    const healthStatus: ProviderResourceSummary['healthStatus'] =
      rawHealth === 'healthy'
        ? 'healthy'
        : rawHealth === 'unhealthy'
          ? 'unhealthy'
          : rawHealth === 'starting'
            ? 'starting'
            : state === 'running'
              ? 'healthy'
              : state === 'exited' || state === 'created' || state === 'stopped'
                ? 'stopped'
                : 'unknown';

    const rawMode = parsed.HostConfig?.NetworkMode;
    const networkMode =
      typeof rawMode === 'string' && rawMode.trim().length > 0 ? rawMode.trim() : null;
    const rawNetworks = parsed.NetworkSettings?.Networks;
    let attachedNetworks: ProviderAttachedNetwork[] = [];
    let networksShapeValid = false;

    if (rawNetworks && typeof rawNetworks === 'object' && !Array.isArray(rawNetworks)) {
      networksShapeValid = true;
      for (const [netName, netObj] of Object.entries(rawNetworks as Record<string, unknown>)) {
        if (!netObj || typeof netObj !== 'object' || Array.isArray(netObj)) {
          networksShapeValid = false;
          break;
        }
        const netIdRaw = (netObj as { NetworkID?: unknown }).NetworkID;
        attachedNetworks.push({
          networkName: netName,
          networkId:
            typeof netIdRaw === 'string' && netIdRaw.trim().length > 0 ? netIdRaw.trim() : null,
        });
      }
      if (!networksShapeValid) {
        attachedNetworks = [];
      }
    }

    const networkMetadataValid = networkMode !== null && networksShapeValid;

    return {
      providerResourceId: parsed.Id,
      resourceType: 'container',
      name: (parsed.Name ?? parsed.Id).replace(/^\//, ''),
      state,
      labels: parseDockerLabels(parsed.Config?.Labels),
      healthStatus,
      networkMode,
      attachedNetworks,
      networkMetadataValid,
    };
  }

  async inspectTargetHealth(
    targetId: string,
    providerResourceId: string,
    options: ProviderOperationOptions = {},
  ): Promise<TargetHealthMetrics> {
    const inspectedAt = new Date().toISOString();
    const summary = await this.inspectTarget(providerResourceId, options);
    if (!summary) {
      return {
        targetId,
        providerState: 'missing',
        healthStatus: 'missing',
        cpuPercent: null,
        memoryUsageMb: null,
        memoryLimitMb: null,
        pidsCurrent: null,
        inspectedAt,
        isStale: false,
        warnings: ['Container was not found in Docker.'],
      };
    }

    const warnings: string[] = [];
    let cpuPercent: number | null = null;
    let memoryUsageMb: number | null = null;
    let memoryLimitMb: number | null = null;
    let pidsCurrent: number | null = null;

    if (summary.state === 'running') {
      const statsRes = await this.exec(
        'stats',
        ['stats', '--no-stream', '--format', '{{json .}}', summary.providerResourceId],
        { timeoutMs: options.timeoutMs ?? 6_000, signal: options.signal },
      );
      if (statsRes.ok) {
        const stats = parseJsonSafe<{
          CPUPerc?: string;
          MemUsage?: string;
          PIDs?: string;
        }>(statsRes.stdout.trim());
        if (stats) {
          const cpuVal = stats.CPUPerc ? Number.parseFloat(stats.CPUPerc.replace('%', '')) : NaN;
          cpuPercent = Number.isFinite(cpuVal) ? Math.max(0, cpuVal) : null;
          const mem = parseMemoryMbFromStats(stats.MemUsage);
          memoryUsageMb = mem.usageMb;
          memoryLimitMb = mem.limitMb;
          const pidsVal = stats.PIDs ? Number.parseInt(stats.PIDs, 10) : NaN;
          pidsCurrent = Number.isInteger(pidsVal) && pidsVal >= 0 ? pidsVal : null;
        } else {
          warnings.push('Docker stats output could not be parsed; metrics marked unavailable.');
        }
      } else {
        warnings.push(
          redactString(statsRes.errorMessage ?? 'Docker stats unavailable.').slice(0, 200),
        );
      }
    }

    return {
      targetId,
      providerState: summary.state,
      healthStatus: summary.healthStatus ?? 'unknown',
      cpuPercent,
      memoryUsageMb,
      memoryLimitMb,
      pidsCurrent,
      inspectedAt,
      isStale: false,
      warnings,
    };
  }

  async removeTarget(providerResourceId: string, options: ProviderOperationOptions = {}): Promise<void> {
    const existing = await this.inspectTarget(providerResourceId, options);
    if (!existing) return;

    if (!verifyOwnershipLabels(existing.labels, { resourceType: 'container' })) {
      throw new ProviderError(
        'OWNERSHIP_UNVERIFIED',
        this.providerId,
        `Refusing to remove container "${existing.name}" because KYJI ownership labels could not be verified.`,
      );
    }

    const res = await this.exec('rm', ['rm', '--force', existing.providerResourceId], {
      timeoutMs: options.timeoutMs ?? 20_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'CLEANUP_FAILED',
        this.providerId,
        res.errorMessage ?? `Failed to remove container "${existing.name}".`,
      );
    }
  }

  async listManagedResources(options: ProviderOperationOptions = {}): Promise<ProviderResourceSummary[]> {
    const labelFilter = `label=${KYJI_OWNERSHIP_LABELS.managed}=true`;
    const resources: ProviderResourceSummary[] = [];

    const psRes = await this.exec(
      'ps',
      ['ps', '-a', '--filter', labelFilter, '--format', '{{json .}}'],
      { timeoutMs: options.timeoutMs ?? 8_000, signal: options.signal },
    );
    if (!psRes.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        psRes.errorMessage ?? 'Failed to list managed Docker containers.',
      );
    }

    for (const line of psRes.stdout.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const row = parseJsonSafe<{
        ID?: string;
        Names?: string;
        State?: string;
        Labels?: string;
      }>(trimmed);
      if (row && row.ID) {
        resources.push({
          providerResourceId: row.ID,
          resourceType: 'container',
          name: row.Names ?? row.ID,
          state: (row.State ?? 'unknown').toLowerCase(),
          labels: parseLineJsonLabels(row.Labels ?? ''),
        });
      }
    }

    const netRes = await this.exec(
      'network-ls',
      ['network', 'ls', '--filter', labelFilter, '--format', '{{json .}}'],
      { timeoutMs: options.timeoutMs ?? 8_000, signal: options.signal },
    );
    if (!netRes.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        netRes.errorMessage ?? 'Failed to list managed Docker networks.',
      );
    }

    for (const line of netRes.stdout.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const row = parseJsonSafe<{
        ID?: string;
        Name?: string;
        Driver?: string;
        Labels?: string;
      }>(trimmed);
      if (row && row.ID) {
        resources.push({
          providerResourceId: row.ID,
          resourceType: 'network',
          name: row.Name ?? row.ID,
          state: 'active',
          labels: parseLineJsonLabels(row.Labels ?? ''),
        });
      }
    }

    return resources;
  }

  /**
   * Executes a bounded, `shell: false` argv strictly inside an owned, running,
   * internally isolated target container via `docker exec`.
   *
   * Security invariants:
   * - Verifies KYJI ownership labels matching both labId and targetId.
   * - Verifies container state is strictly `running`.
   * - Verifies the lab's attached Docker network exists and enforces `internal: true`.
   * - Never falls back to executing commands on the host OS.
   */
  async runScopedOperation(request: ScopedOperationRequest): Promise<ScopedOperationResult> {
    if (!Array.isArray(request.argv) || request.argv.length === 0) {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: 'Scoped operation argv must be non-empty.',
      };
    }

    const owned = await this.inspectTarget(request.providerResourceId, {
      timeoutMs: 6_000,
      signal: request.signal,
    }).catch(() => null);

    if (!owned) {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: `Managed container "${request.providerResourceId}" could not be found in Docker.`,
      };
    }

    if (
      !verifyOwnershipLabels(owned.labels, {
        labId: request.labId,
        targetId: request.targetId,
        resourceType: 'container',
      })
    ) {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: `Refusing scoped operation on "${owned.name}": ownership labels do not match lab/target.`,
      };
    }

    if (owned.state !== 'running') {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: `Target container "${owned.name}" is in state "${owned.state}" (must be running).`,
      };
    }

    const network = await this.inspectNetwork(request.networkIdOrName, {
      timeoutMs: 6_000,
      signal: request.signal,
    }).catch(() => null);

    const attachmentCheck = verifyContainerIsolatedAttachment(owned, network, request.labId);
    if (!attachmentCheck.ok) {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: attachmentCheck.reason,
      };
    }

    const timeoutMs = Math.min(Math.max(request.timeoutMs ?? 12_000, 500), 25_000);
    const maxOutputBytes = Math.min(Math.max(request.maxOutputBytes ?? 32_768, 4096), 65_536);

    const res = await this.exec(
      'scoped-exec',
      ['exec', owned.providerResourceId, ...request.argv],
      {
        timeoutMs,
        maxOutputBytes,
        signal: request.signal,
      },
    );

    const cancelled = Boolean(request.signal?.aborted);
    const timedOut = !cancelled && res.failureKind === 'timeout';
    const combinedOutput = `${res.stdout}${res.stderr}`;
    const missingMatch = /executable file not found|not found in \$PATH|OCI runtime exec failed.*no such file/i.test(
      combinedOutput,
    );
    const stdoutBuf = Buffer.from(res.stdout, 'utf8');
    const stderrBuf = Buffer.from(res.stderr, 'utf8');
    const truncated = stdoutBuf.byteLength > maxOutputBytes || stderrBuf.byteLength > maxOutputBytes;

    return {
      ok: res.ok,
      executionTruth: 'real',
      exitCode: res.exitCode,
      stdout: redactString(
        truncated ? stdoutBuf.subarray(0, maxOutputBytes).toString('utf8') : res.stdout,
      ),
      stderr: redactString(
        truncated ? stderrBuf.subarray(0, maxOutputBytes).toString('utf8') : res.stderr,
      ),
      truncated,
      timedOut,
      cancelled,
      missingExecutable: missingMatch ? (request.argv[0] ?? null) : null,
      failureReason: res.ok ? undefined : res.errorMessage,
    };
  }

  /**
   * Connects a verified KYJI-owned container to an additional verified internal
   * network belonging to the same lab, enforcing explicit IP containment.
   */
  async connectTargetToNetwork(
    params: {
      providerResourceId: string;
      networkIdOrName: string;
      ipAddress: string;
      expectedLabId: string;
    },
    options: ProviderOperationOptions = {},
  ): Promise<void> {
    const owned = await this.assertOwnedContainer(params.providerResourceId, options);
    if (
      !verifyOwnershipLabels(owned.labels, {
        labId: params.expectedLabId,
        resourceType: 'container',
      })
    ) {
      throw new ProviderError(
        'ENV_CROSS_LAB_DENIED',
        this.providerId,
        `Refusing to attach container "${owned.name}": ownership labels do not match lab "${params.expectedLabId}".`,
      );
    }

    const network = await this.inspectNetwork(params.networkIdOrName, options);
    if (!network) {
      throw new ProviderError(
        'ENV_NETWORK_NOT_FOUND',
        this.providerId,
        `Target internal network "${params.networkIdOrName}" was not found in Docker.`,
      );
    }
    if (!network.internal) {
      throw new ProviderError(
        'ISOLATION_VERIFICATION_FAILED',
        this.providerId,
        `Refusing to attach container to non-internal network "${network.name}".`,
      );
    }
    if (
      !verifyOwnershipLabels(network.labels, {
        labId: params.expectedLabId,
        resourceType: 'network',
      })
    ) {
      throw new ProviderError(
        'ENV_CROSS_LAB_DENIED',
        this.providerId,
        `Refusing to attach container to network "${network.name}": ownership labels do not match lab "${params.expectedLabId}".`,
      );
    }
    if (network.subnetCidr && !isIpInCidr(params.ipAddress, network.subnetCidr)) {
      throw new ProviderError(
        'UNSAFE_CONFIGURATION',
        this.providerId,
        `IP "${params.ipAddress}" lies outside network subnet "${network.subnetCidr}".`,
      );
    }

    const res = await this.exec(
      'network-connect',
      ['network', 'connect', '--ip', params.ipAddress, network.providerNetworkId, owned.providerResourceId],
      {
        timeoutMs: options.timeoutMs ?? 15_000,
        signal: options.signal,
      },
    );
    if (!res.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        res.errorMessage ?? `Failed to connect container "${owned.name}" to network "${network.name}".`,
      );
    }
  }

  /**
   * Disconnects a verified KYJI-owned container from a verified KYJI-owned network.
   */
  async disconnectTargetFromNetwork(
    params: {
      providerResourceId: string;
      networkIdOrName: string;
      expectedLabId: string;
    },
    options: ProviderOperationOptions = {},
  ): Promise<void> {
    const owned = await this.assertOwnedContainer(params.providerResourceId, options);
    if (
      !verifyOwnershipLabels(owned.labels, {
        labId: params.expectedLabId,
        resourceType: 'container',
      })
    ) {
      throw new ProviderError(
        'OWNERSHIP_UNVERIFIED',
        this.providerId,
        `Refusing to detach container "${owned.name}": lab ownership mismatch.`,
      );
    }

    const network = await this.inspectNetwork(params.networkIdOrName, options);
    if (!network) return;
    if (
      !verifyOwnershipLabels(network.labels, {
        labId: params.expectedLabId,
        resourceType: 'network',
      })
    ) {
      throw new ProviderError(
        'OWNERSHIP_UNVERIFIED',
        this.providerId,
        `Refusing to detach from network "${network.name}": lab ownership mismatch.`,
      );
    }

    const res = await this.exec(
      'network-disconnect',
      ['network', 'disconnect', network.providerNetworkId, owned.providerResourceId],
      {
        timeoutMs: options.timeoutMs ?? 15_000,
        signal: options.signal,
      },
    );
    if (!res.ok) {
      throw new ProviderError(
        'CLEANUP_FAILED',
        this.providerId,
        res.errorMessage ?? `Failed to disconnect container "${owned.name}" from network "${network.name}".`,
      );
    }
  }

  async pauseTarget(
    providerResourceId: string,
    options: ProviderOperationOptions = {},
  ): Promise<void> {
    const owned = await this.assertOwnedContainer(providerResourceId, options);
    const res = await this.exec('pause', ['pause', owned.providerResourceId], {
      timeoutMs: options.timeoutMs ?? 15_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        res.errorMessage ?? `Failed to pause container "${owned.name}".`,
      );
    }
  }

  async unpauseTarget(
    providerResourceId: string,
    options: ProviderOperationOptions = {},
  ): Promise<void> {
    const owned = await this.assertOwnedContainer(providerResourceId, options);
    const res = await this.exec('unpause', ['unpause', owned.providerResourceId], {
      timeoutMs: options.timeoutMs ?? 15_000,
      signal: options.signal,
    });
    if (!res.ok) {
      throw new ProviderError(
        'PROVIDER_UNAVAILABLE',
        this.providerId,
        res.errorMessage ?? `Failed to resume container "${owned.name}".`,
      );
    }
  }
}
