import type { IpcErrorCode } from '@shared/contracts/errors';
import type {
  ContainerHardeningSpec,
  ManagedResourceType,
  ProviderCapabilities,
  ProviderStatus,
  PublishedPortSpec,
  TargetHealthMetrics,
  TargetResourceLimits,
} from '@shared/contracts/range';

export class ProviderError extends Error {
  readonly code: IpcErrorCode;
  readonly providerId: string;
  readonly retryable: boolean;

  constructor(code: IpcErrorCode, providerId: string, message: string, retryable = false) {
    super(message);
    this.name = 'ProviderError';
    this.code = code;
    this.providerId = providerId;
    this.retryable = retryable;
  }
}

export interface LocalImageInspection {
  readonly reference: string;
  readonly presentLocally: boolean;
  readonly digest: string | null;
  readonly sizeBytes: number | null;
  readonly error?: string;
}

export interface ProviderNetworkSpec {
  readonly name: string;
  readonly subnetCidr: string;
  readonly allowInternet: boolean;
  readonly labels: Record<string, string>;
}

export interface ProviderNetworkInfo {
  readonly providerNetworkId: string;
  readonly name: string;
  readonly driver: string;
  readonly internal: boolean;
  readonly subnetCidr: string | null;
  readonly labels: Record<string, string>;
}

export interface ProviderContainerSpec {
  readonly name: string;
  readonly imageReference: string;
  readonly networkName: string;
  readonly ipAddress: string;
  readonly hostname: string | null;
  readonly labels: Record<string, string>;
  readonly resourceLimits: TargetResourceLimits;
  readonly hardening: ContainerHardeningSpec;
  readonly publishedPorts: readonly PublishedPortSpec[];
  readonly capabilities: ProviderCapabilities;
}

export interface ProviderAttachedNetwork {
  readonly networkName: string;
  readonly networkId: string | null;
}

export interface ProviderResourceSummary {
  readonly providerResourceId: string;
  readonly resourceType: ManagedResourceType;
  readonly name: string;
  readonly state: string;
  readonly labels: Record<string, string>;
  readonly internalNetwork?: boolean;
  readonly healthStatus?: 'healthy' | 'unhealthy' | 'starting' | 'stopped' | 'missing' | 'unknown';
  readonly networkMode?: string | null;
  readonly attachedNetworks?: readonly ProviderAttachedNetwork[];
  readonly networkMetadataValid?: boolean;
}

export interface ProviderOperationOptions {
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}

/**
 * Provider-agnostic interface for isolated lab execution environments.
 *
 * Initial implementation: `DockerLabProvider` (Phase 3).
 * Designed to accommodate future approved providers (Hyper-V, VirtualBox, etc.)
 * without coupling lab lifecycle or UI logic to Docker.
 *
 * Security invariant:
 * - Only Electron main-process services (specifically RangeManagerService via
 *   ExecutionBroker authorisation) may invoke mutating provider operations.
 * - Implementations must NEVER fall back to arbitrary host execution.
 */
export interface ScopedOperationRequest {
  readonly labId: string;
  readonly targetId: string;
  readonly providerResourceId: string;
  readonly networkIdOrName: string;
  readonly argv: readonly string[];
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
  readonly signal?: AbortSignal;
}

export interface ScopedOperationResult {
  readonly ok: boolean;
  readonly executionTruth: 'real' | 'simulated' | 'not-executed';
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
  readonly timedOut: boolean;
  readonly cancelled: boolean;
  readonly missingExecutable?: string | null;
  readonly failureReason?: string;
}

export interface LabProvider {
  readonly providerId: string;
  readonly providerKind: 'docker' | 'hyper-v' | 'virtualbox';
  readonly displayName: string;

  /** Lightweight availability, daemon state, version, and capability inspection. */
  inspectStatus(options?: ProviderOperationOptions): Promise<ProviderStatus>;

  /** Inspects whether a container/VM image exists locally. Must NEVER auto-pull. */
  inspectLocalImage(
    reference: string,
    options?: ProviderOperationOptions,
  ): Promise<LocalImageInspection>;

  /** Creates a dedicated, isolated lab network with ownership labels. */
  createNetwork(
    spec: ProviderNetworkSpec,
    options?: ProviderOperationOptions,
  ): Promise<ProviderNetworkInfo>;

  /** Inspects a single network by ID or name. Returns null if absent. */
  inspectNetwork(
    networkIdOrName: string,
    options?: ProviderOperationOptions,
  ): Promise<ProviderNetworkInfo | null>;

  /** Removes a verified KYJI-owned lab network. */
  removeNetwork(
    networkIdOrName: string,
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Creates a hardened target container attached strictly to the lab's isolated network. */
  createTarget(
    spec: ProviderContainerSpec,
    options?: ProviderOperationOptions,
  ): Promise<ProviderResourceSummary>;

  /** Starts an existing owned target resource. */
  startTarget(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Stops an existing owned target resource. */
  stopTarget(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Restarts an existing owned target resource. */
  restartTarget(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Inspects a single target resource by provider ID or name. Returns null if absent. */
  inspectTarget(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<ProviderResourceSummary | null>;

  /** Retrieves real container/target health and resource usage (nulls where unavailable). */
  inspectTargetHealth(
    targetId: string,
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<TargetHealthMetrics>;

  /** Removes a verified KYJI-owned target resource. */
  removeTarget(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Lists ONLY resources carrying KYJI CYBERLAB managed ownership labels. */
  listManagedResources(
    options?: ProviderOperationOptions,
  ): Promise<ProviderResourceSummary[]>;

  /**
   * Optional narrow in-container scoped probe/command execution for Phase 5.
   *
   * Security invariants:
   * - Internal main-process boundary ONLY — NEVER exposed to renderer IPC.
   * - Implementations MUST verify KYJI ownership labels, running state, and
   *   internal network isolation before running any argv inside the container.
   * - Implementations MUST use `shell: false`, fixed argv arrays, bounded timeout
   *   and output, and MUST NEVER fall back to executing on the host OS.
   */
  runScopedOperation?(request: ScopedOperationRequest): Promise<ScopedOperationResult>;

  /**
   * Optional Phase 7 multi-segment network connect (strictly internal KYJI-owned network,
   * matching labId, explicit IP inside subnet).
   */
  connectTargetToNetwork?(
    params: {
      providerResourceId: string;
      networkIdOrName: string;
      ipAddress: string;
      expectedLabId: string;
    },
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Optional Phase 7 multi-segment network disconnect for verified KYJI-owned resources. */
  disconnectTargetFromNetwork?(
    params: {
      providerResourceId: string;
      networkIdOrName: string;
      expectedLabId: string;
    },
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Optional Phase 7 pause for a verified KYJI-owned target container. */
  pauseTarget?(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<void>;

  /** Optional Phase 7 unpause/resume for a verified KYJI-owned target container. */
  unpauseTarget?(
    providerResourceId: string,
    options?: ProviderOperationOptions,
  ): Promise<void>;
}
