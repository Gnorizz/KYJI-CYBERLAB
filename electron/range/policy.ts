import {
  isNonPublicIp,
  isWildcardHostname,
  parseCidr,
  parseIpAddress,
  validateExplicitHostname,
} from '../execution/network-matcher';
import {
  DEFAULT_CONTAINER_HARDENING,
  DEFAULT_LAB_RESOURCE_LIMITS,
  DEFAULT_TARGET_RESOURCE_LIMITS,
  KYJI_APP_LABEL_VALUE,
  KYJI_OWNERSHIP_LABELS,
  RESOURCE_HARD_CEILINGS,
  type CapabilityEnforcementState,
  type ContainerHardeningSpec,
  type CreateManagedLabInput,
  type ImageTrustClass,
  type LabResourceLimits,
  type MountPolicyInput,
  type ProviderCapabilities,
  type PublishedPortSpec,
  type ResourceEnforcementReport,
  type TargetResourceLimits,
} from '@shared/contracts/range';
import type { IpcErrorCode } from '@shared/contracts/errors';
import type { ProviderNetworkInfo, ProviderResourceSummary } from './provider';

export class RangePolicyError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'RangePolicyError';
    this.code = code;
  }
}

const IMAGE_REF_PATTERN =
  /^[a-z0-9]+([._-][a-z0-9]+)*(\/[a-z0-9]+([._-][a-z0-9]+)*)*(:[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127})?(@sha256:[a-f0-9]{64})?$/;

const SENSITIVE_HOST_MOUNT_PATTERNS: readonly RegExp[] = [
  /docker\.sock/i,
  /docker_engine/i,
  /\.ssh/i,
  /\.gnupg/i,
  /\.aws/i,
  /\.azure/i,
  /^\/(etc|proc|sys|dev|boot|root|var\/run|var\/lib\/docker|bin|sbin|usr|lib|home)?\/?$/i,
  /^[a-z]:\\(windows|program files|program files \(x86\)|users|programdata|system32)?\\?$/i,
  /^\\\\/i,
];

const FORBIDDEN_TMPFS_PATTERNS: readonly RegExp[] = [
  /docker\.sock/i,
  /^\/$/,
  /\.\./,
];

export interface ParsedImageReference {
  readonly reference: string;
  readonly source: string;
  readonly versionTag: string;
  readonly digest: string | null;
  readonly trustClass: ImageTrustClass;
}

/**
 * Validates a container image reference strictly without allowing automatic pulls,
 * shell metacharacters, or untagged `:latest` references.
 */
export function validateImageReference(rawRef: string): ParsedImageReference {
  const ref = rawRef.trim();
  if (!ref || ref.length > 256) {
    throw new RangePolicyError('UNSAFE_CONFIGURATION', 'Image reference must be 1–256 characters.');
  }
  if (/[\s;|&`$(){}<>'"]/.test(ref) || !IMAGE_REF_PATTERN.test(ref)) {
    throw new RangePolicyError(
      'IMAGE_UNTRUSTED',
      `Image reference "${ref}" contains invalid characters or unsupported syntax.`,
    );
  }

  let digest: string | null = null;
  let withoutDigest = ref;
  const digestIdx = ref.indexOf('@sha256:');
  if (digestIdx !== -1) {
    digest = ref.slice(digestIdx + 1);
    withoutDigest = ref.slice(0, digestIdx);
  }

  const lastSlash = withoutDigest.lastIndexOf('/');
  const lastColon = withoutDigest.lastIndexOf(':');
  const hasTag = lastColon > lastSlash;
  const versionTag = hasTag ? withoutDigest.slice(lastColon + 1) : digest ? 'digest-pinned' : '';
  const repository = hasTag ? withoutDigest.slice(0, lastColon) : withoutDigest;

  if (!digest && !hasTag) {
    throw new RangePolicyError(
      'IMAGE_UNTRUSTED',
      `Image "${ref}" must specify an explicit pinned version tag or sha256 digest (implicit :latest is prohibited).`,
    );
  }
  if (versionTag.toLowerCase() === 'latest' && !digest) {
    throw new RangePolicyError(
      'IMAGE_UNTRUSTED',
      'Tag ":latest" is prohibited without an immutable sha256 digest pin.',
    );
  }

  const isLocalNamespace = repository.startsWith('kyji-local/') || repository.startsWith('localhost/');
  const source = isLocalNamespace ? 'local-cache' : repository.includes('.') ? repository.split('/')[0]! : 'registry';
  const trustClass: ImageTrustClass = isLocalNamespace
    ? 'trusted-local'
    : digest
      ? 'pinned-registry'
      : 'unverified';

  return {
    reference: ref,
    source,
    versionTag: versionTag || 'digest-pinned',
    digest,
    trustClass,
  };
}

/**
 * Validates host mount requests. Blocks Docker sockets, traversal, sensitive host
 * paths, UNC paths, and read-write host mounts by default.
 */
export function validateMounts(mounts: readonly MountPolicyInput[]): void {
  for (const mount of mounts) {
    const src = mount.sourcePath.trim();
    const dst = mount.targetPath.trim();

    if (!src || !dst) {
      throw new RangePolicyError('UNSAFE_CONFIGURATION', 'Mount source and target paths must be non-empty.');
    }
    if (src.includes('..') || dst.includes('..') || src.includes('\0') || dst.includes('\0')) {
      throw new RangePolicyError('UNSAFE_CONFIGURATION', `Mount path traversal rejected for "${src}".`);
    }
    if (/[;|&`$(){}<>'"]/.test(src) || /[;|&`$(){}<>'"]/.test(dst)) {
      throw new RangePolicyError('UNSAFE_CONFIGURATION', 'Mount paths contain prohibited characters.');
    }
    if (SENSITIVE_HOST_MOUNT_PATTERNS.some((re) => re.test(src))) {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        `Sensitive or prohibited host mount rejected: "${src}".`,
      );
    }
    if (!mount.readOnly) {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        `Writable host mount rejected for "${src}". Phase 3 permits read-only approved mounts only.`,
      );
    }
  }
}

export function validateHardeningSpec(raw?: ContainerHardeningSpec): ContainerHardeningSpec {
  const spec = raw ?? DEFAULT_CONTAINER_HARDENING;

  if (spec.privileged !== false) {
    throw new RangePolicyError('UNSAFE_CONFIGURATION', 'Privileged containers are strictly prohibited.');
  }
  if (spec.capDropAll !== true) {
    throw new RangePolicyError('UNSAFE_CONFIGURATION', 'Targets must drop all Linux capabilities (capDropAll: true).');
  }
  if (spec.noNewPrivileges !== true) {
    throw new RangePolicyError('UNSAFE_CONFIGURATION', 'Targets must enforce no-new-privileges.');
  }

  for (const tmpfs of spec.tmpfsPaths) {
    if (FORBIDDEN_TMPFS_PATTERNS.some((re) => re.test(tmpfs)) || !tmpfs.startsWith('/')) {
      throw new RangePolicyError('UNSAFE_CONFIGURATION', `Invalid tmpfs mount path: "${tmpfs}".`);
    }
  }

  if (spec.nonRootUser !== null && !/^[a-z0-9_][a-z0-9_.:-]{0,63}$/i.test(spec.nonRootUser)) {
    throw new RangePolicyError('UNSAFE_CONFIGURATION', `Invalid non-root user specification: "${spec.nonRootUser}".`);
  }

  validateMounts(spec.mounts);
  return spec;
}

/**
 * Validates network isolation policy and published ports.
 * Rejects host mode, public subnets, internet access by default, and wildcard port bindings.
 */
export function validateLabNetworkPolicy(input: {
  subnetCidr: string;
  allowInternet?: boolean;
  hostNetwork?: boolean;
  publishedPorts?: readonly PublishedPortSpec[];
  targetIps: readonly string[];
}): { subnetCidr: string; publishedPorts: PublishedPortSpec[] } {
  if (input.hostNetwork === true) {
    throw new RangePolicyError(
      'UNSAFE_CONFIGURATION',
      'Host networking mode is strictly prohibited for KYJI CYBERLAB targets.',
    );
  }
  if (input.allowInternet === true) {
    throw new RangePolicyError(
      'POLICY_DENIED',
      'Outbound public internet access is denied by default in Phase 3 isolated labs.',
    );
  }

  const parsedCidr = parseCidr(input.subnetCidr);
  if (!parsedCidr.ok) {
    throw new RangePolicyError(
      'UNSAFE_CONFIGURATION',
      parsedCidr.reason === 'wildcard'
        ? `Overly broad or wildcard lab subnet "${input.subnetCidr}" is prohibited.`
        : `Invalid lab subnet CIDR "${input.subnetCidr}".`,
    );
  }

  const baseIp = parseIpAddress(input.subnetCidr.split('/')[0]!);
  if (!baseIp || !isNonPublicIp(baseIp)) {
    throw new RangePolicyError(
      'POLICY_DENIED',
      `Lab subnet "${input.subnetCidr}" must use a private non-public RFC1918/ULA address range.`,
    );
  }

  const publishedPorts = [...(input.publishedPorts ?? [])];
  for (const port of publishedPorts) {
    const bindIp = parseIpAddress(port.hostIp);
    if (!bindIp) {
      throw new RangePolicyError('UNSAFE_CONFIGURATION', `Invalid host bind IP "${port.hostIp}".`);
    }
    if (bindIp.normalized === '0.0.0.0' || bindIp.normalized === '::') {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        'Publishing container ports to all host interfaces (0.0.0.0 / ::) is prohibited.',
      );
    }
    if (bindIp.normalized !== '127.0.0.1' && bindIp.normalized !== '::1') {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        `Port publishing may only bind to loopback (127.0.0.1 / ::1), not "${bindIp.normalized}".`,
      );
    }
  }

  for (const rawTargetIp of input.targetIps) {
    const ip = parseIpAddress(rawTargetIp);
    if (!ip || !isNonPublicIp(ip)) {
      throw new RangePolicyError(
        'POLICY_DENIED',
        `Target IP "${rawTargetIp}" must be a valid non-public IP address.`,
      );
    }
    // Reuse CIDR bitmask containment check via existing matcher semantics
    const { network, prefix, bits, family } = parsedCidr.cidr;
    if (ip.family !== family) {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        `Target IP "${rawTargetIp}" address family does not match lab subnet "${input.subnetCidr}".`,
      );
    }
    const shift = BigInt(bits - prefix);
    if ((ip.value >> shift) !== (network >> shift)) {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        `Target IP "${rawTargetIp}" lies outside the lab subnet "${input.subnetCidr}".`,
      );
    }
  }

  return { subnetCidr: input.subnetCidr.trim(), publishedPorts };
}

/**
 * Validates per-target and lab-wide resource limits against conservative hardware ceilings.
 */
export function validateLabResourceLimits(
  input: CreateManagedLabInput,
): { labLimits: LabResourceLimits; targetLimits: TargetResourceLimits[] } {
  const labLimits = input.labLimits ?? DEFAULT_LAB_RESOURCE_LIMITS;

  if (input.targets.length > labLimits.maxContainers) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Target count (${input.targets.length}) exceeds lab container limit (${labLimits.maxContainers}).`,
    );
  }
  if (labLimits.maxContainers > RESOURCE_HARD_CEILINGS.maxContainersPerLab) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Lab container limit exceeds platform ceiling (${RESOURCE_HARD_CEILINGS.maxContainersPerLab}).`,
    );
  }
  if (labLimits.maxTotalCpuCores > RESOURCE_HARD_CEILINGS.maxTotalCpuCoresPerLab) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Lab CPU ceiling exceeds platform limit (${RESOURCE_HARD_CEILINGS.maxTotalCpuCoresPerLab} cores).`,
    );
  }
  if (labLimits.maxTotalMemoryMb > RESOURCE_HARD_CEILINGS.maxTotalMemoryMbPerLab) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Lab memory ceiling exceeds platform limit (${RESOURCE_HARD_CEILINGS.maxTotalMemoryMbPerLab} MB).`,
    );
  }
  if (labLimits.maxTotalPids > RESOURCE_HARD_CEILINGS.maxTotalPidsPerLab) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Lab PID ceiling exceeds platform limit (${RESOURCE_HARD_CEILINGS.maxTotalPidsPerLab}).`,
    );
  }

  let totalCpu = 0;
  let totalMem = 0;
  let totalPids = 0;
  const targetLimits: TargetResourceLimits[] = [];

  for (const target of input.targets) {
    const limits = target.resourceLimits ?? DEFAULT_TARGET_RESOURCE_LIMITS;
    if (limits.cpuCores > RESOURCE_HARD_CEILINGS.maxCpuCoresPerTarget) {
      throw new RangePolicyError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Target "${target.name}" CPU limit (${limits.cpuCores}) exceeds maximum (${RESOURCE_HARD_CEILINGS.maxCpuCoresPerTarget}).`,
      );
    }
    if (limits.memoryMb > RESOURCE_HARD_CEILINGS.maxMemoryMbPerTarget) {
      throw new RangePolicyError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Target "${target.name}" memory limit (${limits.memoryMb} MB) exceeds maximum (${RESOURCE_HARD_CEILINGS.maxMemoryMbPerTarget} MB).`,
      );
    }
    if (limits.pidsLimit > RESOURCE_HARD_CEILINGS.maxPidsPerTarget) {
      throw new RangePolicyError(
        'RESOURCE_LIMIT_EXCEEDED',
        `Target "${target.name}" PID limit (${limits.pidsLimit}) exceeds maximum (${RESOURCE_HARD_CEILINGS.maxPidsPerTarget}).`,
      );
    }
    if (target.hostname && (isWildcardHostname(target.hostname) || !validateExplicitHostname(target.hostname))) {
      throw new RangePolicyError(
        'UNSAFE_CONFIGURATION',
        `Target "${target.name}" hostname "${target.hostname}" is invalid or uses wildcards.`,
      );
    }

    totalCpu += limits.cpuCores;
    totalMem += limits.memoryMb;
    totalPids += limits.pidsLimit;
    targetLimits.push(limits);
  }

  if (totalCpu > labLimits.maxTotalCpuCores + 1e-9) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Aggregate target CPU (${totalCpu.toFixed(2)}) exceeds lab ceiling (${labLimits.maxTotalCpuCores}).`,
    );
  }
  if (totalMem > labLimits.maxTotalMemoryMb) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Aggregate target memory (${totalMem} MB) exceeds lab ceiling (${labLimits.maxTotalMemoryMb} MB).`,
    );
  }
  if (totalPids > labLimits.maxTotalPids) {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      `Aggregate target PIDs (${totalPids}) exceeds lab ceiling (${labLimits.maxTotalPids}).`,
    );
  }

  return { labLimits, targetLimits };
}

export function buildResourceEnforcementReport(
  capabilities: ProviderCapabilities,
  limits: { storageMb: number | null },
): ResourceEnforcementReport {
  const resolveStorage = (): CapabilityEnforcementState => {
    if (limits.storageMb === null) {
      return capabilities.storageQuotas === 'unsupported' ? 'unsupported' : 'supported-not-configured';
    }
    return capabilities.storageQuotas;
  };
  return {
    cpu: capabilities.cpuLimits,
    memory: capabilities.memoryLimits,
    pids: capabilities.pidLimits,
    storage: resolveStorage(),
  };
}

export function buildOwnershipLabels(params: {
  labId: string;
  targetId?: string;
  resourceType: 'network' | 'container' | 'volume';
  configRevision: number;
  createdAt: string;
}): Record<string, string> {
  const labels: Record<string, string> = {
    [KYJI_OWNERSHIP_LABELS.managed]: 'true',
    [KYJI_OWNERSHIP_LABELS.app]: KYJI_APP_LABEL_VALUE,
    [KYJI_OWNERSHIP_LABELS.labId]: params.labId,
    [KYJI_OWNERSHIP_LABELS.resourceType]: params.resourceType,
    [KYJI_OWNERSHIP_LABELS.configRevision]: String(params.configRevision),
    [KYJI_OWNERSHIP_LABELS.createdAt]: params.createdAt,
  };
  if (params.targetId) {
    labels[KYJI_OWNERSHIP_LABELS.targetId] = params.targetId;
  }
  return labels;
}

/**
 * Verifies positively that a provider resource is created and owned by KYJI CYBERLAB.
 * Returns false if ANY required ownership label is missing or mismatched.
 */
export function verifyOwnershipLabels(
  labels: Record<string, string>,
  expected?: {
    labId?: string;
    targetId?: string;
    resourceType?: 'network' | 'container' | 'volume';
  },
): boolean {
  if (labels[KYJI_OWNERSHIP_LABELS.managed] !== 'true') return false;
  if (labels[KYJI_OWNERSHIP_LABELS.app] !== KYJI_APP_LABEL_VALUE) return false;
  if (!labels[KYJI_OWNERSHIP_LABELS.labId]) return false;
  if (!labels[KYJI_OWNERSHIP_LABELS.resourceType]) return false;
  if (expected?.labId && labels[KYJI_OWNERSHIP_LABELS.labId] !== expected.labId) return false;
  if (expected?.targetId && labels[KYJI_OWNERSHIP_LABELS.targetId] !== expected.targetId) return false;
  if (expected?.resourceType && labels[KYJI_OWNERSHIP_LABELS.resourceType] !== expected.resourceType) {
    return false;
  }
  return true;
}

const DISALLOWED_NETWORK_MODES = new Set(['host', 'bridge', 'default', 'none']);

/**
 * Verifies live container network attachment and isolation against the expected
 * KYJI-owned internal lab network. Fails closed on missing/malformed metadata,
 * non-internal or unowned networks, prohibited network modes (`host`, `bridge`,
 * `default`, `none`, `container:*`), detached containers, or multi-homed containers.
 */
export function verifyContainerIsolatedAttachment(
  container: ProviderResourceSummary,
  network: ProviderNetworkInfo | null,
  expectedLabId: string,
): { ok: true } | { ok: false; reason: string } {
  if (!network) {
    return {
      ok: false,
      reason: 'Expected internal lab network was not found in provider.',
    };
  }

  if (!network.internal) {
    return {
      ok: false,
      reason: `Lab network "${network.name}" does not enforce internal isolation (internal=false).`,
    };
  }

  if (
    !verifyOwnershipLabels(network.labels, {
      labId: expectedLabId,
      resourceType: 'network',
    })
  ) {
    return {
      ok: false,
      reason: `Lab network "${network.name}" lacks valid KYJI ownership labels for lab "${expectedLabId}".`,
    };
  }

  if (
    container.networkMetadataValid !== true ||
    typeof container.networkMode !== 'string' ||
    container.networkMode.trim().length === 0 ||
    !Array.isArray(container.attachedNetworks)
  ) {
    return {
      ok: false,
      reason: `Container "${container.name}" network inspection metadata is missing or malformed; failing closed.`,
    };
  }

  const mode = container.networkMode.trim();
  const modeLower = mode.toLowerCase();
  if (
    DISALLOWED_NETWORK_MODES.has(modeLower) ||
    modeLower.startsWith('container:') ||
    modeLower.startsWith('service:')
  ) {
    return {
      ok: false,
      reason: `Container "${container.name}" uses prohibited network mode "${mode}".`,
    };
  }

  if (mode !== network.name && mode !== network.providerNetworkId) {
    return {
      ok: false,
      reason: `Container "${container.name}" HostConfig.NetworkMode "${mode}" does not match expected isolated network "${network.name}".`,
    };
  }

  if (container.attachedNetworks.length === 0) {
    return {
      ok: false,
      reason: `Container "${container.name}" has zero attached networks (detached from isolated lab network).`,
    };
  }

  if (container.attachedNetworks.length > 1) {
    return {
      ok: false,
      reason: `Container "${container.name}" is multi-homed across ${container.attachedNetworks.length} networks; only single internal lab network attachment is permitted.`,
    };
  }

  const attached = container.attachedNetworks[0]!;
  const nameMatches =
    attached.networkName === network.name || attached.networkName === network.providerNetworkId;
  const idMatches =
    attached.networkId === null || attached.networkId === network.providerNetworkId;

  if (!nameMatches || !idMatches) {
    return {
      ok: false,
      reason: `Container "${container.name}" is attached to "${attached.networkName}" instead of expected isolated network "${network.name}".`,
    };
  }

  return { ok: true };
}

export function cidrsOverlap(cidrA: string, cidrB: string): boolean {
  const a = parseCidr(cidrA);
  const b = parseCidr(cidrB);
  if (!a.ok || !b.ok) return false;
  if (a.cidr.family !== b.cidr.family) return false;
  const minPrefix = Math.min(a.cidr.prefix, b.cidr.prefix);
  const shift = BigInt(a.cidr.bits - minPrefix);
  return (a.cidr.network >> shift) === (b.cidr.network >> shift);
}

export function isIpInCidr(rawIp: string, rawCidr: string): boolean {
  const ip = parseIpAddress(rawIp);
  const parsedCidr = parseCidr(rawCidr);
  if (!ip || !parsedCidr.ok) return false;
  if (ip.family !== parsedCidr.cidr.family) return false;
  const shift = BigInt(parsedCidr.cidr.bits - parsedCidr.cidr.prefix);
  return (ip.value >> shift) === (parsedCidr.cidr.network >> shift);
}

/**
 * Verifies live container attachment against an explicit set of 1..2 KYJI-owned
 * internal networks belonging to the same lab/environment.
 *
 * Security invariants:
 * - Preserves Phase 5.1 `verifyContainerIsolatedAttachment()` untouched for single-network labs.
 * - Multi-homing (>1 network) is denied unless `multiHomedAuthorized === true`.
 * - Multi-homing is strictly capped at 2 internal networks within the same `expectedLabId`.
 * - Fails closed on missing/malformed inspection metadata, prohibited network modes,
 *   non-internal networks, unowned/foreign-lab networks, or unexpected extra/missing attachments.
 */
export function verifyContainerMultiSegmentAttachments(
  container: ProviderResourceSummary,
  expectedNetworks: readonly (ProviderNetworkInfo | null)[],
  expectedLabId: string,
  multiHomedAuthorized: boolean,
): { ok: true } | { ok: false; reason: string } {
  if (expectedNetworks.length === 0) {
    return {
      ok: false,
      reason: `Container "${container.name}" has zero expected isolated networks.`,
    };
  }
  if (expectedNetworks.length > 2) {
    return {
      ok: false,
      reason: `Container "${container.name}" requests ${expectedNetworks.length} networks; maximum allowed is 2.`,
    };
  }
  if (expectedNetworks.length > 1 && !multiHomedAuthorized) {
    return {
      ok: false,
      reason: `Container "${container.name}" is multi-homed across ${expectedNetworks.length} networks without explicit authorization.`,
    };
  }

  const verifiedNetworks: ProviderNetworkInfo[] = [];
  const seenIds = new Set<string>();
  for (const network of expectedNetworks) {
    if (!network) {
      return {
        ok: false,
        reason: 'One or more expected internal environment networks were not found in provider.',
      };
    }
    if (!network.internal) {
      return {
        ok: false,
        reason: `Environment network "${network.name}" does not enforce internal isolation (internal=false).`,
      };
    }
    if (
      !verifyOwnershipLabels(network.labels, {
        labId: expectedLabId,
        resourceType: 'network',
      })
    ) {
      return {
        ok: false,
        reason: `Environment network "${network.name}" lacks valid KYJI ownership labels for lab "${expectedLabId}".`,
      };
    }
    if (!seenIds.has(network.providerNetworkId)) {
      seenIds.add(network.providerNetworkId);
      verifiedNetworks.push(network);
    }
  }

  if (
    container.networkMetadataValid !== true ||
    typeof container.networkMode !== 'string' ||
    container.networkMode.trim().length === 0 ||
    !Array.isArray(container.attachedNetworks)
  ) {
    return {
      ok: false,
      reason: `Container "${container.name}" network inspection metadata is missing or malformed; failing closed.`,
    };
  }

  const mode = container.networkMode.trim();
  const modeLower = mode.toLowerCase();
  if (
    DISALLOWED_NETWORK_MODES.has(modeLower) ||
    modeLower.startsWith('container:') ||
    modeLower.startsWith('service:')
  ) {
    return {
      ok: false,
      reason: `Container "${container.name}" uses prohibited network mode "${mode}".`,
    };
  }

  const modeMatchesExpected = verifiedNetworks.some(
    (net) => mode === net.name || mode === net.providerNetworkId,
  );
  if (!modeMatchesExpected) {
    return {
      ok: false,
      reason: `Container "${container.name}" HostConfig.NetworkMode "${mode}" does not match any expected isolated segment.`,
    };
  }

  if (container.attachedNetworks.length === 0) {
    return {
      ok: false,
      reason: `Container "${container.name}" has zero attached networks.`,
    };
  }
  if (container.attachedNetworks.length > 1 && !multiHomedAuthorized) {
    return {
      ok: false,
      reason: `Container "${container.name}" is unexpectedly multi-homed across ${container.attachedNetworks.length} networks.`,
    };
  }
  if (container.attachedNetworks.length !== verifiedNetworks.length) {
    return {
      ok: false,
      reason: `Container "${container.name}" attached network count (${container.attachedNetworks.length}) does not match expected count (${verifiedNetworks.length}).`,
    };
  }

  const matchedIds = new Set<string>();
  for (const attached of container.attachedNetworks) {
    const match = verifiedNetworks.find((net) => {
      const nameMatches =
        attached.networkName === net.name || attached.networkName === net.providerNetworkId;
      const idMatches =
        attached.networkId === null || attached.networkId === net.providerNetworkId;
      return nameMatches && idMatches;
    });
    if (!match) {
      return {
        ok: false,
        reason: `Container "${container.name}" is attached to unexpected network "${attached.networkName}".`,
      };
    }
    matchedIds.add(match.providerNetworkId);
  }

  if (matchedIds.size !== verifiedNetworks.length) {
    return {
      ok: false,
      reason: `Container "${container.name}" is missing one or more expected isolated network attachments.`,
    };
  }

  return { ok: true };
}

/**
 * Ensures required provider isolation/hardening capabilities are available before provisioning.
 * Fails closed — never silently downgrades isolation.
 */
export function assertIsolationCapabilitiesEnforceable(
  capabilities: ProviderCapabilities,
  hardening: ContainerHardeningSpec,
): void {
  if (capabilities.internalIsolatedNetworks !== 'enforced') {
    throw new RangePolicyError(
      'ISOLATION_VERIFICATION_FAILED',
      'Provider cannot enforce internal isolated lab networks. Provisioning rejected.',
    );
  }
  if (capabilities.capDropAll !== 'enforced') {
    throw new RangePolicyError(
      'ISOLATION_VERIFICATION_FAILED',
      'Provider cannot enforce capability dropping (cap-drop ALL). Provisioning rejected.',
    );
  }
  if (capabilities.noNewPrivileges !== 'enforced') {
    throw new RangePolicyError(
      'ISOLATION_VERIFICATION_FAILED',
      'Provider cannot enforce no-new-privileges hardening. Provisioning rejected.',
    );
  }
  if (hardening.readOnlyRootFs && capabilities.readOnlyRootFs !== 'enforced') {
    throw new RangePolicyError(
      'ISOLATION_VERIFICATION_FAILED',
      'Provider cannot enforce read-only root filesystem required by this target.',
    );
  }
  if (capabilities.memoryLimits !== 'enforced') {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      'Provider cannot enforce container memory limits. Provisioning rejected.',
    );
  }
  if (capabilities.cpuLimits !== 'enforced') {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      'Provider cannot enforce container CPU limits. Provisioning rejected.',
    );
  }
  if (capabilities.pidLimits !== 'enforced') {
    throw new RangePolicyError(
      'RESOURCE_LIMIT_EXCEEDED',
      'Provider cannot enforce container PID limits. Provisioning rejected.',
    );
  }
}

export function sanitizeDockerResourceName(prefix: string, id: string): string {
  const safeId = id.toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 48);
  return `kyji-${prefix}-${safeId}`;
}
