import {
  KYJI_OWNERSHIP_LABELS,
  type ProviderAvailabilityState,
  type ProviderCapabilities,
  type ProviderStatus,
  type TargetHealthMetrics,
} from '@shared/contracts/range';
import {
  verifyContainerIsolatedAttachment,
  verifyOwnershipLabels,
} from '@electron/range/policy';
import {
  ProviderError,
  type LabProvider,
  type LocalImageInspection,
  type ProviderContainerSpec,
  type ProviderNetworkInfo,
  type ProviderNetworkSpec,
  type ProviderOperationOptions,
  type ProviderResourceSummary,
  type ScopedOperationRequest,
  type ScopedOperationResult,
} from '@electron/range/provider';

export const FULL_ENFORCED_CAPABILITIES: ProviderCapabilities = {
  internalIsolatedNetworks: 'enforced',
  cpuLimits: 'enforced',
  memoryLimits: 'enforced',
  pidLimits: 'enforced',
  storageQuotas: 'supported-not-configured',
  readOnlyRootFs: 'enforced',
  capDropAll: 'enforced',
  noNewPrivileges: 'enforced',
  rootlessMode: 'unsupported',
  containerStats: 'enforced',
};

/**
 * TEST-ONLY fake LabProvider living strictly under `tests/fixtures/`.
 * Never imported by production code. Used to verify Phase 3 lifecycle,
 * isolation policies, failure rollback, reconciliation, and security rules
 * in environments where Docker is unavailable.
 */
export class MockLabProvider implements LabProvider {
  readonly providerId = 'docker';
  readonly providerKind = 'docker' as const;
  readonly displayName = 'Docker Engine (Test Fixture)';

  availability: ProviderAvailabilityState = 'available';
  daemonRunning = true;
  version: string | null = '27.3.1';
  apiVersion: string | null = '1.47';
  capabilities: ProviderCapabilities = { ...FULL_ENFORCED_CAPABILITIES };
  message = 'Test fixture Docker provider available.';
  guidance: string | null = null;

  readonly localImages = new Map<string, LocalImageInspection>();
  readonly networks = new Map<string, ProviderNetworkInfo>();
  readonly containers = new Map<string, ProviderResourceSummary & { networkName?: string; ip?: string }>();
  readonly healthOverrides = new Map<string, Partial<TargetHealthMetrics>>();

  scopedHandler?: (req: ScopedOperationRequest) => Promise<ScopedOperationResult>;
  scopedExecCalls = 0;

  failOn: {
    createNetwork?: Error;
    createTarget?: Error;
    createTargetCallNumber?: number;
    startTarget?: Error;
    stopTarget?: Error;
    restartTarget?: Error;
    removeTarget?: Error;
    removeNetwork?: Error;
  } = {};

  createTargetCalls = 0;
  removeTargetCalls = 0;
  removeNetworkCalls = 0;

  async inspectStatus(_options?: ProviderOperationOptions): Promise<ProviderStatus> {
    return {
      providerId: this.providerId,
      providerKind: this.providerKind,
      displayName: this.displayName,
      availability: this.availability,
      daemonRunning: this.daemonRunning,
      version: this.version,
      apiVersion: this.apiVersion,
      capabilities: { ...this.capabilities },
      message: this.message,
      guidance: this.guidance,
      checkedAt: new Date().toISOString(),
      isStale: false,
    };
  }

  async inspectLocalImage(reference: string): Promise<LocalImageInspection> {
    return (
      this.localImages.get(reference) ?? {
        reference,
        presentLocally: false,
        digest: null,
        sizeBytes: null,
      }
    );
  }

  async createNetwork(spec: ProviderNetworkSpec): Promise<ProviderNetworkInfo> {
    if (this.failOn.createNetwork) throw this.failOn.createNetwork;
    if (this.availability !== 'available') {
      throw new ProviderError('PROVIDER_UNAVAILABLE', this.providerId, this.message);
    }
    const id = `net_${spec.name}`;
    const info: ProviderNetworkInfo = {
      providerNetworkId: id,
      name: spec.name,
      driver: 'bridge',
      internal: !spec.allowInternet,
      subnetCidr: spec.subnetCidr,
      labels: { ...spec.labels },
    };
    this.networks.set(id, info);
    return info;
  }

  async inspectNetwork(networkIdOrName: string): Promise<ProviderNetworkInfo | null> {
    const direct = this.networks.get(networkIdOrName);
    if (direct) return direct;
    for (const net of this.networks.values()) {
      if (net.name === networkIdOrName) return net;
    }
    return null;
  }

  async removeNetwork(networkIdOrName: string): Promise<void> {
    this.removeNetworkCalls += 1;
    if (this.failOn.removeNetwork) throw this.failOn.removeNetwork;
    const net = await this.inspectNetwork(networkIdOrName);
    if (net) {
      this.networks.delete(net.providerNetworkId);
    }
  }

  async createTarget(spec: ProviderContainerSpec): Promise<ProviderResourceSummary> {
    this.createTargetCalls += 1;
    if (
      this.failOn.createTarget &&
      (this.failOn.createTargetCallNumber === undefined ||
        this.failOn.createTargetCallNumber === this.createTargetCalls)
    ) {
      throw this.failOn.createTarget;
    }
    if (this.availability !== 'available') {
      throw new ProviderError('PROVIDER_UNAVAILABLE', this.providerId, this.message);
    }
    const id = `ctr_${spec.name}`;
    const network = await this.inspectNetwork(spec.networkName);
    const summary: ProviderResourceSummary & { networkName?: string; ip?: string } = {
      providerResourceId: id,
      resourceType: 'container',
      name: spec.name,
      state: 'created',
      labels: { ...spec.labels },
      healthStatus: 'stopped',
      networkName: spec.networkName,
      ip: spec.ipAddress,
      networkMode: spec.networkName,
      attachedNetworks: [
        {
          networkName: spec.networkName,
          networkId: network?.providerNetworkId ?? `net_${spec.networkName}`,
        },
      ],
      networkMetadataValid: true,
    };
    this.containers.set(id, summary);
    return summary;
  }

  async startTarget(providerResourceId: string): Promise<void> {
    if (this.failOn.startTarget) throw this.failOn.startTarget;
    const c = await this.inspectTarget(providerResourceId);
    if (!c) {
      throw new ProviderError('TARGET_NOT_FOUND', this.providerId, 'Container not found.');
    }
    this.containers.set(c.providerResourceId, {
      ...c,
      state: 'running',
      healthStatus: 'healthy',
    });
  }

  async stopTarget(providerResourceId: string): Promise<void> {
    if (this.failOn.stopTarget) throw this.failOn.stopTarget;
    const c = await this.inspectTarget(providerResourceId);
    if (!c) return;
    this.containers.set(c.providerResourceId, {
      ...c,
      state: 'exited',
      healthStatus: 'stopped',
    });
  }

  async restartTarget(providerResourceId: string): Promise<void> {
    if (this.failOn.restartTarget) throw this.failOn.restartTarget;
    const c = await this.inspectTarget(providerResourceId);
    if (!c) {
      throw new ProviderError('TARGET_NOT_FOUND', this.providerId, 'Container not found.');
    }
    this.containers.set(c.providerResourceId, {
      ...c,
      state: 'running',
      healthStatus: 'healthy',
    });
  }

  async inspectTarget(providerResourceId: string): Promise<ProviderResourceSummary | null> {
    const direct = this.containers.get(providerResourceId);
    if (direct) return direct;
    for (const c of this.containers.values()) {
      if (c.name === providerResourceId) return c;
    }
    return null;
  }

  async inspectTargetHealth(
    targetId: string,
    providerResourceId: string,
  ): Promise<TargetHealthMetrics> {
    const c = await this.inspectTarget(providerResourceId);
    const override = this.healthOverrides.get(providerResourceId);
    if (!c) {
      return {
        targetId,
        providerState: 'missing',
        healthStatus: 'missing',
        cpuPercent: null,
        memoryUsageMb: null,
        memoryLimitMb: null,
        pidsCurrent: null,
        inspectedAt: new Date().toISOString(),
        isStale: false,
        warnings: ['Container missing from provider.'],
      };
    }

    return {
      targetId,
      providerState: c.state,
      healthStatus: c.state === 'running' ? 'healthy' : 'stopped',
      cpuPercent: c.state === 'running' ? 1.5 : null,
      memoryUsageMb: c.state === 'running' ? 48.2 : null,
      memoryLimitMb: 256,
      pidsCurrent: c.state === 'running' ? 12 : null,
      inspectedAt: new Date().toISOString(),
      isStale: false,
      warnings: [],
      ...override,
    };
  }

  async removeTarget(providerResourceId: string): Promise<void> {
    this.removeTargetCalls += 1;
    if (this.failOn.removeTarget) throw this.failOn.removeTarget;
    const c = await this.inspectTarget(providerResourceId);
    if (c) {
      this.containers.delete(c.providerResourceId);
    }
  }

  async listManagedResources(): Promise<ProviderResourceSummary[]> {
    const out: ProviderResourceSummary[] = [];
    for (const net of this.networks.values()) {
      if (net.labels['kyji.cyberlab.managed'] === 'true') {
        out.push({
          providerResourceId: net.providerNetworkId,
          resourceType: 'network',
          name: net.name,
          state: 'active',
          labels: { ...net.labels },
          internalNetwork: net.internal,
        });
      }
    }
    for (const c of this.containers.values()) {
      if (c.labels['kyji.cyberlab.managed'] === 'true') {
        out.push({
          providerResourceId: c.providerResourceId,
          resourceType: 'container',
          name: c.name,
          state: c.state,
          labels: { ...c.labels },
          healthStatus: c.healthStatus,
        });
      }
    }
    return out;
  }

  async runScopedOperation(request: ScopedOperationRequest): Promise<ScopedOperationResult> {
    this.scopedExecCalls += 1;
    if (this.availability !== 'available') {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: `Provider unavailable: ${this.message}`,
      };
    }

    const container = await this.inspectTarget(request.providerResourceId);
    if (!container) {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: `Container "${request.providerResourceId}" not found.`,
      };
    }

    if (
      !verifyOwnershipLabels(container.labels, {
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
        failureReason: 'Container ownership labels could not be verified.',
      };
    }

    // Check explicit managed marker as well for consistency
    if (container.labels[KYJI_OWNERSHIP_LABELS.managed] !== 'true') {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: 'Container ownership labels could not be verified.',
      };
    }

    if (container.state !== 'running') {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
        failureReason: `Container is not running (state: ${container.state}).`,
      };
    }

    const net = await this.inspectNetwork(request.networkIdOrName);
    const attachmentCheck = verifyContainerIsolatedAttachment(container, net, request.labId);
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

    if (request.signal?.aborted) {
      return {
        ok: false,
        executionTruth: 'not-executed',
        exitCode: null,
        stdout: '',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: true,
        failureReason: 'Aborted before execution.',
      };
    }

    if (this.scopedHandler) {
      return this.scopedHandler(request);
    }

    const [cmd, arg1, arg2, arg3, ...rest] = request.argv;
    if (cmd === 'sh' && arg1 === '-c' && typeof arg2 === 'string' && arg2.includes('KYJI_OK')) {
      return {
        ok: true,
        executionTruth: 'simulated',
        exitCode: 0,
        stdout: 'KYJI_OK\n',
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
      };
    }

    if (cmd === 'sh' && arg3 === 'kyji-discovery') {
      const targetIps = rest;
      const lines = targetIps.slice(0, 2).map((ip) => `HOST|${ip}|up||icmp`);
      for (const ip of targetIps.slice(2)) {
        lines.push(`HOST|${ip}|down||icmp`);
      }
      return {
        ok: true,
        executionTruth: 'simulated',
        exitCode: 0,
        stdout: `${lines.join('\n')}\n`,
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
      };
    }

    if (cmd === 'sh' && arg3 === 'kyji-enum') {
      const ports = rest.slice(1);
      const lines = ports.map((p, idx) =>
        idx === 0 ? `SVC|${p}|open||nginx/1.27.0` : `SVC|${p}|closed||`,
      );
      return {
        ok: true,
        executionTruth: 'simulated',
        exitCode: 0,
        stdout: `${lines.join('\n')}\n`,
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
      };
    }

    if (cmd === 'curl') {
      return {
        ok: true,
        executionTruth: 'simulated',
        exitCode: 0,
        stdout: [
          'HTTP/1.1 200 OK',
          'Server: nginx/1.27.0',
          'Content-Type: text/html; charset=utf-8',
          'X-Content-Type-Options: nosniff',
          'Set-Cookie: sessionid=supersecretvalue123; Path=/; HttpOnly',
          '',
          '<html><body>KYJI Test Target</body></html>',
        ].join('\r\n'),
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
      };
    }

    if (cmd === 'sh' && arg3 === 'kyji-dns') {
      const qname = rest[0] ?? 'target.local';
      const rtype = rest[1] ?? 'A';
      return {
        ok: true,
        executionTruth: 'simulated',
        exitCode: 0,
        stdout: `${qname}. 300 IN ${rtype} 10.50.0.10\n`,
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
      };
    }

    const simpleOutputs: Record<string, string> = {
      whoami: 'labuser\n',
      id: 'uid=1000(labuser) gid=1000(labuser)\n',
      pwd: '/home/labuser\n',
      hostname: `${container.name}\n`,
      uname: 'Linux lab-container 6.8.0 #1 SMP x86_64 Linux\n',
      date: '2026-01-15T12:00:00Z\n',
      ps: 'PID USER TIME COMMAND\n1 labuser 0:00 /sbin/init\n',
      ip: '1: lo: <LOOPBACK,UP> mtu 65536\n2: eth0: inet 10.50.0.10/24\n',
      ss: 'Netid State Local Address:Port\ntcp LISTEN 0.0.0.0:80\n',
      ls: 'bin etc home tmp var\n',
    };

    if (cmd && cmd in simpleOutputs) {
      return {
        ok: true,
        executionTruth: 'simulated',
        exitCode: 0,
        stdout: simpleOutputs[cmd]!,
        stderr: '',
        truncated: false,
        timedOut: false,
        cancelled: false,
      };
    }

    return {
      ok: false,
      executionTruth: 'simulated',
      exitCode: 127,
      stdout: '',
      stderr: `${cmd ?? 'unknown'}: command not found`,
      truncated: false,
      timedOut: false,
      cancelled: false,
      missingExecutable: cmd ?? 'unknown',
    };
  }

  async connectTargetToNetwork(params: {
    providerResourceId: string;
    networkIdOrName: string;
    ipAddress: string;
    expectedLabId: string;
  }): Promise<void> {
    const container = this.containers.get(params.providerResourceId);
    if (!container) {
      throw new ProviderError('TARGET_NOT_FOUND', this.providerId, 'Container not found.');
    }
    if (!verifyOwnershipLabels(container.labels, { labId: params.expectedLabId, resourceType: 'container' })) {
      throw new ProviderError('ENV_CROSS_LAB_DENIED', this.providerId, 'Container lab ownership mismatch.');
    }
    const network = [...this.networks.values()].find(
      (n) => n.name === params.networkIdOrName || n.providerNetworkId === params.networkIdOrName,
    );
    if (!network) {
      throw new ProviderError('ENV_NETWORK_NOT_FOUND', this.providerId, 'Network not found.');
    }
    if (!network.internal) {
      throw new ProviderError('ISOLATION_VERIFICATION_FAILED', this.providerId, 'Network is not internal.');
    }
    if (!verifyOwnershipLabels(network.labels, { labId: params.expectedLabId, resourceType: 'network' })) {
      throw new ProviderError('ENV_CROSS_LAB_DENIED', this.providerId, 'Network lab ownership mismatch.');
    }
    const existing = container.attachedNetworks ?? [];
    if (!existing.some((e) => e.networkName === network.name)) {
      this.containers.set(params.providerResourceId, {
        ...container,
        attachedNetworks: [
          ...existing,
          { networkName: network.name, networkId: network.providerNetworkId },
        ],
      });
    }
  }

  async disconnectTargetFromNetwork(params: {
    providerResourceId: string;
    networkIdOrName: string;
    expectedLabId: string;
  }): Promise<void> {
    const container = this.containers.get(params.providerResourceId);
    if (!container) return;
    const network = [...this.networks.values()].find(
      (n) => n.name === params.networkIdOrName || n.providerNetworkId === params.networkIdOrName,
    );
    if (!network) return;
    this.containers.set(params.providerResourceId, {
      ...container,
      attachedNetworks: (container.attachedNetworks ?? []).filter(
        (e) => e.networkName !== network.name && e.networkId !== network.providerNetworkId,
      ),
    });
  }

  async pauseTarget(providerResourceId: string): Promise<void> {
    const container = this.containers.get(providerResourceId);
    if (!container) throw new ProviderError('TARGET_NOT_FOUND', this.providerId, 'Missing container.');
    this.containers.set(providerResourceId, { ...container, state: 'paused' });
  }

  async unpauseTarget(providerResourceId: string): Promise<void> {
    const container = this.containers.get(providerResourceId);
    if (!container) throw new ProviderError('TARGET_NOT_FOUND', this.providerId, 'Missing container.');
    this.containers.set(providerResourceId, { ...container, state: 'running' });
  }
}
