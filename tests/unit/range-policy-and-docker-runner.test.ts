import { describe, expect, it } from 'vitest';
import {
  DEFAULT_CONTAINER_HARDENING,
  DEFAULT_LAB_RESOURCE_LIMITS,
  DEFAULT_TARGET_RESOURCE_LIMITS,
  type ContainerHardeningSpec,
} from '@shared/contracts/range';
import {
  ALLOWED_DOCKER_OPERATIONS,
  classifyDockerFailure,
  createDockerRunner,
  resolveDockerExecutable,
} from '@electron/range/docker-runner';
import { DockerLabProvider } from '@electron/range/docker-provider';
import {
  RangePolicyError,
  validateHardeningSpec,
  validateImageReference,
  validateLabNetworkPolicy,
  validateLabResourceLimits,
  validateMounts,
} from '@electron/range/policy';

describe('Range policy & Docker runner (unit)', () => {
  it('validates pinned image references and rejects :latest, untagged, and shell-injection syntax', () => {
    const pinnedTag = validateImageReference('alpine:3.20.3');
    expect(pinnedTag.trustClass).toBe('unverified');
    expect(pinnedTag.versionTag).toBe('3.20.3');

    const localNs = validateImageReference('kyji-local/web-lab:1.0.0');
    expect(localNs.trustClass).toBe('trusted-local');

    const digestPinned = validateImageReference(
      'nginx:1.27.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    );
    expect(digestPinned.trustClass).toBe('pinned-registry');

    expect(() => validateImageReference('alpine')).toThrow(RangePolicyError);
    expect(() => validateImageReference('alpine:latest')).toThrow(RangePolicyError);
    expect(() => validateImageReference('nginx:1.27; rm -rf /')).toThrow(RangePolicyError);
    expect(() => validateImageReference('alpine:3.20 $(whoami)')).toThrow(RangePolicyError);
  });

  it('rejects Docker sockets, sensitive host mounts, traversal, and writable mounts', () => {
    expect(() =>
      validateMounts([{ sourcePath: '/var/run/docker.sock', targetPath: '/sock', readOnly: true }]),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateMounts([{ sourcePath: '\\\\.\\pipe\\docker_engine', targetPath: '/pipe', readOnly: true }]),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateMounts([{ sourcePath: '/etc', targetPath: '/host-etc', readOnly: true }]),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateMounts([{ sourcePath: '/home/user/.ssh', targetPath: '/ssh', readOnly: true }]),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateMounts([{ sourcePath: '/data/../etc', targetPath: '/x', readOnly: true }]),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateMounts([{ sourcePath: '/opt/lab-data', targetPath: '/data', readOnly: false }]),
    ).toThrow(RangePolicyError);

    expect(() =>
      validateMounts([{ sourcePath: '/opt/lab-fixtures', targetPath: '/fixtures', readOnly: true }]),
    ).not.toThrow();
  });

  it('enforces container hardening defaults and rejects privileged or weakened specs', () => {
    expect(validateHardeningSpec()).toEqual(DEFAULT_CONTAINER_HARDENING);

    const privilegedSpec = { ...DEFAULT_CONTAINER_HARDENING, privileged: true } as unknown as ContainerHardeningSpec;
    expect(() => validateHardeningSpec(privilegedSpec)).toThrow(RangePolicyError);

    const noCapDrop = { ...DEFAULT_CONTAINER_HARDENING, capDropAll: false } as unknown as ContainerHardeningSpec;
    expect(() => validateHardeningSpec(noCapDrop)).toThrow(RangePolicyError);

    const noNoNewPriv = { ...DEFAULT_CONTAINER_HARDENING, noNewPrivileges: false } as unknown as ContainerHardeningSpec;
    expect(() => validateHardeningSpec(noNoNewPriv)).toThrow(RangePolicyError);
  });

  it('enforces private isolated networks and rejects host mode, internet default, public CIDR, and 0.0.0.0 publishing', () => {
    const ok = validateLabNetworkPolicy({
      subnetCidr: '10.40.0.0/24',
      allowInternet: false,
      hostNetwork: false,
      targetIps: ['10.40.0.10'],
      publishedPorts: [
        {
          containerPort: 8080,
          hostPort: 18080,
          hostIp: '127.0.0.1',
          protocol: 'tcp',
          justification: 'Local loopback preview',
        },
      ],
    });
    expect(ok.subnetCidr).toBe('10.40.0.0/24');

    expect(() =>
      validateLabNetworkPolicy({ subnetCidr: '10.40.0.0/24', hostNetwork: true, targetIps: ['10.40.0.10'] }),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateLabNetworkPolicy({ subnetCidr: '10.40.0.0/24', allowInternet: true, targetIps: ['10.40.0.10'] }),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateLabNetworkPolicy({ subnetCidr: '8.8.8.0/24', targetIps: ['8.8.8.10'] }),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateLabNetworkPolicy({ subnetCidr: '0.0.0.0/0', targetIps: ['10.40.0.10'] }),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateLabNetworkPolicy({ subnetCidr: '10.40.0.0/24', targetIps: ['10.99.0.10'] }),
    ).toThrow(RangePolicyError);
    expect(() =>
      validateLabNetworkPolicy({
        subnetCidr: '10.40.0.0/24',
        targetIps: ['10.40.0.10'],
        publishedPorts: [
          { containerPort: 80, hostPort: 8080, hostIp: '0.0.0.0', protocol: 'tcp', justification: 'Bad bind' },
        ],
      }),
    ).toThrow(RangePolicyError);
  });

  it('enforces conservative resource defaults and rejects exceeding ceilings', () => {
    const valid = validateLabResourceLimits({
      name: 'Conservative Lab',
      subnetCidr: '10.40.0.0/24',
      targets: [
        { name: 't1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.40.0.10' },
      ],
    });
    expect(valid.labLimits).toEqual(DEFAULT_LAB_RESOURCE_LIMITS);
    expect(valid.targetLimits[0]).toEqual(DEFAULT_TARGET_RESOURCE_LIMITS);

    expect(() =>
      validateLabResourceLimits({
        name: 'Too Many Targets',
        subnetCidr: '10.40.0.0/24',
        labLimits: { ...DEFAULT_LAB_RESOURCE_LIMITS, maxContainers: 1 },
        targets: [
          { name: 't1', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.40.0.10' },
          { name: 't2', targetType: 'container', imageReference: 'alpine:3.20.3', ipAddress: '10.40.0.11' },
        ],
      }),
    ).toThrow(RangePolicyError);

    expect(() =>
      validateLabResourceLimits({
        name: 'Exceeds Lab Memory',
        subnetCidr: '10.40.0.0/24',
        labLimits: { ...DEFAULT_LAB_RESOURCE_LIMITS, maxTotalMemoryMb: 256 },
        targets: [
          {
            name: 't1',
            targetType: 'container',
            imageReference: 'alpine:3.20.3',
            ipAddress: '10.40.0.10',
            resourceLimits: { ...DEFAULT_TARGET_RESOURCE_LIMITS, memoryMb: 512 },
          },
        ],
      }),
    ).toThrow(RangePolicyError);
  });

  it('enforces Docker runner allowlist, control-character rejection, and failure classification', async () => {
    expect(ALLOWED_DOCKER_OPERATIONS.has('pull')).toBe(false);
    expect(ALLOWED_DOCKER_OPERATIONS.has('exec')).toBe(false);
    expect(ALLOWED_DOCKER_OPERATIONS.has('run')).toBe(false);

    const runner = createDockerRunner('docker');
    const disallowed = await runner('exec', ['exec', 'cid', 'sh']);
    expect(disallowed.ok).toBe(false);
    expect(disallowed.failureKind).toBe('unsupported');

    const ctrlChar = await runner('inspect', ['inspect', 'cid\n--privileged']);
    expect(ctrlChar.ok).toBe(false);
    expect(ctrlChar.errorMessage).toMatch(/control characters/i);

    expect(classifyDockerFailure(Object.assign(new Error('spawn docker ENOENT'), { code: 'ENOENT' })).kind).toBe(
      'not-installed',
    );
    expect(classifyDockerFailure(new Error('Cannot connect to the Docker daemon')).kind).toBe('daemon-stopped');
    expect(classifyDockerFailure(new Error('permission denied while trying to connect')).kind).toBe('inaccessible');
    expect(classifyDockerFailure(Object.assign(new Error('timed out'), { killed: true })).kind).toBe('timeout');

    expect(typeof resolveDockerExecutable('linux')).toBe('string');
    expect(resolveDockerExecutable('win32')).toMatch(/docker\.exe$/i);
  });

  it('reports unavailable, stopped, inaccessible, and malformed Docker responses honestly', async () => {
    const missingProvider = new DockerLabProvider(async () => ({
      ok: false,
      stdout: '',
      stderr: '',
      exitCode: null,
      failureKind: 'not-installed',
      errorMessage: 'Docker CLI not found.',
    }));
    const s1 = await missingProvider.inspectStatus({ signal: new AbortController().signal });
    expect(s1.availability).toBe('unavailable');
    expect(s1.daemonRunning).toBe(false);
    expect(s1.guidance).toBeTruthy();

    const stoppedProvider = new DockerLabProvider(async () => ({
      ok: false,
      stdout: '',
      stderr: 'Cannot connect to the Docker daemon',
      exitCode: 1,
      failureKind: 'daemon-stopped',
      errorMessage: 'Docker daemon is not running.',
    }));
    const s2 = await stoppedProvider.inspectStatus({ signal: new AbortController().signal });
    expect(s2.availability).toBe('stopped');

    const deniedProvider = new DockerLabProvider(async () => ({
      ok: false,
      stdout: '',
      stderr: 'permission denied',
      exitCode: 1,
      failureKind: 'inaccessible',
      errorMessage: 'Permission denied.',
    }));
    const s3 = await deniedProvider.inspectStatus({ signal: new AbortController().signal });
    expect(s3.availability).toBe('inaccessible');

    const malformedProvider = new DockerLabProvider(async () => ({
      ok: true,
      stdout: '{not valid json',
      stderr: '',
      exitCode: 0,
    }));
    const s4 = await malformedProvider.inspectStatus({ signal: new AbortController().signal });
    expect(s4.availability).toBe('unsupported');
  });
});
