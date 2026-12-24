import { describe, expect, it } from 'vitest';
import {
  ENVIRONMENT_HARD_CEILINGS,
  EnvironmentTemplateSchema,
  canTransitionEnvironment,
} from '@shared/contracts/environments';
import {
  STARTER_ENVIRONMENT_TEMPLATES,
  checkTemplateReadiness,
  estimateEnvironmentResources,
  getEnvironmentTemplate,
} from '@electron/environments/templates';
import {
  cidrsOverlap,
  isIpInCidr,
  validateImageReference,
  verifyContainerMultiSegmentAttachments,
} from '@electron/range/policy';
import { MockLabProvider } from '../fixtures/mock-lab-provider';

describe('Phase 7 environment contracts, templates, and policy helpers', () => {
  it('validates all 6 starter templates strictly with pinned images and SHA-256 hashes', () => {
    expect(STARTER_ENVIRONMENT_TEMPLATES).toHaveLength(6);
    const ids = new Set<string>();

    for (const tpl of STARTER_ENVIRONMENT_TEMPLATES) {
      expect(() => EnvironmentTemplateSchema.parse(tpl)).not.toThrow();
      expect(ids.has(tpl.id)).toBe(false);
      ids.add(tpl.id);
      expect(tpl.contentSha256).toMatch(/^[a-f0-9]{64}$/);

      for (const target of tpl.targets) {
        expect(() => validateImageReference(target.imageReference)).not.toThrow();
        expect(target.imageReference).not.toMatch(/:latest$/);
      }

      const estimate = estimateEnvironmentResources({
        networkCount: tpl.networks.length,
        targets: tpl.targets,
        limits: tpl.limits,
      });
      expect(estimate.withinCeilings).toBe(true);
    }
  });

  it('emits modest-hardware advisory warnings for larger templates', () => {
    const multiAuth = getEnvironmentTemplate('tpl-multi-auth-lab');
    const estimate = estimateEnvironmentResources({
      networkCount: multiAuth.networks.length,
      targets: multiAuth.targets,
      limits: multiAuth.limits,
    });
    expect(estimate.targetCount).toBe(5);
    expect(estimate.totalMemoryMb).toBeGreaterThan(ENVIRONMENT_HARD_CEILINGS.modestHardwareWarnMemoryMb);
    expect(estimate.warnings.some((w) => w.includes('Modest-hardware advisory'))).toBe(true);
  });

  it('checks template readiness strictly without auto-pulling missing images', async () => {
    const provider = new MockLabProvider();
    provider.availability = 'available';
    provider.localImages.set('kyji-local/linux-web:1.0.0', {
      reference: 'kyji-local/linux-web:1.0.0',
      presentLocally: true,
      digest: 'sha256:abc123',
      sizeBytes: 1024,
    });

    const report = await checkTemplateReadiness('tpl-basic-web-app', provider);
    expect(report.readyToProvision).toBe(false);
    expect(report.missingImages).toContain('kyji-local/linux-client:1.0.0');
    expect(report.blockers[0]).toMatch(/auto-pull is disabled/i);
  });

  it('reports unavailable provider honestly during template readiness check', async () => {
    const provider = new MockLabProvider();
    provider.availability = 'unavailable';
    const report = await checkTemplateReadiness('tpl-basic-web-app', provider);
    expect(report.readyToProvision).toBe(false);
    expect(report.providerAvailability).toBe('unavailable');
    expect(report.imageChecks.every((i) => i.presentLocally === null)).toBe(true);
  });

  it('detects CIDR overlap and validates IP containment accurately', () => {
    expect(cidrsOverlap('172.28.10.0/24', '172.28.10.128/25')).toBe(true);
    expect(cidrsOverlap('172.28.10.0/24', '172.28.11.0/24')).toBe(false);
    expect(isIpInCidr('172.28.10.15', '172.28.10.0/24')).toBe(true);
    expect(isIpInCidr('172.28.11.15', '172.28.10.0/24')).toBe(false);
  });

  it('enforces the 10-state environment transition matrix', () => {
    expect(canTransitionEnvironment('planned', 'provisioning')).toBe(true);
    expect(canTransitionEnvironment('provisioning', 'ready')).toBe(true);
    expect(canTransitionEnvironment('ready', 'stopping')).toBe(true);
    expect(canTransitionEnvironment('planned', 'ready')).toBe(false);
    expect(canTransitionEnvironment('cleanup-required', 'ready')).toBe(false);
  });

  it('enforces verifyContainerMultiSegmentAttachments fail-closed invariants', () => {
    const netA = {
      providerNetworkId: 'net_a',
      name: 'kyji-net-a',
      driver: 'bridge',
      internal: true,
      subnetCidr: '172.28.20.0/24',
      labels: {
        'kyji.cyberlab.managed': 'true',
        'kyji.cyberlab.app': 'kyji-cyberlab',
        'kyji.cyberlab.lab-id': 'lab-1',
        'kyji.cyberlab.resource-type': 'network',
      },
    };
    const netB = {
      ...netA,
      providerNetworkId: 'net_b',
      name: 'kyji-net-b',
      subnetCidr: '172.28.21.0/24',
    };
    const multiContainer = {
      providerResourceId: 'ctr-1',
      resourceType: 'container' as const,
      name: 'kyji-app',
      state: 'running',
      labels: {},
      networkMode: 'kyji-net-a',
      networkMetadataValid: true,
      attachedNetworks: [
        { networkName: 'kyji-net-a', networkId: 'net_a' },
        { networkName: 'kyji-net-b', networkId: 'net_b' },
      ],
    };

    // Denied without explicit multi-homing authorization
    expect(
      verifyContainerMultiSegmentAttachments(multiContainer, [netA, netB], 'lab-1', false).ok,
    ).toBe(false);
    // Allowed with explicit multi-homing authorization for 2 same-lab internal networks
    expect(
      verifyContainerMultiSegmentAttachments(multiContainer, [netA, netB], 'lab-1', true).ok,
    ).toBe(true);
    // Denied if any network is non-internal
    expect(
      verifyContainerMultiSegmentAttachments(
        multiContainer,
        [netA, { ...netB, internal: false }],
        'lab-1',
        true,
      ).ok,
    ).toBe(false);
    // Denied if container uses host network mode
    expect(
      verifyContainerMultiSegmentAttachments(
        { ...multiContainer, networkMode: 'host' },
        [netA, netB],
        'lab-1',
        true,
      ).ok,
    ).toBe(false);
    // Denied if network belongs to a foreign lab
    expect(
      verifyContainerMultiSegmentAttachments(
        multiContainer,
        [
          netA,
          { ...netB, labels: { ...netB.labels, 'kyji.cyberlab.lab-id': 'lab-other' } },
        ],
        'lab-1',
        true,
      ).ok,
    ).toBe(false);
    // Denied if container has an unexpected extra attachment
    expect(
      verifyContainerMultiSegmentAttachments(
        {
          ...multiContainer,
          attachedNetworks: [
            ...multiContainer.attachedNetworks,
            { networkName: 'bridge', networkId: 'br0' },
          ],
        },
        [netA, netB],
        'lab-1',
        true,
      ).ok,
    ).toBe(false);
  });
});
