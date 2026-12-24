import { describe, expect, it } from 'vitest';
import {
  DEFAULT_CONTAINER_HARDENING,
  canTransitionLab,
} from '@shared/contracts/range';
import {
  RangePolicyError,
  assertIsolationCapabilitiesEnforceable,
  buildOwnershipLabels,
  sanitizeDockerResourceName,
  verifyOwnershipLabels,
} from '@electron/range/policy';
import { FULL_ENFORCED_CAPABILITIES } from '../fixtures/mock-lab-provider';

describe('Range lifecycle state machine & ownership rules (unit)', () => {
  it('enforces valid and invalid lab lifecycle state transitions', () => {
    expect(canTransitionLab('draft', 'provisioning')).toBe(true);
    expect(canTransitionLab('draft', 'running')).toBe(false);
    expect(canTransitionLab('provisioning', 'ready')).toBe(true);
    expect(canTransitionLab('ready', 'running')).toBe(true);
    expect(canTransitionLab('running', 'stopping')).toBe(true);
    expect(canTransitionLab('stopping', 'stopped')).toBe(true);
    expect(canTransitionLab('stopped', 'destroyed')).toBe(true);
    expect(canTransitionLab('destroyed', 'running')).toBe(false);
    expect(canTransitionLab('destroyed', 'provisioning')).toBe(false);
  });

  it('builds and strictly verifies KYJI ownership labels while protecting unrelated resources', () => {
    const labels = buildOwnershipLabels({
      labId: 'lab_abc123',
      targetId: 'tgt_xyz789',
      resourceType: 'container',
      configRevision: 2,
      createdAt: '2026-01-01T00:00:00.000Z',
    });

    expect(verifyOwnershipLabels(labels)).toBe(true);
    expect(
      verifyOwnershipLabels(labels, {
        labId: 'lab_abc123',
        targetId: 'tgt_xyz789',
        resourceType: 'container',
      }),
    ).toBe(true);

    // Mismatched lab/target/type must fail verification
    expect(verifyOwnershipLabels(labels, { labId: 'lab_other' })).toBe(false);
    expect(verifyOwnershipLabels(labels, { targetId: 'tgt_other' })).toBe(false);
    expect(verifyOwnershipLabels(labels, { resourceType: 'network' })).toBe(false);

    // Unrelated user Docker container (empty or foreign labels)
    expect(verifyOwnershipLabels({})).toBe(false);
    expect(verifyOwnershipLabels({ 'com.example.app': 'postgres' })).toBe(false);
    expect(verifyOwnershipLabels({ 'kyji.cyberlab.managed': 'true' })).toBe(false);
  });

  it('fails closed when required isolation or resource enforcement capabilities are missing', () => {
    expect(() =>
      assertIsolationCapabilitiesEnforceable(FULL_ENFORCED_CAPABILITIES, DEFAULT_CONTAINER_HARDENING),
    ).not.toThrow();

    expect(() =>
      assertIsolationCapabilitiesEnforceable(
        { ...FULL_ENFORCED_CAPABILITIES, internalIsolatedNetworks: 'unsupported' },
        DEFAULT_CONTAINER_HARDENING,
      ),
    ).toThrow(RangePolicyError);

    expect(() =>
      assertIsolationCapabilitiesEnforceable(
        { ...FULL_ENFORCED_CAPABILITIES, memoryLimits: 'unsupported' },
        DEFAULT_CONTAINER_HARDENING,
      ),
    ).toThrow(RangePolicyError);

    expect(() =>
      assertIsolationCapabilitiesEnforceable(
        { ...FULL_ENFORCED_CAPABILITIES, readOnlyRootFs: 'unsupported' },
        { ...DEFAULT_CONTAINER_HARDENING, readOnlyRootFs: true },
      ),
    ).toThrow(RangePolicyError);
  });

  it('sanitizes Docker resource names deterministically with kyji prefix', () => {
    const name = sanitizeDockerResourceName('tgt', 'TGT:Bad Name/123!');
    expect(name).toMatch(/^kyji-tgt-[a-z0-9_-]+$/);
    expect(name).not.toMatch(/[:/!\s]/);
  });
});
