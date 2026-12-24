import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { IdentityService } from '@electron/execution/identity.service';
import {
  isIpInCidr,
  isNonPublicIp,
  isPrivateLabHostname,
  isWildcardHostname,
  parseCidr,
  parseIpAddress,
  validateExplicitHostname,
} from '@electron/execution/network-matcher';
import { ScopePolicyService } from '@electron/execution/scope-policy.service';
import { DatabaseService } from '@electron/services/database.service';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Network matcher & default-deny ScopePolicyService', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function setup(nowFn?: () => Date) {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'scope.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
    });
    openDbs.push(database);
    await database.initialize();

    const audit = new SecurityAuditService(database);
    const identity = new IdentityService(database, audit);
    const scopePolicy = new ScopePolicyService(database, identity, audit, nowFn);
    return { database, audit, identity, scopePolicy };
  }

  it('parses IPv4/IPv6 strictly, normalizes IPv4-mapped IPv6, and blocks wildcards / broad CIDRs', () => {
    const privateV4 = parseIpAddress('10.10.20.5');
    const publicV4 = parseIpAddress('8.8.8.8');
    const mappedPublicV6 = parseIpAddress('::ffff:8.8.8.8');
    const mappedPrivateV6 = parseIpAddress('::ffff:192.168.10.5');

    expect(privateV4).not.toBeNull();
    expect(publicV4).not.toBeNull();
    expect(mappedPublicV6).not.toBeNull();
    expect(mappedPrivateV6).not.toBeNull();

    expect(isNonPublicIp(privateV4!)).toBe(true);
    expect(isNonPublicIp(publicV4!)).toBe(false);
    // IPv4-mapped public IPv6 MUST NOT bypass public-target denial.
    expect(isNonPublicIp(mappedPublicV6!)).toBe(false);
    expect(isNonPublicIp(mappedPrivateV6!)).toBe(true);

    expect(parseCidr('0.0.0.0/0')).toEqual({ ok: false, reason: 'wildcard' });
    expect(parseCidr('::/0')).toEqual({ ok: false, reason: 'wildcard' });
    expect(parseCidr('10.0.0.0/4')).toEqual({ ok: false, reason: 'wildcard' });
    expect(parseCidr('2001:db8::/16')).toEqual({ ok: false, reason: 'wildcard' });
    expect(parseCidr('*')).toEqual({ ok: false, reason: 'wildcard' });
    expect(parseCidr('999.1.1.1/24')).toEqual({ ok: false, reason: 'invalid' });
    expect(parseCidr('10.10.0.0/99')).toEqual({ ok: false, reason: 'invalid' });

    const validCidr = parseCidr('10.10.20.0/24');
    expect(validCidr.ok).toBe(true);
    if (validCidr.ok) {
      expect(isIpInCidr(privateV4!, validCidr.cidr)).toBe(true);
      expect(isIpInCidr(parseIpAddress('10.10.21.5')!, validCidr.cidr)).toBe(false);
    }

    expect(isWildcardHostname('*.lab.local')).toBe(true);
    expect(validateExplicitHostname('*.lab.local')).toBe(false);
    expect(validateExplicitHostname('web01.corp.lab')).toBe(true);
    expect(isPrivateLabHostname('web01.corp.lab')).toBe(true);
    expect(isPrivateLabHostname('example.com')).toBe(false);
  });

  it('denies unknown labs, unknown targets, cross-lab targets, empty scopes, and non-allowlisted operations', async () => {
    const { identity, scopePolicy } = await setup();

    // Unknown lab
    expect(
      scopePolicy.evaluate({ labId: 'missing-lab', targetId: 't1', operation: 'inspect' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_LAB_NOT_FOUND' });

    const labA = identity.registerLab({
      id: 'lab-a',
      name: 'Lab Alpha',
      providerId: 'mock',
      lifecycleState: 'running',
    });
    const labB = identity.registerLab({
      id: 'lab-b',
      name: 'Lab Beta',
      providerId: 'mock',
      lifecycleState: 'running',
    });

    const targetA = identity.registerTarget({
      id: 'tgt-a',
      labId: labA.id,
      name: 'App A',
      targetType: 'linux-host',
      lifecycleState: 'ready',
      ipAddress: '10.10.1.10',
      hostname: 'app-a.corp.lab',
      allowedPorts: [80, 443],
    });
    const targetB = identity.registerTarget({
      id: 'tgt-b',
      labId: labB.id,
      name: 'App B',
      targetType: 'linux-host',
      lifecycleState: 'ready',
      ipAddress: '10.10.2.10',
      hostname: 'app-b.corp.lab',
      allowedPorts: [22],
    });

    // Unknown target
    expect(
      scopePolicy.evaluate({ labId: labA.id, targetId: 'missing-target', operation: 'inspect' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_TARGET_NOT_FOUND' });

    // Target belonging to another lab
    expect(
      scopePolicy.evaluate({ labId: labA.id, targetId: targetB.id, operation: 'inspect' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_TARGET_LAB_MISMATCH' });

    // Empty / missing scope
    expect(
      scopePolicy.evaluate({ labId: labA.id, targetId: targetA.id, operation: 'inspect' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_EMPTY_SCOPE' });

    // Wildcard / overly broad / invalid scope rejected at registration
    expect(() =>
      scopePolicy.setLabScope({
        labId: labA.id,
        allowedTargetIds: ['*'],
        allowedOperations: ['inspect'],
        allowedCidrs: ['10.10.1.0/24'],
      }),
    ).toThrow(/wildcard/i);

    expect(() =>
      scopePolicy.setLabScope({
        labId: labA.id,
        allowedTargetIds: [targetA.id],
        allowedOperations: ['inspect'],
        allowedCidrs: ['0.0.0.0/0'],
      }),
    ).toThrow(/wildcard|broad/i);

    expect(() =>
      scopePolicy.setLabScope({
        labId: labA.id,
        allowedTargetIds: [targetA.id],
        allowedOperations: ['inspect'],
        allowedCidrs: ['not-a-cidr'],
      }),
    ).toThrow(/malformed/i);

    // Valid strict scope
    scopePolicy.setLabScope({
      labId: labA.id,
      allowedTargetIds: [targetA.id],
      allowedOperations: ['inspect'],
      allowedCidrs: ['10.10.1.0/24'],
      allowedHostnames: ['app-a.corp.lab'],
      allowedPorts: [80, 443],
    });

    // Operation outside allowlist
    expect(
      scopePolicy.evaluate({ labId: labA.id, targetId: targetA.id, operation: 'web-assessment' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_OPERATION_NOT_ALLOWLISTED' });

    // Port outside allowlist
    expect(
      scopePolicy.evaluate({
        labId: labA.id,
        targetId: targetA.id,
        operation: 'inspect',
        requestedPort: 22,
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_PORT_OUT_OF_SCOPE' });

    // Public host override denied by default
    expect(
      scopePolicy.evaluate({
        labId: labA.id,
        targetId: targetA.id,
        operation: 'inspect',
        requestedHost: 'public.example.com',
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_PUBLIC_TARGET_PROHIBITED' });

    // Allowlisted scoped request passes
    const refreshedLabA = identity.getLab(labA.id)!;
    const refreshedTargetA = identity.getTarget(targetA.id)!;
    expect(
      scopePolicy.evaluate({
        labId: labA.id,
        targetId: targetA.id,
        operation: 'inspect',
        requestedPort: 443,
        expectedTopologyRevision: refreshedLabA.topologyRevision,
        expectedTargetIdentityRevision: refreshedTargetA.identityRevision,
      }),
    ).toMatchObject({ allowed: true, reasonCode: 'ALLOW_SCOPED' });

    // Stale topology revision denied
    expect(
      scopePolicy.evaluate({
        labId: labA.id,
        targetId: targetA.id,
        operation: 'inspect',
        expectedTopologyRevision: Math.max(1, refreshedLabA.topologyRevision - 1),
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_STALE_TOPOLOGY_REVISION' });
  });

  it('denies public target IPs by default, expired scopes, and revoked scopes', async () => {
    let now = new Date('2026-06-01T12:00:00.000Z');
    const { identity, scopePolicy } = await setup(() => now);

    const lab = identity.registerLab({
      id: 'lab-pub',
      name: 'Public Test Lab',
      providerId: 'mock',
      lifecycleState: 'running',
    });
    const publicTarget = identity.registerTarget({
      id: 'tgt-pub',
      labId: lab.id,
      name: 'Public IP Target',
      targetType: 'network-service',
      lifecycleState: 'ready',
      ipAddress: '1.1.1.1',
    });

    scopePolicy.setLabScope({
      labId: lab.id,
      allowedTargetIds: [publicTarget.id],
      allowedOperations: ['inspect'],
      allowedCidrs: ['1.1.1.0/24'],
      allowPublicTargets: false,
      expiresAt: '2026-06-01T12:05:00.000Z',
    });

    expect(
      scopePolicy.evaluate({ labId: lab.id, targetId: publicTarget.id, operation: 'inspect' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_PUBLIC_TARGET_PROHIBITED' });

    // Advance clock past expiry
    now = new Date('2026-06-01T12:10:00.000Z');
    expect(
      scopePolicy.evaluate({ labId: lab.id, targetId: publicTarget.id, operation: 'inspect' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_POLICY_EXPIRED' });

    // Revoke scope
    now = new Date('2026-06-01T12:01:00.000Z');
    scopePolicy.revokeLabScope(lab.id, 'User revoked lab scope.');
    expect(
      scopePolicy.evaluate({ labId: lab.id, targetId: publicTarget.id, operation: 'inspect' }),
    ).toMatchObject({ allowed: false, reasonCode: 'DENY_POLICY_REVOKED' });
  });
});
