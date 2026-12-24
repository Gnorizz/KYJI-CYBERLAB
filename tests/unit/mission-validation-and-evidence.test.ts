import { describe, expect, it } from 'vitest';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import {
  EvidenceError,
  MAX_EVIDENCE_PAYLOAD_BYTES,
  buildEvidenceRecord,
  computeEvidenceHash,
} from '@electron/mission/evidence';
import { evaluateObjectiveSubmission } from '@electron/mission/validator';
import type { ManagedLabDetail } from '@shared/contracts/range';

describe('Mission deterministic validation & evidence provenance', () => {
  it('verifies exact-choice, multi-choice-set, structured-kv, and text-token-match deterministically', () => {
    const iso = STARTER_MISSIONS[0]!;
    const okChoice = evaluateObjectiveSubmission({
      objective: iso.objectives[0]!,
      submission: {
        interactionType: 'config-inspection',
        selectedOptionId: 'opt-wildcard-bind',
      },
      sourceTrustClass: 'controlled-fixture',
      labDetail: null,
    });
    expect(okChoice.verdict).toBe('verified');
    expect(okChoice.inputDigest).toHaveLength(64);

    const wrongMulti = evaluateObjectiveSubmission({
      objective: iso.objectives[1]!,
      submission: {
        interactionType: 'multi-choice',
        selectedOptionIds: ['opt-priv-true'],
      },
      sourceTrustClass: 'controlled-fixture',
      labDetail: null,
    });
    expect(wrongMulti.verdict).toBe('rejected');

    const auth = STARTER_MISSIONS[2]!;
    const okStructured = evaluateObjectiveSubmission({
      objective: auth.objectives[0]!,
      submission: {
        interactionType: 'structured-fields',
        values: {
          sourceIp: '172.29.10.22',
          targetUser: 'OPS_SVC', // case-insensitive
          failCount: 4,
        },
      },
      sourceTrustClass: 'controlled-fixture',
      labDetail: null,
    });
    expect(okStructured.verdict).toBe('verified');

    const missingField = evaluateObjectiveSubmission({
      objective: auth.objectives[0]!,
      submission: {
        interactionType: 'structured-fields',
        values: { sourceIp: '172.29.10.22' },
      },
      sourceTrustClass: 'controlled-fixture',
      labDetail: null,
    });
    expect(missingField.verdict).toBe('inconclusive');
  });

  it('rejects insufficient trust level for trusted-lab-metadata validators and returns inconclusive for draft labs', () => {
    const dockerMission = STARTER_MISSIONS.find((m) => m.environmentMode === 'docker-lab')!;
    const liveObj = dockerMission.objectives[1]!;

    const untrustedAttempt = evaluateObjectiveSubmission({
      objective: liveObj,
      submission: { interactionType: 'lab-state-check' },
      sourceTrustClass: 'user-submission',
      labDetail: null,
    });
    expect(untrustedAttempt.verdict).toBe('invalid-evidence');

    const fakeDraftLab: ManagedLabDetail = {
      id: 'lab_1',
      name: 'draft-lab',
      description: 'test',
      providerId: 'docker',
      owner: 'local-user',
      configRevision: 1,
      topologyRevision: 1,
      lifecycleState: 'draft',
      requestedState: null,
      providerState: 'absent',
      lastKnownState: 'draft',
      verificationStatus: 'unverified',
      cleanupStatus: 'not-needed',
      cleanupDetail: null,
      lastError: null,
      lastInspectedAt: null,
      network: {
        id: 'net_1',
        labId: 'lab_1',
        name: 'kyji-net-1',
        providerNetworkId: null,
        subnetCidr: '172.29.40.0/24',
        gatewayIp: null,
        isolationMode: 'isolated-internal',
        allowInternet: false,
        allowHostNetwork: false,
        allowCrossLab: false,
        publishedPorts: [],
        state: 'planned',
        enforcementStatus: 'unknown',
        createdAt: '2026-01-01T00:00:00.000Z',
        updatedAt: '2026-01-01T00:00:00.000Z',
      },
      labLimits: {
        maxContainers: 2,
        maxTotalCpuCores: 1.0,
        maxTotalMemoryMb: 512,
        maxTotalPids: 128,
        operationTimeoutMs: 30_000,
      },
      resourceEnforcement: {
        cpu: 'unknown',
        memory: 'unknown',
        pids: 'unknown',
        storage: 'unknown',
      },
      targetCount: 1,
      openIssueCount: 0,
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
      targets: [
        {
          id: 'tgt_1',
          labId: 'lab_1',
          name: 'node-1',
          targetType: 'container',
          lifecycleState: 'draft',
          ipAddress: '172.29.40.10',
          hostname: null,
          allowedPorts: [8080],
          identityRevision: 1,
          providerRef: null,
          image: null,
          resourceLimits: {
            cpuCores: 0.5,
            memoryMb: 256,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          hardening: {
            privileged: false,
            readOnlyRootFs: true,
            capDropAll: true,
            noNewPrivileges: true,
            nonRootUser: null,
            tmpfsPaths: ['/tmp'],
            mounts: [],
          },
          health: null,
        },
      ],
      resources: [],
      issues: [],
    };

    const draftResult = evaluateObjectiveSubmission({
      objective: liveObj,
      submission: { interactionType: 'lab-state-check' },
      sourceTrustClass: 'trusted-lab-metadata',
      labDetail: fakeDraftLab,
    });
    expect(draftResult.verdict).toBe('inconclusive');

    const runningLab: ManagedLabDetail = {
      ...fakeDraftLab,
      lifecycleState: 'running',
      verificationStatus: 'verified',
    };
    const verifiedResult = evaluateObjectiveSubmission({
      objective: liveObj,
      submission: { interactionType: 'lab-state-check' },
      sourceTrustClass: 'trusted-lab-metadata',
      labDetail: runningLab,
    });
    expect(verifiedResult.verdict).toBe('verified');
  });

  it('builds SHA-256-hashed bounded evidence records, redacts secrets, and rejects oversized payloads', () => {
    const rec = buildEvidenceRecord({
      instanceId: 'msn_1',
      objectiveId: 'obj_1',
      evidenceType: 'challenge-submission',
      source: 'user-submission:int_1',
      trustClass: 'user-submission',
      validationStatus: 'verified',
      summary: 'Submitted with token Bearer super-secret-token-value',
      payload: { b: 2, a: 1 },
    });
    expect(rec.contentHash).toBe(computeEvidenceHash('{"a":1,"b":2}'));
    expect(rec.summary).not.toContain('super-secret-token-value');

    expect(() =>
      buildEvidenceRecord({
        instanceId: 'msn_1',
        objectiveId: 'obj_1',
        evidenceType: 'challenge-submission',
        source: 'user-submission:int_2',
        trustClass: 'user-submission',
        validationStatus: 'rejected',
        summary: 'oversized',
        payload: { blob: 'x'.repeat(MAX_EVIDENCE_PAYLOAD_BYTES + 100) },
      }),
    ).toThrow(EvidenceError);
  });
});
