import { describe, expect, it } from 'vitest';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import {
  MissionDefinitionError,
  computeMissionContentHash,
  validateMissionCatalogue,
  validateMissionDefinition,
} from '@electron/mission/definition-validator';
import {
  IllegalMissionTransitionError,
  assertMissionTransition,
  assertObjectiveTransition,
  computeNewlyUnlockedObjectives,
} from '@electron/mission/lifecycle';
import { calculateMissionScore } from '@electron/mission/scoring';
import type { ObjectiveState } from '@shared/contracts/mission';

describe('Mission definitions, DAG validation, lifecycle & scoring', () => {
  it('validates all 34 bundled starter missions including SHA-256 content hashes', () => {
    const validated = validateMissionCatalogue(STARTER_MISSIONS);
    expect(validated).toHaveLength(34);
    expect(validated.filter((m) => m.environmentMode === 'fixture-only')).toHaveLength(25);
    expect(validated.filter((m) => m.environmentMode === 'docker-lab')).toHaveLength(9);
  });

  it('rejects circular objective dependencies and tampered content hashes', () => {
    const base = STARTER_MISSIONS[0]!;
    const { contentSha256: _orig, ...body } = base;

    // Tampered hash must fail.
    expect(() =>
      validateMissionDefinition({ ...body, contentSha256: 'a'.repeat(64) }),
    ).toThrow(MissionDefinitionError);

    // Circular dependency must fail even with recomputed hash.
    const cyclicBody = {
      ...body,
      objectives: body.objectives.map((o, idx) =>
        idx === 0
          ? { ...o, dependsOn: [body.objectives[1]!.id] }
          : idx === 1
            ? { ...o, dependsOn: [body.objectives[0]!.id] }
            : o,
      ),
    };
    expect(() =>
      validateMissionDefinition({
        ...cyclicBody,
        contentSha256: computeMissionContentHash(cyclicBody),
      }),
    ).toThrow(/Circular objective dependency/i);
  });

  it('rejects executable script/shell patterns inside mission data definitions', () => {
    const base = STARTER_MISSIONS[0]!;
    const { contentSha256: _orig, ...body } = base;
    const poisonedBody = {
      ...body,
      scenarioNarrative: `${body.scenarioNarrative} <script>alert(1)</script>`,
    };
    expect(() =>
      validateMissionDefinition({
        ...poisonedBody,
        contentSha256: computeMissionContentHash(poisonedBody),
      }),
    ).toThrow(/prohibited executable\/script pattern/i);
  });

  it('rejects scoring sum mismatch and primary objectives marked skippable', () => {
    const base = STARTER_MISSIONS[0]!;
    const { contentSha256: _orig, ...body } = base;

    const badScoreBody = {
      ...body,
      scoringRules: { ...body.scoringRules, maxScore: 999 },
    };
    expect(() =>
      validateMissionDefinition({
        ...badScoreBody,
        contentSha256: computeMissionContentHash(badScoreBody),
      }),
    ).toThrow(/Scoring mismatch/i);

    const skippablePrimaryBody = {
      ...body,
      objectives: body.objectives.map((o, idx) => (idx === 0 ? { ...o, allowSkip: true } : o)),
    };
    expect(() =>
      validateMissionDefinition({
        ...skippablePrimaryBody,
        contentSha256: computeMissionContentHash(skippablePrimaryBody),
      }),
    ).toThrow(/must not allow skipping/i);
  });

  it('rejects unsafe requiredLab specifications (public subnet or :latest image)', () => {
    const dockerMission = STARTER_MISSIONS.find((m) => m.environmentMode === 'docker-lab')!;
    const { contentSha256: _orig, ...body } = dockerMission;
    const unsafeBody = {
      ...body,
      requiredLab: {
        ...body.requiredLab!,
        subnetCidr: '8.8.8.0/24',
      },
    };
    expect(() =>
      validateMissionDefinition({
        ...unsafeBody,
        contentSha256: computeMissionContentHash(unsafeBody),
      }),
    ).toThrow(/unsafe requiredLab/i);
  });

  it('enforces explicit mission and objective state transitions and DAG unlocking', () => {
    expect(() => assertMissionTransition('not-started', 'ready')).not.toThrow();
    expect(() => assertMissionTransition('completed', 'running')).toThrow(
      IllegalMissionTransitionError,
    );
    expect(() => assertObjectiveTransition('locked', 'completed')).toThrow(
      IllegalMissionTransitionError,
    );

    const def = STARTER_MISSIONS[0]!;
    const states = new Map<string, ObjectiveState>([
      ['obj-isolation-violation', 'completed'],
      ['obj-hardening-flags', 'locked'],
      ['obj-compliant-subnet', 'locked'],
    ]);
    expect(computeNewlyUnlockedObjectives(def, states)).toEqual([
      'obj-hardening-flags',
      'obj-compliant-subnet',
    ]);
  });

  it('computes deterministic scores with hint penalty cap, evidence bonus, and floor/ceiling bounds', () => {
    const def = STARTER_MISSIONS[0]!;
    const states = new Map<string, ObjectiveState>([
      ['obj-isolation-violation', 'completed'],
      ['obj-hardening-flags', 'completed'],
      ['obj-compliant-subnet', 'completed'],
    ]);

    const first = calculateMissionScore({
      definition: def,
      objectiveStates: states,
      revealedHintPenalties: [5, 5, 50], // capped at hintPenaltyCap = 20
      hasAllVerifiedEvidence: true,
      calculatedAt: '2026-01-01T00:00:00.000Z',
    });
    const second = calculateMissionScore({
      definition: def,
      objectiveStates: states,
      revealedHintPenalties: [5, 5, 50],
      hasAllVerifiedEvidence: true,
      calculatedAt: '2026-01-01T00:00:00.000Z',
    });

    expect(first).toEqual(second);
    expect(first.pointsEarned).toBe(90);
    expect(first.evidenceBonus).toBe(10);
    expect(first.hintDeductions).toBe(20);
    expect(first.finalScore).toBe(80);
    expect(first.passed).toBe(true);
  });
});
