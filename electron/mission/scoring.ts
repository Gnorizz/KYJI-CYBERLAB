import type {
  MissionDefinition,
  ObjectiveScoreContribution,
  ObjectiveState,
  ScoreBreakdown,
} from '@shared/contracts/mission';

/**
 * Pure deterministic scoring engine.
 * Same mission definition + objective states + revealed hints + verified evidence
 * always produce the exact same ScoreBreakdown.
 */
export function calculateMissionScore(input: {
  definition: MissionDefinition;
  objectiveStates: ReadonlyMap<string, ObjectiveState>;
  revealedHintPenalties: readonly number[];
  hasAllVerifiedEvidence: boolean;
  otherAdjustments?: number;
  calculatedAt?: string;
}): ScoreBreakdown {
  const { definition, objectiveStates, revealedHintPenalties, hasAllVerifiedEvidence } = input;
  const rules = definition.scoringRules;

  let pointsEarned = 0;
  const objectiveContributions: ObjectiveScoreContribution[] = [];

  for (const obj of definition.objectives) {
    const state = objectiveStates.get(obj.id) ?? 'locked';
    const earned = state === 'completed' ? obj.points : 0;
    pointsEarned += earned;
    objectiveContributions.push({
      objectiveId: obj.id,
      title: obj.title,
      kind: obj.kind,
      state,
      pointsEarned: earned,
      pointsAvailable: obj.points,
    });
  }

  const rawHintPenalty = revealedHintPenalties.reduce(
    (sum, p) => sum + (Number.isFinite(p) && p > 0 ? Math.floor(p) : 0),
    0,
  );
  const hintDeductions = Math.min(rawHintPenalty, rules.hintPenaltyCap);

  const evidenceBonus =
    hasAllVerifiedEvidence && pointsEarned > 0 ? rules.evidenceQualityBonus : 0;

  const otherAdjustments =
    input.otherAdjustments !== undefined && Number.isFinite(input.otherAdjustments)
      ? Math.trunc(input.otherAdjustments)
      : 0;

  const unboundedFinal = pointsEarned + evidenceBonus - hintDeductions + otherAdjustments;
  const finalScore = Math.max(rules.minScoreFloor, Math.min(rules.maxScore, unboundedFinal));

  return {
    pointsEarned,
    pointsAvailable: rules.maxScore,
    hintDeductions,
    evidenceBonus,
    otherAdjustments,
    finalScore,
    passingScore: rules.passingScore,
    passed: finalScore >= rules.passingScore,
    objectiveContributions,
    calculatedAt: input.calculatedAt ?? new Date().toISOString(),
  };
}
