import {
  canTransitionMission,
  canTransitionObjective,
  type MissionDefinition,
  type MissionInstanceState,
  type ObjectiveState,
} from '@shared/contracts/mission';

export class IllegalMissionTransitionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IllegalMissionTransitionError';
  }
}

export function assertMissionTransition(
  from: MissionInstanceState,
  to: MissionInstanceState,
): void {
  if (from === to) return;
  if (!canTransitionMission(from, to)) {
    throw new IllegalMissionTransitionError(
      `Illegal mission transition "${from}" -> "${to}".`,
    );
  }
}

export function assertObjectiveTransition(
  from: ObjectiveState,
  to: ObjectiveState,
): void {
  if (from === to) return;
  if (!canTransitionObjective(from, to)) {
    throw new IllegalMissionTransitionError(
      `Illegal objective transition "${from}" -> "${to}".`,
    );
  }
}

/**
 * Returns the IDs of locked objectives whose dependencies are now satisfied
 * (completed or explicitly skipped).
 */
export function computeNewlyUnlockedObjectives(
  definition: MissionDefinition,
  currentStates: ReadonlyMap<string, ObjectiveState>,
): string[] {
  const unlocked: string[] = [];

  for (const obj of definition.objectives) {
    const state = currentStates.get(obj.id) ?? 'locked';
    if (state !== 'locked') continue;

    const depsMet = obj.dependsOn.every((depId) => {
      const depState = currentStates.get(depId);
      return depState === 'completed' || depState === 'skipped';
    });

    if (depsMet) {
      unlocked.push(obj.id);
    }
  }

  return unlocked;
}

/**
 * Checks whether mission completion criteria are met purely from persisted,
 * main-process-validated objective states.
 */
export function checkMissionCompletionCriteria(
  definition: MissionDefinition,
  currentStates: ReadonlyMap<string, ObjectiveState>,
  finalScore: number,
  labVerified: boolean,
): { complete: boolean; failedPrimary: boolean } {
  let primaryTotal = 0;
  let primaryCompleted = 0;
  let primaryFailed = 0;
  let secondaryCompleted = 0;

  for (const obj of definition.objectives) {
    const state = currentStates.get(obj.id) ?? 'locked';
    if (obj.kind === 'primary') {
      primaryTotal += 1;
      if (state === 'completed') primaryCompleted += 1;
      if (state === 'failed') primaryFailed += 1;
    } else if (obj.kind === 'secondary' && state === 'completed') {
      secondaryCompleted += 1;
    }
  }

  const criteria = definition.completionCriteria;
  if (criteria.requireAllPrimaryObjectives && primaryFailed > 0) {
    return { complete: false, failedPrimary: true };
  }
  if (criteria.requireAllPrimaryObjectives && primaryCompleted < primaryTotal) {
    return { complete: false, failedPrimary: false };
  }
  if (secondaryCompleted < criteria.minSecondaryObjectives) {
    return { complete: false, failedPrimary: false };
  }
  if (criteria.requirePassingScore && finalScore < definition.scoringRules.passingScore) {
    return { complete: false, failedPrimary: false };
  }
  if (criteria.requireVerifiedLabState && !labVerified) {
    return { complete: false, failedPrimary: false };
  }

  return { complete: true, failedPrimary: false };
}
