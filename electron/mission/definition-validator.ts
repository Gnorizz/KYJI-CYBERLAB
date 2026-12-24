import { createHash } from 'node:crypto';
import {
  MissionDefinitionSchema,
  type MissionDefinition,
} from '@shared/contracts/mission';
import {
  validateImageReference,
  validateLabNetworkPolicy,
} from '../range/policy';

export class MissionDefinitionError extends Error {
  readonly missionId?: string;

  constructor(message: string, missionId?: string) {
    super(message);
    this.name = 'MissionDefinitionError';
    this.missionId = missionId;
  }
}

const EXECUTABLE_CONTENT_PATTERNS: readonly RegExp[] = [
  /<script\b/i,
  /\bjavascript\s*:/i,
  /\beval\s*\(/i,
  /\bnew\s+Function\s*\(/i,
  /\brequire\s*\(\s*['"]child_process['"]\s*\)/i,
  /\bimport\s+.*from\s+['"]node:child_process['"]/i,
  /\bpowershell(\.exe)?\s+-(enc|encodedcommand|command)\b/i,
  /\bcmd(\.exe)?\s+\/c\b/i,
];

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      sorted[key] = canonicalizeValue(record[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic SHA-256 integrity hash over a mission definition
 * excluding the `contentSha256` field itself.
 */
export function computeMissionContentHash(
  definition: Omit<MissionDefinition, 'contentSha256'>,
): string {
  const canonicalJson = JSON.stringify(canonicalizeValue(definition));
  return createHash('sha256').update(canonicalJson, 'utf8').digest('hex');
}

function scanForExecutableContent(value: unknown, pathLabel: string, missionId?: string): void {
  if (typeof value === 'string') {
    for (const pattern of EXECUTABLE_CONTENT_PATTERNS) {
      if (pattern.test(value)) {
        throw new MissionDefinitionError(
          `Mission content at "${pathLabel}" contains prohibited executable/script pattern.`,
          missionId,
        );
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanForExecutableContent(value[i], `${pathLabel}[${i}]`, missionId);
    }
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      scanForExecutableContent(v, `${pathLabel}.${k}`, missionId);
    }
  }
}

/**
 * Detects circular dependencies in mission objectives using DFS coloring.
 */
function assertNoObjectiveCycles(definition: MissionDefinition): void {
  const objectiveIds = new Set(definition.objectives.map((o) => o.id));
  const adjacency = new Map<string, string[]>();

  for (const obj of definition.objectives) {
    for (const dep of obj.dependsOn) {
      if (dep === obj.id) {
        throw new MissionDefinitionError(
          `Objective "${obj.id}" cannot depend on itself.`,
          definition.id,
        );
      }
      if (!objectiveIds.has(dep)) {
        throw new MissionDefinitionError(
          `Objective "${obj.id}" references unknown dependency "${dep}".`,
          definition.id,
        );
      }
    }
    adjacency.set(obj.id, obj.dependsOn);
  }

  // 0 = unvisited, 1 = visiting, 2 = visited
  const state = new Map<string, number>();

  const visit = (id: string): void => {
    const current = state.get(id) ?? 0;
    if (current === 1) {
      throw new MissionDefinitionError(
        `Circular objective dependency detected involving "${id}".`,
        definition.id,
      );
    }
    if (current === 2) return;
    state.set(id, 1);
    for (const dep of adjacency.get(id) ?? []) {
      visit(dep);
    }
    state.set(id, 2);
  };

  for (const obj of definition.objectives) {
    visit(obj.id);
  }
}

/**
 * Validates a single mission definition strictly (schema, semantic integrity,
 * objective DAG, scoring invariants, lab isolation rules, hint/evidence refs,
 * executable-content rejection, and SHA-256 content hash).
 */
export function validateMissionDefinition(
  rawDefinition: unknown,
  options?: { verifyContentHash?: boolean },
): MissionDefinition {
  const parsed = MissionDefinitionSchema.safeParse(rawDefinition);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const detail = first
      ? `${first.path.join('.') || 'root'}: ${first.message}`
      : 'Schema validation failed.';
    throw new MissionDefinitionError(`Invalid mission definition (${detail}).`);
  }

  const def = parsed.data;

  // Reject executable code or shell directives inside mission data.
  scanForExecutableContent(def, 'mission', def.id);

  // Content integrity hash verification.
  if (options?.verifyContentHash !== false) {
    const { contentSha256, ...body } = def;
    const expectedHash = computeMissionContentHash(body);
    if (contentSha256 !== expectedHash) {
      throw new MissionDefinitionError(
        `Mission "${def.id}" content SHA-256 mismatch (expected ${expectedHash.slice(0, 12)}..., got ${contentSha256.slice(0, 12)}...).`,
        def.id,
      );
    }
  }

  // Unique objective IDs & order check.
  const objectiveIds = new Set<string>();
  const evidenceIds = new Set<string>();
  let totalObjectivePoints = 0;
  let primaryCount = 0;
  let secondaryCount = 0;

  for (const obj of def.objectives) {
    if (objectiveIds.has(obj.id)) {
      throw new MissionDefinitionError(`Duplicate objective ID "${obj.id}".`, def.id);
    }
    objectiveIds.add(obj.id);
    totalObjectivePoints += obj.points;
    if (obj.kind === 'primary') primaryCount += 1;
    if (obj.kind === 'secondary') secondaryCount += 1;

    if (obj.kind === 'primary' && obj.allowSkip) {
      throw new MissionDefinitionError(
        `Primary objective "${obj.id}" must not allow skipping.`,
        def.id,
      );
    }

    if (
      obj.validation.failureBehaviour === 'fail-after-max-attempts' &&
      (!obj.validation.maxAttempts || obj.validation.maxAttempts < 1)
    ) {
      throw new MissionDefinitionError(
        `Objective "${obj.id}" uses fail-after-max-attempts without maxAttempts.`,
        def.id,
      );
    }

    for (const ev of obj.evidenceRequirements) {
      if (evidenceIds.has(ev.id)) {
        throw new MissionDefinitionError(`Duplicate evidence requirement ID "${ev.id}".`, def.id);
      }
      evidenceIds.add(ev.id);
    }

    // Ensure choice/multi-choice validation references real interaction options.
    if (obj.interaction.options && obj.interaction.options.length > 0) {
      const optionIds = new Set<string>();
      for (const opt of obj.interaction.options) {
        if (optionIds.has(opt.id)) {
          throw new MissionDefinitionError(
            `Duplicate option ID "${opt.id}" in objective "${obj.id}".`,
            def.id,
          );
        }
        optionIds.add(opt.id);
      }

      for (const cond of obj.validation.conditions) {
        if (cond.kind === 'exact-choice' && !optionIds.has(cond.expectedOptionId)) {
          throw new MissionDefinitionError(
            `Objective "${obj.id}" validation references unknown option "${cond.expectedOptionId}".`,
            def.id,
          );
        }
        if (cond.kind === 'multi-choice-set') {
          for (const expectedId of cond.expectedOptionIds) {
            if (!optionIds.has(expectedId)) {
              throw new MissionDefinitionError(
                `Objective "${obj.id}" multi-choice validation references unknown option "${expectedId}".`,
                def.id,
              );
            }
          }
        }
      }
    }
  }

  assertNoObjectiveCycles(def);

  if (primaryCount === 0) {
    throw new MissionDefinitionError('Mission must define at least one primary objective.', def.id);
  }
  if (def.completionCriteria.minSecondaryObjectives > secondaryCount) {
    throw new MissionDefinitionError(
      'completionCriteria.minSecondaryObjectives exceeds available secondary objectives.',
      def.id,
    );
  }

  // Hint references and uniqueness.
  const hintIds = new Set<string>();
  for (const hint of def.hints) {
    if (hintIds.has(hint.id)) {
      throw new MissionDefinitionError(`Duplicate hint ID "${hint.id}".`, def.id);
    }
    hintIds.add(hint.id);
    if (!objectiveIds.has(hint.objectiveId)) {
      throw new MissionDefinitionError(
        `Hint "${hint.id}" references unknown objective "${hint.objectiveId}".`,
        def.id,
      );
    }
  }

  // Scoring rules consistency.
  const { maxScore, passingScore, minScoreFloor, evidenceQualityBonus } = def.scoringRules;
  if (passingScore > maxScore) {
    throw new MissionDefinitionError('passingScore cannot exceed maxScore.', def.id);
  }
  if (minScoreFloor > maxScore) {
    throw new MissionDefinitionError('minScoreFloor cannot exceed maxScore.', def.id);
  }
  if (totalObjectivePoints + evidenceQualityBonus !== maxScore) {
    throw new MissionDefinitionError(
      `Scoring mismatch: sum of objective points (${totalObjectivePoints}) + evidenceQualityBonus (${evidenceQualityBonus}) must equal maxScore (${maxScore}).`,
      def.id,
    );
  }

  // Environment / required lab policy validation.
  if (def.environmentMode === 'docker-lab' && !def.requiredLab) {
    throw new MissionDefinitionError(
      'docker-lab mission must specify a requiredLab configuration.',
      def.id,
    );
  }
  if (def.environmentMode === 'fixture-only' && def.requiredLab !== null) {
    throw new MissionDefinitionError(
      'fixture-only mission must not define a requiredLab configuration.',
      def.id,
    );
  }
  if (def.requiredLab) {
    try {
      validateLabNetworkPolicy({
        subnetCidr: def.requiredLab.subnetCidr,
        allowInternet: def.requiredLab.allowInternet,
        hostNetwork: def.requiredLab.hostNetwork,
        publishedPorts: def.requiredLab.publishedPorts,
        targetIps: def.requiredLab.targets.map((t) => t.ipAddress),
      });
      for (const target of def.requiredLab.targets) {
        validateImageReference(target.imageReference);
      }
    } catch (err) {
      throw new MissionDefinitionError(
        `Unsupported or unsafe requiredLab configuration: ${err instanceof Error ? err.message : 'validation failed'}`,
        def.id,
      );
    }
  }

  return def;
}

/**
 * Validates an entire mission catalogue for duplicate IDs and valid prerequisite references.
 */
export function validateMissionCatalogue(
  definitions: readonly MissionDefinition[],
): MissionDefinition[] {
  const seen = new Set<string>();
  const validated: MissionDefinition[] = [];

  for (const def of definitions) {
    const valid = validateMissionDefinition(def, { verifyContentHash: true });
    if (seen.has(valid.id)) {
      throw new MissionDefinitionError(`Duplicate mission ID "${valid.id}" in catalogue.`, valid.id);
    }
    seen.add(valid.id);
    validated.push(valid);
  }

  for (const def of validated) {
    for (const prereqId of def.prerequisites) {
      if (prereqId === def.id) {
        throw new MissionDefinitionError(`Mission "${def.id}" cannot list itself as a prerequisite.`, def.id);
      }
      if (!seen.has(prereqId)) {
        throw new MissionDefinitionError(
          `Mission "${def.id}" references unknown prerequisite "${prereqId}".`,
          def.id,
        );
      }
    }
  }

  return validated;
}
