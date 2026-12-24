import type {
  MissionAvailability,
  MissionCatalogueItem,
  MissionCatalogueQuery,
  MissionDefinition,
  MissionDetail,
  MissionPublicObjectiveDef,
} from '@shared/contracts/mission';
import type { ProviderAvailabilityState } from '@shared/contracts/range';
import { MissionDefinitionError, validateMissionCatalogue } from './definition-validator';

export interface MissionHistoryStats {
  readonly activeInstanceId: string | null;
  readonly completedCount: number;
  readonly failedCount: number;
  readonly bestScore: number | null;
}

export interface CatalogueAvailabilityContext {
  readonly completedMissionIds: ReadonlySet<string>;
  readonly statsByMissionId: ReadonlyMap<string, MissionHistoryStats>;
  readonly dockerAvailability: ProviderAvailabilityState;
}

function toPublicObjective(def: MissionDefinition['objectives'][number]): MissionPublicObjectiveDef {
  return {
    id: def.id,
    title: def.title,
    description: def.description,
    kind: def.kind,
    order: def.order,
    dependsOn: [...def.dependsOn],
    points: def.points,
    allowSkip: def.allowSkip,
    interaction: def.interaction,
    validatorType: def.validation.validatorType,
    validatorVersion: def.validation.validatorVersion,
    trustLevel: def.validation.trustLevel,
    maxAttempts: def.validation.maxAttempts ?? null,
    evidenceRequirements: [...def.evidenceRequirements],
  };
}

/**
 * Immutable validated mission catalogue registry.
 * Rejects invalid definitions, duplicate IDs, cycles, executable patterns,
 * unsafe lab specs, or broken content hashes at construction time.
 */
export class MissionCatalogueService {
  private definitions: readonly MissionDefinition[];
  private byId: ReadonlyMap<string, MissionDefinition>;

  constructor(rawDefinitions: readonly MissionDefinition[]) {
    const validated = validateMissionCatalogue(rawDefinitions);
    this.definitions = Object.freeze(validated);
    this.byId = new Map(validated.map((def) => [def.id, def]));
  }

  reloadDefinitions(rawDefinitions: readonly MissionDefinition[]): void {
    const validated = validateMissionCatalogue(rawDefinitions);
    this.definitions = Object.freeze(validated);
    this.byId = new Map(validated.map((def) => [def.id, def]));
  }

  getAllDefinitions(): readonly MissionDefinition[] {
    return this.definitions;
  }

  getDefinition(missionId: string): MissionDefinition | undefined {
    return this.byId.get(missionId);
  }

  requireDefinition(missionId: string): MissionDefinition {
    const def = this.byId.get(missionId);
    if (!def) {
      throw new MissionDefinitionError(`Mission "${missionId}" not found in catalogue.`, missionId);
    }
    return def;
  }

  resolveAvailability(
    def: MissionDefinition,
    ctx: CatalogueAvailabilityContext,
  ): { availability: MissionAvailability; reason: string } {
    if (def.retired) {
      return { availability: 'retired', reason: 'Mission version has been retired.' };
    }

    const stats = ctx.statsByMissionId.get(def.id);
    if (stats?.activeInstanceId) {
      return {
        availability: 'in-progress',
        reason: 'An active attempt is already in progress.',
      };
    }

    const missingPrereqs = def.prerequisites.filter((p) => !ctx.completedMissionIds.has(p));
    if (missingPrereqs.length > 0) {
      const names = missingPrereqs.map((id) => this.byId.get(id)?.title ?? id).join(', ');
      return {
        availability: 'prerequisites-incomplete',
        reason: `Complete prerequisite mission(s) first: ${names}.`,
      };
    }

    if (def.environmentMode === 'docker-lab') {
      if (ctx.dockerAvailability === 'unsupported') {
        return {
          availability: 'unsupported-environment',
          reason: 'Docker provider reported an unsupported environment for this mission.',
        };
      }
      if (ctx.dockerAvailability !== 'available') {
        return {
          availability: 'provider-unavailable',
          reason: `Docker provider is currently "${ctx.dockerAvailability}". Fixture-only missions remain available.`,
        };
      }
    }

    if (stats && stats.completedCount > 0) {
      return {
        availability: 'completed',
        reason: `Completed ${stats.completedCount} time(s). You may start a new attempt without overwriting history.`,
      };
    }

    if (stats && stats.failedCount > 0) {
      return {
        availability: 'failed',
        reason: 'Previous attempt failed. You may start a fresh attempt.',
      };
    }

    return {
      availability: 'available',
      reason:
        def.environmentMode === 'fixture-only'
          ? 'Ready immediately using controlled local challenge data.'
          : 'Docker provider available; lab actions remain approval-gated.',
    };
  }

  listCatalogue(
    ctx: CatalogueAvailabilityContext,
    query?: MissionCatalogueQuery,
  ): MissionCatalogueItem[] {
    const search = query?.search?.trim().toLowerCase() ?? '';
    const items: MissionCatalogueItem[] = [];

    for (const def of this.definitions) {
      const stats = ctx.statsByMissionId.get(def.id);
      const { availability, reason } = this.resolveAvailability(def, ctx);

      if (query?.category && def.category !== query.category) continue;
      if (query?.difficulty && def.difficulty !== query.difficulty) continue;
      if (query?.availability && availability !== query.availability) continue;

      if (search) {
        const haystack = `${def.title} ${def.shortDescription} ${def.id} ${def.category} ${def.organisationName ?? ''} ${def.campaignId ?? ''}`.toLowerCase();
        if (!haystack.includes(search)) continue;
      }

      items.push({
        id: def.id,
        version: def.version,
        title: def.title,
        shortDescription: def.shortDescription,
        category: def.category,
        difficulty: def.difficulty,
        estimatedMinutes: def.estimatedMinutes,
        environmentMode: def.environmentMode,
        availability,
        availabilityReason: reason,
        prerequisites: [...def.prerequisites],
        requiredCapabilities: [...def.requiredCapabilities],
        objectiveCount: def.objectives.length,
        maxScore: def.scoringRules.maxScore,
        passingScore: def.scoringRules.passingScore,
        activeInstanceId: stats?.activeInstanceId ?? null,
        completedCount: stats?.completedCount ?? 0,
        bestScore: stats?.bestScore ?? null,
        source: def.source,
        perspective: def.perspective,
        campaignId: def.campaignId ?? null,
        campaignStage: def.campaignStage ?? null,
        linkedFollowUpMissionId: def.linkedFollowUpMissionId ?? null,
        organisationName: def.organisationName ?? null,
      });
    }

    return items;
  }

  getMissionDetail(missionId: string, ctx: CatalogueAvailabilityContext): MissionDetail {
    const def = this.requireDefinition(missionId);
    const stats = ctx.statsByMissionId.get(def.id);
    const { availability, reason } = this.resolveAvailability(def, ctx);

    return {
      id: def.id,
      version: def.version,
      title: def.title,
      shortDescription: def.shortDescription,
      scenarioNarrative: def.scenarioNarrative,
      category: def.category,
      difficulty: def.difficulty,
      estimatedMinutes: def.estimatedMinutes,
      learningObjectives: [...def.learningObjectives],
      environmentMode: def.environmentMode,
      requiredCapabilities: [...def.requiredCapabilities],
      prerequisites: [...def.prerequisites],
      requiredLab: def.requiredLab,
      objectives: def.objectives.map(toPublicObjective),
      hintSummaries: def.hints.map((h) => ({
        id: h.id,
        objectiveId: h.objectiveId,
        level: h.level,
        title: h.title,
        scorePenalty: h.scorePenalty,
      })),
      scoringRules: def.scoringRules,
      completionCriteria: def.completionCriteria,
      resetPolicy: def.resetPolicy,
      author: def.author,
      source: def.source,
      perspective: def.perspective ?? null,
      campaignId: def.campaignId ?? null,
      campaignStage: def.campaignStage ?? null,
      linkedFollowUpMissionId: def.linkedFollowUpMissionId ?? null,
      organisationName: def.organisationName ?? null,
      intelligencePackage: def.intelligencePackage ?? null,
      environmentTemplateId: def.environmentTemplateId ?? null,
      contentSha256: def.contentSha256,
      availability,
      availabilityReason: reason,
      activeInstanceId: stats?.activeInstanceId ?? null,
      completedCount: stats?.completedCount ?? 0,
      bestScore: stats?.bestScore ?? null,
    };
  }
}
