import type {
  DefensiveSourceType,
  DetectionPredicate,
  DetectionRuleDefinition,
  DetectionRuleOutcome,
  DetectionRunResult,
  RunDetectionsInput,
  SecurityEvent,
  SetDetectionRuleEnabledInput,
} from '@shared/contracts/defensive';
import {
  DetectionRuleDefinitionSchema,
  RunDetectionsInputSchema,
  SetDetectionRuleEnabledInputSchema,
} from '@shared/contracts/defensive';
import type { SecurityAuditService } from '../execution/audit.service';
import { generateSecureId } from '../execution/canonical';
import type { DatabaseService } from '../services/database.service';
import type { DefensiveAlertService } from './alert.service';
import { BUNDLED_DETECTION_RULES } from './bundled-rules';
import { DefensiveError } from './errors';
import { mapSecurityEventRow } from './event-store.service';

interface RuleRow {
  id: string;
  version: string;
  name: string;
  description: string;
  severity: DetectionRuleDefinition['severity'];
  category: DetectionRuleDefinition['category'];
  kind: DetectionRuleDefinition['kind'];
  provenance: DetectionRuleDefinition['provenance'];
  enabled: number;
  definition_json: string;
  updated_at: string;
}

function readEventField(event: SecurityEvent, field: DetectionPredicate['field']): string | number | null {
  switch (field) {
    case 'category':
      return event.category;
    case 'severity':
      return event.severity;
    case 'sourceType':
      return event.sourceType;
    case 'actionOutcome':
      return event.actionOutcome;
    case 'actorUser':
      return event.actorUser;
    case 'sourceIp':
      return event.sourceIp;
    case 'destinationIp':
      return event.destinationIp;
    case 'destinationPort':
      return event.destinationPort;
    case 'protocol':
      return event.protocol;
    case 'processName':
      return event.processName;
    case 'httpMethod':
      return event.httpMethod;
    case 'httpPath':
      return event.httpPath;
    case 'httpStatus':
      return event.httpStatus;
    case 'dnsQuery':
      return event.dnsQuery;
    case 'message':
      return event.message;
    case 'rawExcerpt':
      return event.rawExcerpt;
  }
}

function readGroupKey(
  event: SecurityEvent,
  field: DetectionRuleDefinition['groupByField'],
): string {
  if (!field) return event.labId ?? 'fixture-workspace';
  const raw =
    field === 'labId'
      ? event.labId
      : field === 'targetId'
        ? event.targetId
        : field === 'sourceIp'
          ? event.sourceIp
          : field === 'actorUser'
            ? event.actorUser
            : field === 'destinationIp'
              ? event.destinationIp
              : field === 'httpPath'
                ? event.httpPath
                : event.dnsQuery;
  return raw && raw.trim().length > 0 ? raw : event.targetId ?? event.labId ?? 'unattributed';
}

function evaluateSinglePredicate(event: SecurityEvent, predicate: DetectionPredicate): boolean {
  const actual = readEventField(event, predicate.field);
  if (actual === null || actual === undefined) return false;

  const caseSensitive = predicate.caseSensitive === true;
  const normStr = (v: unknown) => (caseSensitive ? String(v) : String(v).toLowerCase());

  switch (predicate.op) {
    case 'eq':
      return typeof actual === 'number' && typeof predicate.value === 'number'
        ? actual === predicate.value
        : normStr(actual) === normStr(predicate.value);
    case 'neq':
      return typeof actual === 'number' && typeof predicate.value === 'number'
        ? actual !== predicate.value
        : normStr(actual) !== normStr(predicate.value);
    case 'contains':
      return normStr(actual).includes(normStr(predicate.value));
    case 'starts-with':
      return normStr(actual).startsWith(normStr(predicate.value));
    case 'in': {
      if (!Array.isArray(predicate.value)) return false;
      const needle = normStr(actual);
      return predicate.value.some((candidate) => normStr(candidate) === needle);
    }
    case 'gte':
      return typeof actual === 'number' && typeof predicate.value === 'number'
        ? actual >= predicate.value
        : false;
    case 'lte':
      return typeof actual === 'number' && typeof predicate.value === 'number'
        ? actual <= predicate.value
        : false;
    case 'contains-any-indicator': {
      if (!Array.isArray(predicate.value)) return false;
      const hay = normStr(actual);
      return predicate.value.some((indicator) => hay.includes(normStr(indicator)));
    }
  }
}

function matchesAllPredicates(
  event: SecurityEvent,
  predicates: readonly DetectionPredicate[],
): boolean {
  return predicates.every((p) => evaluateSinglePredicate(event, p));
}

function findWindowCluster(
  events: readonly SecurityEvent[],
  windowSeconds: number,
  thresholdCount: number,
): SecurityEvent[] | null {
  if (events.length < thresholdCount) return null;
  const sorted = [...events].sort((a, b) => a.eventTimestamp.localeCompare(b.eventTimestamp));
  const windowMs = windowSeconds * 1000;

  let left = 0;
  for (let right = 0; right < sorted.length; right += 1) {
    const rightMs = Date.parse(sorted[right]!.eventTimestamp);
    while (left <= right) {
      const leftMs = Date.parse(sorted[left]!.eventTimestamp);
      if (Number.isNaN(leftMs) || Number.isNaN(rightMs) || rightMs - leftMs <= windowMs) {
        break;
      }
      left += 1;
    }
    if (right - left + 1 >= thresholdCount) {
      return sorted.slice(left, right + 1);
    }
  }
  return null;
}

/**
 * Deterministic, non-executable Detection Rules Engine for Phase 6.
 *
 * Security & correctness invariants:
 * - Rules are strict schema-validated JSON predicate specifications — ZERO `eval`,
 *   `new Function`, dynamic code loading, shell scripts, or unsafe regexes.
 * - Explicitly distinguishes "no matching threats found" from "required telemetry
 *   sources have not been collected" (`skipped-missing-telemetry`).
 */
export class DefensiveDetectionEngine {
  private readonly database: DatabaseService;
  private readonly alertService: DefensiveAlertService;
  private readonly audit: SecurityAuditService;

  constructor(
    database: DatabaseService,
    alertService: DefensiveAlertService,
    audit: SecurityAuditService,
  ) {
    this.database = database;
    this.alertService = alertService;
    this.audit = audit;
  }

  syncBundledRules(): number {
    const db = this.database.getConnection();
    const insertStmt = db.prepare(`
      INSERT INTO detection_rules (
        id, version, name, description, severity, category, kind, provenance, enabled,
        definition_json, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        version = excluded.version,
        name = excluded.name,
        description = excluded.description,
        severity = excluded.severity,
        category = excluded.category,
        kind = excluded.kind,
        provenance = excluded.provenance,
        enabled = excluded.enabled,
        definition_json = excluded.definition_json,
        updated_at = excluded.updated_at
    `);

    const tx = db.transaction(() => {
      for (const rule of BUNDLED_DETECTION_RULES) {
        const validated = DetectionRuleDefinitionSchema.parse(rule);
        insertStmt.run(
          validated.id,
          validated.version,
          validated.name,
          validated.description,
          validated.severity,
          validated.category,
          validated.kind,
          validated.provenance,
          validated.enabled ? 1 : 0,
          JSON.stringify(validated),
          validated.updatedAt,
        );
      }
    });
    tx();
    return BUNDLED_DETECTION_RULES.length;
  }

  listRules(): DetectionRuleDefinition[] {
    const db = this.database.getConnection();
    const rows = db
      .prepare('SELECT * FROM detection_rules ORDER BY severity DESC, name ASC')
      .all() as RuleRow[];

    return rows.map((row) => {
      const parsed = DetectionRuleDefinitionSchema.parse(JSON.parse(row.definition_json));
      return {
        ...parsed,
        enabled: row.enabled === 1,
      };
    });
  }

  setRuleEnabled(rawInput: SetDetectionRuleEnabledInput): DetectionRuleDefinition {
    const input = SetDetectionRuleEnabledInputSchema.parse(rawInput);
    const db = this.database.getConnection();
    const existing = db
      .prepare('SELECT * FROM detection_rules WHERE id = ?')
      .get(input.ruleId) as RuleRow | undefined;
    if (!existing) {
      throw new DefensiveError('RULE_NOT_FOUND', `Detection rule "${input.ruleId}" was not found.`);
    }

    const now = new Date().toISOString();
    db.prepare('UPDATE detection_rules SET enabled = ?, updated_at = ? WHERE id = ?').run(
      input.enabled ? 1 : 0,
      now,
      input.ruleId,
    );

    const parsed = DetectionRuleDefinitionSchema.parse(JSON.parse(existing.definition_json));
    return {
      ...parsed,
      enabled: input.enabled,
      updatedAt: now,
    };
  }

  runDetections(rawInput?: RunDetectionsInput): DetectionRunResult {
    const input = rawInput ? RunDetectionsInputSchema.parse(rawInput) : {};
    const labId = input.labId ?? null;
    const db = this.database.getConnection();

    const allRules = this.listRules();
    const selectedRules =
      input.ruleIds && input.ruleIds.length > 0
        ? allRules.filter((r) => input.ruleIds!.includes(r.id))
        : allRules;

    // Fetch bounded normalized events in scope (up to 5000 most recent)
    const eventRows = (
      labId
        ? db
            .prepare(
              'SELECT * FROM security_events WHERE lab_id = ? ORDER BY event_timestamp ASC LIMIT 5000',
            )
            .all(labId)
        : db
            .prepare('SELECT * FROM security_events ORDER BY event_timestamp ASC LIMIT 5000')
            .all()
    ) as Parameters<typeof mapSecurityEventRow>[0][];

    const events = eventRows.map(mapSecurityEventRow);
    const presentSources = new Set<DefensiveSourceType>(events.map((e) => e.sourceType));
    const presentCategories = new Set(events.map((e) => e.category));

    const outcomes: DetectionRuleOutcome[] = [];
    let rulesEvaluated = 0;
    let rulesMatched = 0;
    let rulesSkippedMissingTelemetry = 0;
    let alertsCreated = 0;
    let alertsUpdated = 0;

    for (const rule of selectedRules) {
      if (!rule.enabled) {
        outcomes.push({
          ruleId: rule.id,
          ruleName: rule.name,
          status: 'skipped-disabled',
          evaluatedEventsCount: 0,
          matchGroupsCount: 0,
          missingRequiredSources: [],
          reason: 'Rule is disabled by analyst.',
        });
        continue;
      }

      const hasAnyRequiredSource = rule.requiredSources.some((src) => presentSources.has(src));
      const hasAnyRequiredCategory = rule.requiredCategories.some((cat) =>
        presentCategories.has(cat),
      );
      if (!hasAnyRequiredSource && !hasAnyRequiredCategory) {
        rulesSkippedMissingTelemetry += 1;
        outcomes.push({
          ruleId: rule.id,
          ruleName: rule.name,
          status: 'skipped-missing-telemetry',
          evaluatedEventsCount: 0,
          matchGroupsCount: 0,
          missingRequiredSources: [...rule.requiredSources],
          reason: `No telemetry from required sources (${rule.requiredSources.join(', ')}) has been collected in scope.`,
        });
        continue;
      }

      rulesEvaluated += 1;
      try {
        const candidateEvents = events.filter(
          (ev) =>
            rule.requiredSources.includes(ev.sourceType) ||
            rule.requiredCategories.includes(ev.category),
        );
        const matchGroups = this.evaluateRule(rule, candidateEvents);

        if (matchGroups.length === 0) {
          outcomes.push({
            ruleId: rule.id,
            ruleName: rule.name,
            status: 'evaluated-no-match',
            evaluatedEventsCount: candidateEvents.length,
            matchGroupsCount: 0,
            missingRequiredSources: [],
            reason: `Evaluated ${candidateEvents.length} event(s); no matching threat conditions observed.`,
          });
          continue;
        }

        rulesMatched += 1;
        for (const group of matchGroups) {
          const explanation = rule.explanationTemplate
            .replaceAll('{groupKey}', group.groupKey)
            .replaceAll('{matchCount}', String(group.matchedEvents.length));
          const sampleMsg = group.matchedEvents
            .slice(-3)
            .map((e) => e.message)
            .join(' | ')
            .slice(0, 900);

          const res = this.alertService.upsertAlertFromDetection({
            labId: group.matchedEvents[0]?.labId ?? labId,
            targetId: group.matchedEvents[0]?.targetId ?? null,
            ruleId: rule.id,
            ruleName: rule.name,
            ruleVersion: rule.version,
            severity: rule.severity,
            category: rule.category,
            groupKey: group.groupKey,
            title: `${rule.name} (${group.groupKey})`,
            explanation,
            evidenceSummary: sampleMsg,
            events: group.matchedEvents,
          });
          if (res.action === 'created') alertsCreated += 1;
          else alertsUpdated += 1;
        }

        outcomes.push({
          ruleId: rule.id,
          ruleName: rule.name,
          status: 'evaluated-matched',
          evaluatedEventsCount: candidateEvents.length,
          matchGroupsCount: matchGroups.length,
          missingRequiredSources: [],
          reason: `Matched ${matchGroups.length} entity group(s) across ${candidateEvents.length} candidate event(s).`,
        });
      } catch (err) {
        outcomes.push({
          ruleId: rule.id,
          ruleName: rule.name,
          status: 'error-bounded',
          evaluatedEventsCount: 0,
          matchGroupsCount: 0,
          missingRequiredSources: [],
          reason: err instanceof Error ? err.message.slice(0, 400) : 'Bounded rule evaluation error.',
        });
      }
    }

    const runId = generateSecureId('drun');
    const evaluatedAt = new Date().toISOString();
    const honestyNote =
      rulesSkippedMissingTelemetry > 0
        ? `${rulesSkippedMissingTelemetry} rule(s) skipped due to uncollected telemetry sources — missing logs are never reported as clean.`
        : 'All enabled rules had relevant telemetry in scope during evaluation.';

    db.prepare(`
      INSERT INTO detection_runs (
        id, lab_id, evaluated_at, rules_evaluated, rules_matched,
        rules_skipped_missing, alerts_created, alerts_updated, outcomes_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      runId,
      labId,
      evaluatedAt,
      rulesEvaluated,
      rulesMatched,
      rulesSkippedMissingTelemetry,
      alertsCreated,
      alertsUpdated,
      JSON.stringify(outcomes),
    );

    this.audit.record({
      eventType: 'defensive.detection_run',
      actor: 'detection-engine',
      labId,
      decision: 'info',
      outcome: 'completed',
      message: `Detection run "${runId}" evaluated ${rulesEvaluated} rule(s): ${rulesMatched} matched, ${rulesSkippedMissingTelemetry} skipped for missing telemetry, ${alertsCreated} alert(s) created.`,
      metadata: {
        runId,
        rulesEvaluated,
        rulesMatched,
        rulesSkippedMissingTelemetry,
        alertsCreated,
        alertsUpdated,
      },
    });

    return {
      runId,
      labId,
      evaluatedAt,
      rulesEvaluated,
      rulesMatched,
      rulesSkippedMissingTelemetry,
      alertsCreated,
      alertsUpdated,
      honestyNote,
      outcomes,
    };
  }

  private evaluateRule(
    rule: DetectionRuleDefinition,
    candidateEvents: readonly SecurityEvent[],
  ): Array<{ groupKey: string; matchedEvents: SecurityEvent[] }> {
    const primaryMatches = candidateEvents.filter((ev) => matchesAllPredicates(ev, rule.predicates));
    const results: Array<{ groupKey: string; matchedEvents: SecurityEvent[] }> = [];

    if (rule.kind === 'sequence') {
      const followUps = rule.followUpPredicates ?? [];
      if (followUps.length === 0) return [];
      const secondaryMatches = candidateEvents.filter((ev) => matchesAllPredicates(ev, followUps));

      const groupedPrimary = new Map<string, SecurityEvent[]>();
      for (const ev of primaryMatches) {
        const key = readGroupKey(ev, rule.groupByField);
        const list = groupedPrimary.get(key) ?? [];
        list.push(ev);
        groupedPrimary.set(key, list);
      }

      const groupedSecondary = new Map<string, SecurityEvent[]>();
      for (const ev of secondaryMatches) {
        const key = readGroupKey(ev, rule.groupByField);
        const list = groupedSecondary.get(key) ?? [];
        list.push(ev);
        groupedSecondary.set(key, list);
      }

      for (const [groupKey, priors] of groupedPrimary.entries()) {
        const followEvents = groupedSecondary.get(groupKey);
        if (!followEvents || followEvents.length === 0) continue;
        const cluster = findWindowCluster(priors, rule.windowSeconds, rule.thresholdCount);
        if (!cluster) continue;
        const earliestPriorMs = Date.parse(cluster[0]!.eventTimestamp);
        const windowMs = rule.windowSeconds * 1000;
        const subsequent = followEvents.filter((fe) => {
          const ms = Date.parse(fe.eventTimestamp);
          return !Number.isNaN(ms) && ms >= earliestPriorMs && ms - earliestPriorMs <= windowMs;
        });
        if (subsequent.length > 0) {
          results.push({
            groupKey,
            matchedEvents: [...cluster, ...subsequent],
          });
        }
      }
      return results;
    }

    // Group primary matches by entity
    const byGroup = new Map<string, SecurityEvent[]>();
    for (const ev of primaryMatches) {
      const key = readGroupKey(ev, rule.groupByField);
      const list = byGroup.get(key) ?? [];
      list.push(ev);
      byGroup.set(key, list);
    }

    for (const [groupKey, groupEvents] of byGroup.entries()) {
      if (rule.kind === 'threshold-window') {
        const cluster = findWindowCluster(groupEvents, rule.windowSeconds, rule.thresholdCount);
        if (cluster) {
          results.push({ groupKey, matchedEvents: groupEvents });
        }
      } else {
        // field-match or entity-correlation
        if (groupEvents.length >= rule.thresholdCount) {
          results.push({ groupKey, matchedEvents: groupEvents });
        }
      }
    }

    return results;
  }
}
