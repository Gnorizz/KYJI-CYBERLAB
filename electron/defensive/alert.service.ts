import type {
  AlertStatus,
  AlertsQuery,
  DefensiveAlert,
  EventTrustClassification,
  SecurityEvent,
  TransitionAlertInput,
} from '@shared/contracts/defensive';
import {
  AlertsQuerySchema,
  TransitionAlertInputSchema,
  canTransitionAlert,
} from '@shared/contracts/defensive';
import type { SecurityAuditService } from '../execution/audit.service';
import { generateSecureId, sha256Hex } from '../execution/canonical';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import { DefensiveError } from './errors';

interface AlertRow {
  id: string;
  scope_key: string;
  lab_id: string | null;
  target_id: string | null;
  rule_id: string;
  rule_name: string;
  rule_version: string;
  severity: DefensiveAlert['severity'];
  category: DefensiveAlert['category'];
  status: AlertStatus;
  fingerprint: string;
  title: string;
  explanation: string;
  evidence_summary: string;
  hit_count: number;
  first_seen_at: string;
  last_seen_at: string;
  analyst_notes: string;
  resolution_summary: string | null;
  trust_classification: EventTrustClassification;
  created_at: string;
  updated_at: string;
}

export interface UpsertAlertInput {
  readonly labId: string | null;
  readonly targetId: string | null;
  readonly ruleId: string;
  readonly ruleName: string;
  readonly ruleVersion: string;
  readonly severity: DefensiveAlert['severity'];
  readonly category: DefensiveAlert['category'];
  readonly groupKey: string;
  readonly title: string;
  readonly explanation: string;
  readonly evidenceSummary: string;
  readonly events: readonly SecurityEvent[];
}

export interface UpsertAlertOutcome {
  readonly alert: DefensiveAlert;
  readonly action: 'created' | 'updated';
}

function highestTrust(events: readonly SecurityEvent[]): EventTrustClassification {
  // Never upgrade controlled-fixture to real telemetry if any fixture event is involved.
  if (events.some((e) => e.trustClassification === 'controlled-fixture')) {
    return 'controlled-fixture';
  }
  if (events.some((e) => e.trustClassification === 'real-lab-telemetry')) {
    return 'real-lab-telemetry';
  }
  if (events.some((e) => e.trustClassification === 'kyji-tool-observation')) {
    return 'kyji-tool-observation';
  }
  return 'kyji-audit-record';
}

/**
 * Deduplicated defensive alert store and validated lifecycle manager.
 */
export class DefensiveAlertService {
  private readonly database: DatabaseService;
  private readonly audit: SecurityAuditService;

  constructor(database: DatabaseService, audit: SecurityAuditService) {
    this.database = database;
    this.audit = audit;
  }

  private hydrateAlert(row: AlertRow): DefensiveAlert {
    const db = this.database.getConnection();
    const evRows = db
      .prepare('SELECT event_id FROM defensive_alert_events WHERE alert_id = ?')
      .all(row.id) as Array<{ event_id: string }>;
    const invRow = db
      .prepare(
        'SELECT investigation_id FROM investigation_alerts WHERE alert_id = ? ORDER BY linked_at DESC LIMIT 1',
      )
      .get(row.id) as { investigation_id: string } | undefined;

    return {
      id: row.id,
      labId: row.lab_id,
      targetId: row.target_id,
      ruleId: row.rule_id,
      ruleName: row.rule_name,
      ruleVersion: row.rule_version,
      severity: row.severity,
      category: row.category,
      status: row.status,
      fingerprint: row.fingerprint,
      title: row.title,
      explanation: row.explanation,
      evidenceSummary: row.evidence_summary,
      hitCount: row.hit_count,
      firstSeenAt: row.first_seen_at,
      lastSeenAt: row.last_seen_at,
      eventIds: evRows.map((e) => e.event_id),
      investigationId: invRow?.investigation_id ?? null,
      analystNotes: row.analyst_notes,
      resolutionSummary: row.resolution_summary,
      trustClassification: row.trust_classification,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  getAlert(alertId: string): DefensiveAlert | null {
    const db = this.database.getConnection();
    const row = db.prepare('SELECT * FROM defensive_alerts WHERE id = ?').get(alertId) as
      | AlertRow
      | undefined;
    return row ? this.hydrateAlert(row) : null;
  }

  listAlerts(rawQuery?: AlertsQuery): DefensiveAlert[] {
    const query = rawQuery ? AlertsQuerySchema.parse(rawQuery) : {};
    const db = this.database.getConnection();
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (query.labId) {
      clauses.push('lab_id = ?');
      params.push(query.labId);
    }
    if (query.status) {
      clauses.push('status = ?');
      params.push(query.status);
    }
    if (query.severity) {
      clauses.push('severity = ?');
      params.push(query.severity);
    }
    if (query.ruleId) {
      clauses.push('rule_id = ?');
      params.push(query.ruleId);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(query.limit ?? 100, 1), 200);
    const rows = db
      .prepare(`SELECT * FROM defensive_alerts ${whereSql} ORDER BY last_seen_at DESC LIMIT ?`)
      .all(...params, limit) as AlertRow[];

    return rows.map((r) => this.hydrateAlert(r));
  }

  upsertAlertFromDetection(input: UpsertAlertInput): UpsertAlertOutcome {
    const db = this.database.getConnection();
    const scopeKey = input.labId ?? 'fixture-workspace';
    const fingerprint = sha256Hex(`${scopeKey}|${input.ruleId}|${input.groupKey}`);
    const now = new Date().toISOString();

    const sortedTimestamps = input.events
      .map((e) => e.eventTimestamp)
      .sort((a, b) => a.localeCompare(b));
    const firstSeenAt = sortedTimestamps[0] ?? now;
    const lastSeenAt = sortedTimestamps[sortedTimestamps.length - 1] ?? now;
    const trust = highestTrust(input.events);

    const existing = db
      .prepare('SELECT * FROM defensive_alerts WHERE scope_key = ? AND fingerprint = ?')
      .get(scopeKey, fingerprint) as AlertRow | undefined;

    if (!existing) {
      const alertId = generateSecureId('alrt');
      const tx = db.transaction(() => {
        db.prepare(`
          INSERT INTO defensive_alerts (
            id, scope_key, lab_id, target_id, rule_id, rule_name, rule_version,
            severity, category, status, fingerprint, title, explanation, evidence_summary,
            hit_count, first_seen_at, last_seen_at, analyst_notes,
            resolution_summary, trust_classification, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, '', NULL, ?, ?, ?)
        `).run(
          alertId,
          scopeKey,
          input.labId,
          input.targetId,
          input.ruleId,
          input.ruleName,
          input.ruleVersion,
          input.severity,
          input.category,
          fingerprint,
          redactString(input.title).slice(0, 200),
          redactString(input.explanation).slice(0, 1000),
          redactString(input.evidenceSummary).slice(0, 1000),
          input.events.length,
          firstSeenAt,
          lastSeenAt,
          trust,
          now,
          now,
        );

        const linkStmt = db.prepare(
          'INSERT OR IGNORE INTO defensive_alert_events (alert_id, event_id, linked_at) VALUES (?, ?, ?)',
        );
        for (const ev of input.events) {
          linkStmt.run(alertId, ev.id, now);
        }
      });
      tx();

      const created = this.getAlert(alertId)!;
      this.audit.record({
        eventType: 'defensive.alert_created',
        actor: 'detection-engine',
        labId: created.labId,
        targetId: created.targetId,
        decision: 'info',
        outcome: 'created',
        message: `Created alert "${created.title}" (${created.severity}) from rule "${created.ruleId}".`,
        metadata: { alertId: created.id, ruleId: created.ruleId, hitCount: created.hitCount },
      });
      return { alert: created, action: 'created' };
    }

    // Existing alert: link any newly observed events and update counts/timestamps without overriding resolved notes
    const existingLinks = new Set(
      (
        db
          .prepare('SELECT event_id FROM defensive_alert_events WHERE alert_id = ?')
          .all(existing.id) as Array<{ event_id: string }>
      ).map((r) => r.event_id),
    );
    const newEvents = input.events.filter((ev) => !existingLinks.has(ev.id));

    const nextFirstSeen =
      firstSeenAt < existing.first_seen_at ? firstSeenAt : existing.first_seen_at;
    const nextLastSeen = lastSeenAt > existing.last_seen_at ? lastSeenAt : existing.last_seen_at;
    const nextHitCount = Math.max(existing.hit_count, existingLinks.size + newEvents.length);

    const tx = db.transaction(() => {
      db.prepare(`
        UPDATE defensive_alerts
           SET rule_version = ?,
               explanation = ?,
               evidence_summary = ?,
               hit_count = ?,
               first_seen_at = ?,
               last_seen_at = ?,
               updated_at = ?
         WHERE id = ?
      `).run(
        input.ruleVersion,
        redactString(input.explanation).slice(0, 1000),
        redactString(input.evidenceSummary).slice(0, 1000),
        nextHitCount,
        nextFirstSeen,
        nextLastSeen,
        now,
        existing.id,
      );

      const linkStmt = db.prepare(
        'INSERT OR IGNORE INTO defensive_alert_events (alert_id, event_id, linked_at) VALUES (?, ?, ?)',
      );
      for (const ev of newEvents) {
        linkStmt.run(existing.id, ev.id, now);
      }
    });
    tx();

    return { alert: this.getAlert(existing.id)!, action: 'updated' };
  }

  transitionAlert(rawInput: TransitionAlertInput, actor = 'local-user'): DefensiveAlert {
    const input = TransitionAlertInputSchema.parse(rawInput);
    const current = this.getAlert(input.alertId);
    if (!current) {
      throw new DefensiveError('ALERT_NOT_FOUND', `Alert "${input.alertId}" was not found.`);
    }

    if (!canTransitionAlert(current.status, input.targetStatus)) {
      throw new DefensiveError(
        'INVALID_ALERT_TRANSITION',
        `Alert "${current.id}" cannot transition directly from "${current.status}" to "${input.targetStatus}".`,
      );
    }

    if (
      (input.targetStatus === 'resolved' || input.targetStatus === 'false-positive') &&
      (!input.resolutionSummary || input.resolutionSummary.trim().length < 3)
    ) {
      throw new DefensiveError(
        'INVALID_PAYLOAD',
        `Closing alert as "${input.targetStatus}" requires a short resolution summary.`,
      );
    }

    const now = new Date().toISOString();
    const safeNote = input.analystNote ? redactString(input.analystNote).trim() : null;
    const nextNotes = safeNote
      ? [current.analystNotes, `[${now}] (${input.targetStatus}) ${safeNote}`]
          .filter(Boolean)
          .join('\n')
          .slice(0, 2000)
      : current.analystNotes;

    const nextResolution =
      input.targetStatus === 'reopened'
        ? null
        : input.resolutionSummary
          ? redactString(input.resolutionSummary).trim().slice(0, 1000)
          : current.resolutionSummary;

    const db = this.database.getConnection();
    const res = db
      .prepare(
        `UPDATE defensive_alerts
            SET status = ?,
                analyst_notes = ?,
                resolution_summary = ?,
                updated_at = ?
          WHERE id = ? AND status = ?`,
      )
      .run(input.targetStatus, nextNotes, nextResolution, now, current.id, current.status);

    if (res.changes !== 1) {
      throw new DefensiveError(
        'INVALID_ALERT_TRANSITION',
        `Alert "${current.id}" changed concurrently during transition.`,
      );
    }

    const updated = this.getAlert(current.id)!;
    this.audit.record({
      eventType: 'defensive.alert_transitioned',
      actor,
      labId: updated.labId,
      targetId: updated.targetId,
      decision: 'info',
      outcome: updated.status,
      message: `Alert "${updated.title}" transitioned from "${current.status}" to "${updated.status}".`,
      metadata: { alertId: updated.id, fromStatus: current.status, toStatus: updated.status },
    });

    return updated;
  }
}
