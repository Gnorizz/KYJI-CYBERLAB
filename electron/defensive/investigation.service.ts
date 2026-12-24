import type {
  AddInvestigationFindingInput,
  CreateInvestigationInput,
  DefensiveAlert,
  EventCorrelationLink,
  IncidentTimelineEntry,
  InvestigationDetail,
  InvestigationFinding,
  InvestigationStatus,
  InvestigationSummary,
  InvestigationsQuery,
  LinkInvestigationItemInput,
  SecurityEvent,
  UpdateInvestigationStatusInput,
} from '@shared/contracts/defensive';
import {
  AddInvestigationFindingInputSchema,
  CreateInvestigationInputSchema,
  InvestigationsQuerySchema,
  LinkInvestigationItemInputSchema,
  UpdateInvestigationStatusInputSchema,
} from '@shared/contracts/defensive';
import type { SecurityAuditService } from '../execution/audit.service';
import { generateSecureId } from '../execution/canonical';
import type { IdentityService } from '../execution/identity.service';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { DefensiveAlertService } from './alert.service';
import { DefensiveError } from './errors';
import { mapSecurityEventRow } from './event-store.service';

interface InvestigationRow {
  id: string;
  lab_id: string | null;
  title: string;
  summary: string;
  severity: InvestigationSummary['severity'];
  status: InvestigationStatus;
  resolution_summary: string | null;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

interface FindingRow {
  id: string;
  investigation_id: string;
  kind: InvestigationFinding['kind'];
  title: string;
  summary: string;
  linked_event_ids_json: string;
  linked_alert_ids_json: string;
  author: string;
  created_at: string;
}

interface TimelineRow {
  id: string;
  investigation_id: string;
  timestamp: string;
  entry_kind: IncidentTimelineEntry['entryKind'];
  epistemic_kind: IncidentTimelineEntry['epistemicKind'];
  title: string;
  detail: string;
  source_ref_id: string | null;
  trust_classification: IncidentTimelineEntry['trustClassification'];
}

function buildEntityCorrelations(
  events: readonly SecurityEvent[],
  alerts: readonly DefensiveAlert[],
): EventCorrelationLink[] {
  const links: EventCorrelationLink[] = [];
  const seen = new Set<string>();
  const sorted = [...events].sort((a, b) => a.eventTimestamp.localeCompare(b.eventTimestamp));

  const addPair = (
    a: SecurityEvent,
    b: SecurityEvent,
    basis: EventCorrelationLink['basis'],
    sharedValue: string,
    explanation: string,
  ) => {
    if (a.id === b.id || links.length >= 60) return;
    const [first, second] = a.id < b.id ? [a.id, b.id] : [b.id, a.id];
    const key = `${basis}|${first}|${second}|${sharedValue}`;
    if (seen.has(key)) return;
    seen.add(key);
    links.push({
      id: `cor_${links.length + 1}`,
      fromEventId: a.id,
      toEventId: b.id,
      basis,
      sharedValue: sharedValue.slice(0, 256),
      explanation: explanation.slice(0, 500),
    });
  };

  // Correlate consecutive events sharing entity attributes (bounded & deterministic)
  const linkByKey = (
    extractor: (e: SecurityEvent) => string | null,
    basis: EventCorrelationLink['basis'],
    describe: (val: string) => string,
  ) => {
    const firstByVal = new Map<string, SecurityEvent>();
    for (const ev of sorted) {
      const val = extractor(ev);
      if (!val) continue;
      const anchor = firstByVal.get(val);
      if (!anchor) {
        firstByVal.set(val, ev);
      } else {
        addPair(anchor, ev, basis, val, describe(val));
      }
    }
  };

  linkByKey(
    (e) => e.sourceIp,
    'shared-source-identity',
    (ip) => `Inferred correlation: events share source IP "${ip}".`,
  );
  linkByKey(
    (e) => e.actorUser,
    'related-auth-identity',
    (user) => `Inferred correlation: events share actor identity "${user}".`,
  );
  linkByKey(
    (e) => (e.destinationIp && e.destinationPort ? `${e.destinationIp}:${e.destinationPort}` : null),
    'related-network-endpoint',
    (ep) => `Inferred correlation: events reference endpoint "${ep}".`,
  );
  linkByKey(
    (e) => e.targetId,
    'shared-target',
    (t) => `Inferred correlation: events occurred on target "${t}".`,
  );

  // Alert-chain correlation across events grouped by a single alert
  for (const alert of alerts) {
    if (alert.eventIds.length >= 2) {
      const firstEv = sorted.find((e) => e.id === alert.eventIds[0]);
      const lastEv = sorted.find((e) => e.id === alert.eventIds[alert.eventIds.length - 1]);
      if (firstEv && lastEv && firstEv.id !== lastEv.id) {
        addPair(
          firstEv,
          lastEv,
          'detection-rule-chain',
          alert.ruleId,
          `Inferred correlation: linked by rule "${alert.ruleName}" (${alert.ruleId}).`,
        );
      }
    }
  }

  return links;
}

/**
 * Incident Investigation, Entity Correlation & Chronological Timeline Service.
 *
 * Security & epistemic invariants:
 * - Cross-lab linking of alerts or events from different labs fails closed
 *   (`CROSS_LAB_LINK_DENIED`).
 * - Timeline entries & findings explicitly preserve `observed-fact`,
 *   `inferred-correlation`, and `analyst-conclusion` distinctions.
 */
export class DefensiveInvestigationService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly alertService: DefensiveAlertService;
  private readonly audit: SecurityAuditService;

  constructor(
    database: DatabaseService,
    identity: IdentityService,
    alertService: DefensiveAlertService,
    audit: SecurityAuditService,
  ) {
    this.database = database;
    this.identity = identity;
    this.alertService = alertService;
    this.audit = audit;
  }

  private summarizeRow(row: InvestigationRow): InvestigationSummary {
    const db = this.database.getConnection();
    const linkedAlertCount = (
      db
        .prepare('SELECT COUNT(*) AS cnt FROM investigation_alerts WHERE investigation_id = ?')
        .get(row.id) as { cnt: number }
    ).cnt;
    const linkedEventCount = (
      db
        .prepare('SELECT COUNT(*) AS cnt FROM investigation_events WHERE investigation_id = ?')
        .get(row.id) as { cnt: number }
    ).cnt;
    const findingCount = (
      db
        .prepare('SELECT COUNT(*) AS cnt FROM investigation_findings WHERE investigation_id = ?')
        .get(row.id) as { cnt: number }
    ).cnt;

    return {
      id: row.id,
      labId: row.lab_id,
      title: row.title,
      summary: row.summary,
      severity: row.severity,
      status: row.status,
      linkedAlertCount,
      linkedEventCount,
      findingCount,
      resolutionSummary: row.resolution_summary,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      closedAt: row.closed_at,
    };
  }

  appendTimelineEntry(entry: Omit<IncidentTimelineEntry, 'id'>): IncidentTimelineEntry {
    const db = this.database.getConnection();
    const id = generateSecureId('tl');
    const createdAt = new Date().toISOString();
    db.prepare(`
      INSERT INTO incident_timeline_entries (
        id, investigation_id, timestamp, entry_kind, epistemic_kind,
        title, detail, source_ref_id, trust_classification, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      entry.investigationId,
      entry.timestamp,
      entry.entryKind,
      entry.epistemicKind,
      redactString(entry.title).slice(0, 200),
      redactString(entry.detail).slice(0, 1000),
      entry.sourceRefId,
      entry.trustClassification,
      createdAt,
    );
    return { id, ...entry };
  }

  listInvestigations(rawQuery?: InvestigationsQuery): InvestigationSummary[] {
    const query = rawQuery ? InvestigationsQuerySchema.parse(rawQuery) : {};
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

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(query.limit ?? 50, 1), 100);
    const rows = db
      .prepare(`SELECT * FROM investigations ${whereSql} ORDER BY updated_at DESC LIMIT ?`)
      .all(...params, limit) as InvestigationRow[];

    return rows.map((r) => this.summarizeRow(r));
  }

  createInvestigation(rawInput: CreateInvestigationInput, actor = 'local-user'): InvestigationDetail {
    const input = CreateInvestigationInputSchema.parse(rawInput);
    const db = this.database.getConnection();

    let resolvedLabId: string | null = input.labId ?? null;
    let initialAlert: DefensiveAlert | null = null;
    if (input.initialAlertId) {
      initialAlert = this.alertService.getAlert(input.initialAlertId);
      if (!initialAlert) {
        throw new DefensiveError('ALERT_NOT_FOUND', `Alert "${input.initialAlertId}" was not found.`);
      }
      if (input.labId === undefined) {
        resolvedLabId = initialAlert.labId;
      } else if (initialAlert.labId !== resolvedLabId) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          'Cannot link an alert from a different lab or fixture scope into this investigation.',
        );
      }
    }

    if (resolvedLabId) {
      const lab = this.identity.getLab(resolvedLabId);
      if (!lab) {
        throw new DefensiveError('LAB_NOT_FOUND', `Lab "${resolvedLabId}" was not found.`);
      }
    }

    const initialEvents: SecurityEvent[] = [];
    for (const eventId of input.initialEventIds ?? []) {
      const row = db
        .prepare('SELECT * FROM security_events WHERE id = ?')
        .get(eventId) as Parameters<typeof mapSecurityEventRow>[0] | undefined;
      if (!row) {
        throw new DefensiveError('DEFENSIVE_NOT_FOUND', `Security event "${eventId}" was not found.`);
      }
      const ev = mapSecurityEventRow(row);
      if (ev.labId !== resolvedLabId) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          `Event "${ev.id}" belongs to a different lab scope and cannot be linked.`,
        );
      }
      initialEvents.push(ev);
    }

    const investigationId = generateSecureId('inv');
    const now = new Date().toISOString();
    const severity = input.severity ?? initialAlert?.severity ?? 'medium';

    const tx = db.transaction(() => {
      db.prepare(`
        INSERT INTO investigations (
          id, lab_id, title, summary, severity, status, resolution_summary,
          created_at, updated_at, closed_at
        ) VALUES (?, ?, ?, ?, ?, 'open', NULL, ?, ?, NULL)
      `).run(
        investigationId,
        resolvedLabId,
        redactString(input.title).trim().slice(0, 200),
        redactString(input.summary ?? '').trim().slice(0, 2000),
        severity,
        now,
        now,
      );

      this.appendTimelineEntry({
        investigationId,
        timestamp: now,
        entryKind: 'status-change',
        epistemicKind: 'analyst-conclusion',
        title: 'Investigation opened',
        detail: `Investigation "${input.title}" created by ${actor}.`,
        sourceRefId: investigationId,
        trustClassification: null,
      });

      if (initialAlert) {
        this.linkAlertWithinTx(investigationId, initialAlert);
      }

      for (const ev of initialEvents) {
        this.linkEventWithinTx(investigationId, ev);
      }
    });
    tx();

    this.audit.record({
      eventType: 'defensive.investigation_created',
      actor,
      labId: resolvedLabId,
      decision: 'info',
      outcome: 'created',
      message: `Opened investigation "${input.title}" (${investigationId}).`,
      metadata: {
        investigationId,
        initialAlertId: initialAlert?.id ?? null,
        initialEventCount: initialEvents.length,
      },
    });

    return this.getInvestigationDetail(investigationId);
  }

  private linkAlertWithinTx(investigationId: string, alert: DefensiveAlert): void {
    const db = this.database.getConnection();
    const res = db
      .prepare('INSERT OR IGNORE INTO investigation_alerts (investigation_id, alert_id, linked_at) VALUES (?, ?, ?)')
      .run(investigationId, alert.id, new Date().toISOString());

    if (res.changes > 0) {
      this.appendTimelineEntry({
        investigationId,
        timestamp: alert.lastSeenAt,
        entryKind: 'detection-alert',
        epistemicKind: 'inferred-correlation',
        title: `Alert linked: ${alert.ruleName}`,
        detail: alert.explanation,
        sourceRefId: alert.id,
        trustClassification: alert.trustClassification,
      });

      // Also link alert's underlying events into the timeline if present
      for (const evId of alert.eventIds) {
        const evRow = db
          .prepare('SELECT * FROM security_events WHERE id = ?')
          .get(evId) as Parameters<typeof mapSecurityEventRow>[0] | undefined;
        if (evRow) {
          this.linkEventWithinTx(investigationId, mapSecurityEventRow(evRow));
        }
      }
    }
  }

  private linkEventWithinTx(investigationId: string, event: SecurityEvent): void {
    const db = this.database.getConnection();
    const res = db
      .prepare('INSERT OR IGNORE INTO investigation_events (investigation_id, event_id, linked_at) VALUES (?, ?, ?)')
      .run(investigationId, event.id, new Date().toISOString());

    if (res.changes > 0) {
      this.appendTimelineEntry({
        investigationId,
        timestamp: event.eventTimestamp,
        entryKind: 'security-event',
        epistemicKind: 'observed-fact',
        title: `${event.sourceType}: ${event.category}`,
        detail: event.message,
        sourceRefId: event.id,
        trustClassification: event.trustClassification,
      });
    }
  }

  linkItem(rawInput: LinkInvestigationItemInput, actor = 'local-user'): InvestigationDetail {
    const input = LinkInvestigationItemInputSchema.parse(rawInput);
    const db = this.database.getConnection();
    const inv = db
      .prepare('SELECT * FROM investigations WHERE id = ?')
      .get(input.investigationId) as InvestigationRow | undefined;
    if (!inv) {
      throw new DefensiveError(
        'INVESTIGATION_NOT_FOUND',
        `Investigation "${input.investigationId}" was not found.`,
      );
    }

    let alertToLink: DefensiveAlert | null = null;
    if (input.alertId) {
      alertToLink = this.alertService.getAlert(input.alertId);
      if (!alertToLink) {
        throw new DefensiveError('ALERT_NOT_FOUND', `Alert "${input.alertId}" was not found.`);
      }
      if (alertToLink.labId !== inv.lab_id) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          'Cross-lab alert linking is prohibited; alert belongs to a different lab scope.',
        );
      }
    }

    let eventToLink: SecurityEvent | null = null;
    if (input.eventId) {
      const evRow = db
        .prepare('SELECT * FROM security_events WHERE id = ?')
        .get(input.eventId) as Parameters<typeof mapSecurityEventRow>[0] | undefined;
      if (!evRow) {
        throw new DefensiveError('DEFENSIVE_NOT_FOUND', `Event "${input.eventId}" was not found.`);
      }
      eventToLink = mapSecurityEventRow(evRow);
      if (eventToLink.labId !== inv.lab_id) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          'Cross-lab event linking is prohibited; event belongs to a different lab scope.',
        );
      }
    }

    const now = new Date().toISOString();
    const tx = db.transaction(() => {
      if (alertToLink) this.linkAlertWithinTx(inv.id, alertToLink);
      if (eventToLink) this.linkEventWithinTx(inv.id, eventToLink);
      db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    });
    tx();

    this.audit.record({
      eventType: 'defensive.investigation_updated',
      actor,
      labId: inv.lab_id,
      decision: 'info',
      outcome: 'linked',
      message: `Linked evidence item(s) to investigation "${inv.title}".`,
      metadata: {
        investigationId: inv.id,
        alertId: alertToLink?.id ?? null,
        eventId: eventToLink?.id ?? null,
      },
    });

    return this.getInvestigationDetail(inv.id);
  }

  addFinding(rawInput: AddInvestigationFindingInput, actor = 'local-user'): InvestigationDetail {
    const input = AddInvestigationFindingInputSchema.parse(rawInput);
    const db = this.database.getConnection();
    const inv = db
      .prepare('SELECT * FROM investigations WHERE id = ?')
      .get(input.investigationId) as InvestigationRow | undefined;
    if (!inv) {
      throw new DefensiveError(
        'INVESTIGATION_NOT_FOUND',
        `Investigation "${input.investigationId}" was not found.`,
      );
    }

    const linkedEventIds = input.linkedEventIds ?? [];
    for (const evId of linkedEventIds) {
      const evRow = db
        .prepare('SELECT lab_id FROM security_events WHERE id = ?')
        .get(evId) as { lab_id: string | null } | undefined;
      if (!evRow) {
        throw new DefensiveError('DEFENSIVE_NOT_FOUND', `Event "${evId}" was not found.`);
      }
      if (evRow.lab_id !== inv.lab_id) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          `Cannot reference event "${evId}" from a different lab scope.`,
        );
      }
    }

    const linkedAlertIds = input.linkedAlertIds ?? [];
    for (const alId of linkedAlertIds) {
      const al = this.alertService.getAlert(alId);
      if (!al) {
        throw new DefensiveError('ALERT_NOT_FOUND', `Alert "${alId}" was not found.`);
      }
      if (al.labId !== inv.lab_id) {
        throw new DefensiveError(
          'CROSS_LAB_LINK_DENIED',
          `Cannot reference alert "${alId}" from a different lab scope.`,
        );
      }
    }

    const findingId = generateSecureId('fnd');
    const now = new Date().toISOString();

    const tx = db.transaction(() => {
      db.prepare(`
        INSERT INTO investigation_findings (
          id, investigation_id, kind, title, summary,
          linked_event_ids_json, linked_alert_ids_json, author, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        findingId,
        inv.id,
        input.kind,
        redactString(input.title).trim().slice(0, 200),
        redactString(input.summary).trim().slice(0, 2000),
        JSON.stringify(linkedEventIds),
        JSON.stringify(linkedAlertIds),
        actor,
        now,
      );

      this.appendTimelineEntry({
        investigationId: inv.id,
        timestamp: now,
        entryKind: 'analyst-finding',
        epistemicKind: input.kind,
        title: input.title,
        detail: input.summary,
        sourceRefId: findingId,
        trustClassification: null,
      });

      db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    });
    tx();

    this.audit.record({
      eventType: 'defensive.finding_added',
      actor,
      labId: inv.lab_id,
      decision: 'info',
      outcome: 'recorded',
      message: `Added "${input.kind}" finding "${input.title}" to investigation "${inv.id}".`,
      metadata: { investigationId: inv.id, findingId, kind: input.kind },
    });

    return this.getInvestigationDetail(inv.id);
  }

  updateStatus(
    rawInput: UpdateInvestigationStatusInput,
    actor = 'local-user',
  ): InvestigationDetail {
    const input = UpdateInvestigationStatusInputSchema.parse(rawInput);
    const db = this.database.getConnection();
    const inv = db
      .prepare('SELECT * FROM investigations WHERE id = ?')
      .get(input.investigationId) as InvestigationRow | undefined;
    if (!inv) {
      throw new DefensiveError(
        'INVESTIGATION_NOT_FOUND',
        `Investigation "${input.investigationId}" was not found.`,
      );
    }

    const now = new Date().toISOString();
    const closedAt = input.status === 'closed' ? now : null;
    const resolutionSummary = input.resolutionSummary
      ? redactString(input.resolutionSummary).trim().slice(0, 1000)
      : inv.resolution_summary;

    const tx = db.transaction(() => {
      db.prepare(`
        UPDATE investigations
           SET status = ?,
               resolution_summary = ?,
               updated_at = ?,
               closed_at = ?
         WHERE id = ?
      `).run(input.status, resolutionSummary, now, closedAt, inv.id);

      this.appendTimelineEntry({
        investigationId: inv.id,
        timestamp: now,
        entryKind: 'status-change',
        epistemicKind: 'analyst-conclusion',
        title: `Investigation status -> ${input.status}`,
        detail: resolutionSummary ?? `Investigation transitioned from "${inv.status}" to "${input.status}".`,
        sourceRefId: inv.id,
        trustClassification: null,
      });
    });
    tx();

    this.audit.record({
      eventType: 'defensive.investigation_updated',
      actor,
      labId: inv.lab_id,
      decision: 'info',
      outcome: input.status,
      message: `Investigation "${inv.title}" updated to status "${input.status}".`,
      metadata: { investigationId: inv.id, fromStatus: inv.status, toStatus: input.status },
    });

    return this.getInvestigationDetail(inv.id);
  }

  getInvestigationDetail(investigationId: string): InvestigationDetail {
    const db = this.database.getConnection();
    const inv = db
      .prepare('SELECT * FROM investigations WHERE id = ?')
      .get(investigationId) as InvestigationRow | undefined;
    if (!inv) {
      throw new DefensiveError(
        'INVESTIGATION_NOT_FOUND',
        `Investigation "${investigationId}" was not found.`,
      );
    }

    const summary = this.summarizeRow(inv);
    const alertIdRows = db
      .prepare('SELECT alert_id FROM investigation_alerts WHERE investigation_id = ?')
      .all(inv.id) as Array<{ alert_id: string }>;
    const alerts = alertIdRows
      .map((r) => this.alertService.getAlert(r.alert_id))
      .filter((a): a is DefensiveAlert => a !== null);

    const eventRows = db
      .prepare(
        `SELECT se.*
           FROM security_events se
           INNER JOIN investigation_events ie ON ie.event_id = se.id
          WHERE ie.investigation_id = ?
          ORDER BY se.event_timestamp ASC`,
      )
      .all(inv.id) as Parameters<typeof mapSecurityEventRow>[0][];
    const events = eventRows.map(mapSecurityEventRow);

    const findingRows = db
      .prepare(
        'SELECT * FROM investigation_findings WHERE investigation_id = ? ORDER BY created_at ASC',
      )
      .all(inv.id) as FindingRow[];
    const findings: InvestigationFinding[] = findingRows.map((r) => ({
      id: r.id,
      investigationId: r.investigation_id,
      kind: r.kind,
      title: r.title,
      summary: r.summary,
      linkedEventIds: JSON.parse(r.linked_event_ids_json) as string[],
      linkedAlertIds: JSON.parse(r.linked_alert_ids_json) as string[],
      author: r.author,
      createdAt: r.created_at,
    }));

    const correlations = buildEntityCorrelations(events, alerts);

    const timelineRows = db
      .prepare(
        'SELECT * FROM incident_timeline_entries WHERE investigation_id = ? ORDER BY timestamp ASC, id ASC',
      )
      .all(inv.id) as TimelineRow[];
    const timeline: IncidentTimelineEntry[] = timelineRows.map((r) => ({
      id: r.id,
      investigationId: r.investigation_id,
      timestamp: r.timestamp,
      entryKind: r.entry_kind,
      epistemicKind: r.epistemic_kind,
      title: r.title,
      detail: r.detail,
      sourceRefId: r.source_ref_id,
      trustClassification: r.trust_classification,
    }));

    return {
      ...summary,
      alerts,
      events,
      findings,
      correlations,
      timeline,
    };
  }
}
