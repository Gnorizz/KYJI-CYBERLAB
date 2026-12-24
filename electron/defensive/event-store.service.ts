import type {
  PinEventInput,
  SecurityEvent,
  SecurityEventPage,
  SecurityEventQuery,
} from '@shared/contracts/defensive';
import type { DatabaseService } from '../services/database.service';

export const DEFAULT_EVENT_RETENTION_CEILING = 5000;

interface SecurityEventRow {
  id: string;
  scope_key: string;
  lab_id: string | null;
  target_id: string | null;
  collection_run_id: string | null;
  source_type: SecurityEvent['sourceType'];
  source_ref: string;
  event_timestamp: string;
  timestamp_valid: number;
  ingested_at: string;
  severity: SecurityEvent['severity'];
  category: SecurityEvent['category'];
  actor_user: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  destination_port: number | null;
  protocol: string | null;
  process_name: string | null;
  http_method: string | null;
  http_path: string | null;
  http_status: number | null;
  dns_query: string | null;
  action_outcome: string | null;
  message: string;
  raw_excerpt: string;
  normalized_attributes_json: string;
  trust_classification: SecurityEvent['trustClassification'];
  content_hash: string;
  fingerprint: string;
  redacted: number;
  pinned_for_investigation: number;
}

export function mapSecurityEventRow(row: SecurityEventRow): SecurityEvent {
  let normalizedAttributes: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(row.normalized_attributes_json) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      normalizedAttributes = parsed as Record<string, unknown>;
    }
  } catch {
    normalizedAttributes = {};
  }

  return {
    id: row.id,
    labId: row.lab_id,
    targetId: row.target_id,
    collectionRunId: row.collection_run_id,
    sourceType: row.source_type,
    sourceRef: row.source_ref,
    eventTimestamp: row.event_timestamp,
    timestampValid: row.timestamp_valid === 1,
    ingestedAt: row.ingested_at,
    severity: row.severity,
    category: row.category,
    actorUser: row.actor_user,
    sourceIp: row.source_ip,
    destinationIp: row.destination_ip,
    destinationPort: row.destination_port,
    protocol: row.protocol,
    processName: row.process_name,
    httpMethod: row.http_method,
    httpPath: row.http_path,
    httpStatus: row.http_status,
    dnsQuery: row.dns_query,
    actionOutcome: row.action_outcome,
    message: row.message,
    rawExcerpt: row.raw_excerpt,
    normalizedAttributes,
    trustClassification: row.trust_classification,
    contentHash: row.content_hash,
    fingerprint: row.fingerprint,
    redacted: row.redacted === 1,
    pinnedForInvestigation: row.pinned_for_investigation === 1,
  };
}

export interface PersistEventsResult {
  readonly insertedCount: number;
  readonly deduplicatedCount: number;
  readonly prunedCount: number;
}

/**
 * Bounded, parameterized SQLite store for normalized SecurityEvents.
 *
 * - Enforces deduplication via unique `(scope_key, fingerprint)` key.
 * - Enforces bounded retention ceiling while NEVER deleting pinned events or
 *   events linked to active/historical investigations.
 */
export class SecurityEventStore {
  private readonly database: DatabaseService;
  readonly retentionCeiling: number;

  constructor(database: DatabaseService, retentionCeiling = DEFAULT_EVENT_RETENTION_CEILING) {
    this.database = database;
    this.retentionCeiling = Math.max(20, retentionCeiling);
  }

  persistBatch(events: readonly SecurityEvent[]): PersistEventsResult {
    const db = this.database.getConnection();
    let insertedCount = 0;
    let deduplicatedCount = 0;
    let prunedCount = 0;

    const insertStmt = db.prepare(`
      INSERT OR IGNORE INTO security_events (
        id, scope_key, lab_id, target_id, collection_run_id, source_type, source_ref,
        event_timestamp, timestamp_valid, ingested_at, severity, category,
        actor_user, source_ip, destination_ip, destination_port, protocol, process_name,
        http_method, http_path, http_status, dns_query, action_outcome,
        message, raw_excerpt, normalized_attributes_json, trust_classification,
        content_hash, fingerprint, redacted, pinned_for_investigation
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const tx = db.transaction(() => {
      for (const ev of events) {
        const scopeKey = ev.labId ?? 'fixture-workspace';
        const info = insertStmt.run(
          ev.id,
          scopeKey,
          ev.labId,
          ev.targetId,
          ev.collectionRunId,
          ev.sourceType,
          ev.sourceRef,
          ev.eventTimestamp,
          ev.timestampValid ? 1 : 0,
          ev.ingestedAt,
          ev.severity,
          ev.category,
          ev.actorUser,
          ev.sourceIp,
          ev.destinationIp,
          ev.destinationPort,
          ev.protocol,
          ev.processName,
          ev.httpMethod,
          ev.httpPath,
          ev.httpStatus,
          ev.dnsQuery,
          ev.actionOutcome,
          ev.message,
          ev.rawExcerpt,
          JSON.stringify(ev.normalizedAttributes),
          ev.trustClassification,
          ev.contentHash,
          ev.fingerprint,
          ev.redacted ? 1 : 0,
          ev.pinnedForInvestigation ? 1 : 0,
        );
        if (info.changes > 0) {
          insertedCount += 1;
        } else {
          deduplicatedCount += 1;
        }
      }

      // Bounded retention enforcement: prune oldest UNPINNED, UNLINKED events above ceiling.
      const totalRow = db.prepare('SELECT COUNT(*) AS cnt FROM security_events').get() as {
        cnt: number;
      };
      const excess = totalRow.cnt - this.retentionCeiling;
      if (excess > 0) {
        const pruneInfo = db
          .prepare(
            `DELETE FROM security_events
              WHERE id IN (
                SELECT se.id
                  FROM security_events se
                 WHERE se.pinned_for_investigation = 0
                   AND NOT EXISTS (
                     SELECT 1 FROM investigation_events ie WHERE ie.event_id = se.id
                   )
                   AND NOT EXISTS (
                     SELECT 1
                       FROM defensive_alert_events dae
                       JOIN investigation_alerts ia ON ia.alert_id = dae.alert_id
                      WHERE dae.event_id = se.id
                   )
                 ORDER BY se.ingested_at ASC, se.rowid ASC
                 LIMIT ?
              )`,
          )
          .run(excess);
        prunedCount = pruneInfo.changes;
      }
    });

    tx();

    return { insertedCount, deduplicatedCount, prunedCount };
  }

  queryEvents(query?: SecurityEventQuery): SecurityEventPage {
    const db = this.database.getConnection();
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (query?.labId) {
      conditions.push('lab_id = ?');
      params.push(query.labId);
    }
    if (query?.targetId) {
      conditions.push('target_id = ?');
      params.push(query.targetId);
    }
    if (query?.sourceType) {
      conditions.push('source_type = ?');
      params.push(query.sourceType);
    }
    if (query?.category) {
      conditions.push('category = ?');
      params.push(query.category);
    }
    if (query?.severity) {
      conditions.push('severity = ?');
      params.push(query.severity);
    }
    if (query?.trustClassification) {
      conditions.push('trust_classification = ?');
      params.push(query.trustClassification);
    }
    if (query?.pinnedOnly) {
      conditions.push('pinned_for_investigation = 1');
    }
    if (query?.fromTimestamp) {
      conditions.push('event_timestamp >= ?');
      params.push(query.fromTimestamp);
    }
    if (query?.toTimestamp) {
      conditions.push('event_timestamp <= ?');
      params.push(query.toTimestamp);
    }
    if (query?.search && query.search.trim().length > 0) {
      const escaped = query.search.trim().replace(/[\\%_]/g, '\\$&');
      const likePattern = `%${escaped}%`;
      conditions.push(
        "(message LIKE ? ESCAPE '\\' OR COALESCE(source_ip, '') LIKE ? ESCAPE '\\' OR COALESCE(destination_ip, '') LIKE ? ESCAPE '\\' OR COALESCE(actor_user, '') LIKE ? ESCAPE '\\' OR COALESCE(http_path, '') LIKE ? ESCAPE '\\' OR COALESCE(dns_query, '') LIKE ? ESCAPE '\\' OR source_ref LIKE ? ESCAPE '\\')",
      );
      for (let i = 0; i < 7; i++) params.push(likePattern);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const limit = Math.min(Math.max(query?.limit ?? 50, 1), 200);
    const offset = Math.max(query?.offset ?? 0, 0);

    const countRow = db
      .prepare(`SELECT COUNT(*) AS cnt FROM security_events ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = db
      .prepare(
        `SELECT * FROM security_events
          ${whereClause}
          ORDER BY event_timestamp DESC, ingested_at DESC, rowid DESC
          LIMIT ? OFFSET ?`,
      )
      .all(...params, limit, offset) as SecurityEventRow[];

    const items = rows.map(mapSecurityEventRow);
    return {
      items,
      totalCount: countRow.cnt,
      limit,
      offset,
      hasMore: offset + items.length < countRow.cnt,
    };
  }

  getEvent(eventId: string): SecurityEvent | null {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM security_events WHERE id = ?')
      .get(eventId) as SecurityEventRow | undefined;
    return row ? mapSecurityEventRow(row) : null;
  }

  setPinned(input: PinEventInput): SecurityEvent | null {
    const db = this.database.getConnection();
    const existing = this.getEvent(input.eventId);
    if (!existing) return null;
    db.prepare('UPDATE security_events SET pinned_for_investigation = ? WHERE id = ?').run(
      input.pinned ? 1 : 0,
      input.eventId,
    );
    return this.getEvent(input.eventId);
  }

  listRecentForDetection(labId?: string, limit = 1000): SecurityEvent[] {
    const db = this.database.getConnection();
    const bounded = Math.min(Math.max(limit, 1), 2000);
    const rows = labId
      ? (db
          .prepare(
            `SELECT * FROM security_events
              WHERE lab_id = ?
              ORDER BY event_timestamp ASC, rowid ASC
              LIMIT ?`,
          )
          .all(labId, bounded) as SecurityEventRow[])
      : (db
          .prepare(
            `SELECT * FROM security_events
              ORDER BY event_timestamp ASC, rowid ASC
              LIMIT ?`,
          )
          .all(bounded) as SecurityEventRow[]);
    return rows.map(mapSecurityEventRow);
  }
}
