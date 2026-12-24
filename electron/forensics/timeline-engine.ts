import { randomUUID } from 'node:crypto';
import {
  FORENSIC_LIMITS,
  type ConfidenceLevel,
  type EpistemicClass,
  type ForensicCorrelationRecord,
  type TimelineEventRecord,
} from '@shared/contracts/forensics';
import type { DatabaseService } from '../services/database.service';
import type { SecurityAuditService } from '../execution/audit.service';
import { redactSecretsText } from '../security/redaction';

export interface ParsedTimestampResult {
  original: string | null;
  normalized: string | null;
  confidence: TimelineEventRecord['timestampConfidence'];
  clockNote: string | null;
}

/**
 * Normalizes timestamps strictly without inventing missing times or hiding timezone ambiguity.
 */
export function normalizeTimestamp(raw: string | null | undefined): ParsedTimestampResult {
  if (!raw || raw.trim().length === 0) {
    return {
      original: null,
      normalized: null,
      confidence: 'missing',
      clockNote: 'No timestamp present in source record; ordering places undated entries last.',
    };
  }
  const s = raw.trim();
  const hasUtc = /Z$/i.test(s);
  const hasOffset = /[+-]\d{2}:?\d{2}$/.test(s);
  const parsed = Date.parse(s);
  if (!Number.isNaN(parsed)) {
    if (hasUtc) {
      return { original: s, normalized: new Date(parsed).toISOString(), confidence: 'exact-utc', clockNote: null };
    }
    if (hasOffset) {
      return {
        original: s,
        normalized: new Date(parsed).toISOString(),
        confidence: 'converted-offset',
        clockNote: 'Converted from explicit timezone offset to UTC.',
      };
    }
    return {
      original: s,
      normalized: new Date(parsed).toISOString(),
      confidence: 'local-assumed',
      clockNote: 'Source timestamp lacked timezone offset; assumed UTC for display ordering — verify host clock.',
    };
  }

  return {
    original: s,
    normalized: null,
    confidence: 'ambiguous',
    clockNote: 'Timestamp format is incomplete or ambiguous (missing year/timezone). Original value preserved.',
  };
}

interface TimelineRow {
  id: string;
  case_id: string;
  evidence_id: string | null;
  source_type: TimelineEventRecord['sourceType'];
  target_host: string | null;
  category: string;
  summary: string;
  original_timestamp: string | null;
  normalized_timestamp: string | null;
  timestamp_confidence: TimelineEventRecord['timestampConfidence'];
  clock_note: string | null;
  epistemic_class: EpistemicClass;
  confidence: ConfidenceLevel;
  group_key: string | null;
  analyst_note: string;
  created_at: string;
}

interface CorrRow {
  id: string;
  case_id: string;
  correlation_type: ForensicCorrelationRecord['correlationType'];
  entity_value: string;
  from_ref_type: string;
  from_ref_id: string;
  to_ref_type: string;
  to_ref_id: string;
  explanation: string;
  confidence: ConfidenceLevel;
  epistemic_class: EpistemicClass;
  created_at: string;
}

export class ForensicTimelineEngine {
  private readonly database: DatabaseService;
  private readonly audit: SecurityAuditService;

  constructor(database: DatabaseService, audit: SecurityAuditService) {
    this.database = database;
    this.audit = audit;
  }

  addEvent(params: {
    caseId: string;
    evidenceId?: string | null;
    sourceType: TimelineEventRecord['sourceType'];
    targetHost?: string | null;
    category: string;
    summary: string;
    originalTimestamp?: string | null;
    epistemicClass: EpistemicClass;
    confidence?: ConfidenceLevel;
    groupKey?: string | null;
    analystNote?: string;
    dedupKey?: string;
  }): boolean {
    const db = this.database.getConnection();
    const countRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM forensic_timeline_events WHERE case_id = ?')
      .get(params.caseId) as { cnt: number };
    if (countRow.cnt >= FORENSIC_LIMITS.maxTimelineEventsPerCase) return false;

    const ts = normalizeTimestamp(params.originalTimestamp);
    const id = `tl-${randomUUID()}`;
    const now = new Date().toISOString();
    const res = db
      .prepare(
        `INSERT OR IGNORE INTO forensic_timeline_events (
          id, case_id, evidence_id, source_type, target_host, category, summary,
          original_timestamp, normalized_timestamp, timestamp_confidence, clock_note,
          epistemic_class, confidence, group_key, analyst_note, dedup_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.caseId,
        params.evidenceId ?? null,
        params.sourceType,
        params.targetHost ?? null,
        params.category,
        redactSecretsText(params.summary.slice(0, 600)),
        ts.original,
        ts.normalized,
        ts.confidence,
        ts.clockNote,
        params.epistemicClass,
        params.confidence ?? 'medium',
        params.groupKey ?? null,
        redactSecretsText(params.analystNote ?? ''),
        params.dedupKey ?? id,
        now,
      );
    return res.changes > 0;
  }

  /**
   * Rebuilds/augments the case timeline from preserved evidence, parsed PCAP
   * sessions, file analysis timestamps, and linked Phase 6 telemetry, then
   * derives deterministic cross-host correlation links.
   */
  rebuildTimelineAndCorrelations(caseId: string, actor: string): {
    addedEvents: number;
    addedCorrelations: number;
    timeline: TimelineEventRecord[];
    correlations: ForensicCorrelationRecord[];
  } {
    const db = this.database.getConnection();
    const caseRow = db
      .prepare('SELECT id, lab_id FROM forensic_cases WHERE id = ?')
      .get(caseId) as { id: string; lab_id: string | null } | undefined;
    if (!caseRow) {
      return { addedEvents: 0, addedCorrelations: 0, timeline: [], correlations: [] };
    }

    let addedEvents = 0;

    // 1. Evidence acquisition / preservation records
    const evRows = db
      .prepare(
        `SELECT id, original_filename, source_identifier, source_target_id, origin_class,
                epistemic_class, source_timestamp, collected_at, text_preview, recognized_type
         FROM forensic_evidence WHERE case_id = ?`,
      )
      .all(caseId) as {
      id: string;
      original_filename: string | null;
      source_identifier: string;
      source_target_id: string | null;
      origin_class: string;
      epistemic_class: EpistemicClass;
      source_timestamp: string | null;
      collected_at: string;
      text_preview: string | null;
      recognized_type: string;
    }[];

    for (const ev of evRows) {
      const label = ev.original_filename ?? ev.source_identifier;
      if (
        this.addEvent({
          caseId,
          evidenceId: ev.id,
          sourceType: 'acquisition',
          targetHost: ev.source_target_id,
          category: 'evidence-preserved',
          summary: `Preserved ${ev.recognized_type} artefact "${label}" (${ev.origin_class}).`,
          originalTimestamp: ev.source_timestamp ?? ev.collected_at,
          epistemicClass: 'observed-fact',
          confidence: 'high',
          groupKey: ev.source_target_id ?? 'case-intake',
          dedupKey: `ev:${ev.id}`,
        })
      ) {
        addedEvents++;
      }

      // Extract bounded structured log/JSONL lines with explicit timestamps
      if (ev.text_preview) {
        const lines = ev.text_preview.split(/\r?\n/).filter((l) => l.trim().length > 0).slice(0, 40);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]!;
          const isoMatch = /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/.exec(line);
          if (!isoMatch) continue;
          let summary = line;
          let targetHost: string | null = ev.source_target_id;
          let category = /(auth|login|ssh|sudo|logon|mfa|token)/i.test(label + line) ? 'authentication' : 'system-activity';
          let sourceType: TimelineEventRecord['sourceType'] =
            category === 'authentication' ? 'auth-log' : 'system-log';

          if (line.trimStart().startsWith('{')) {
            try {
              const obj = JSON.parse(line) as Record<string, unknown>;
              if (typeof obj['host'] === 'string') targetHost = obj['host'];
              if (typeof obj['message'] === 'string') summary = obj['message'];
              if (typeof obj['category'] === 'string') category = obj['category'];
              if (typeof obj['event'] === 'string' && !summary) summary = obj['event'];
            } catch {
              // Keep raw line
            }
          }
          if (
            this.addEvent({
              caseId,
              evidenceId: ev.id,
              sourceType,
              targetHost,
              category,
              summary: summary.slice(0, 420),
              originalTimestamp: isoMatch[0],
              epistemicClass: 'parsed-fact',
              confidence: 'medium',
              groupKey: targetHost ?? label,
              dedupKey: `line:${ev.id}:${i}`,
            })
          ) {
            addedEvents++;
          }
        }
      }
    }

    // 2. Parsed PCAP network sessions
    const sessions = db
      .prepare(
        `SELECT s.id, c.evidence_id, s.protocol, s.src_ip, s.src_port, s.dst_ip, s.dst_port,
                s.packet_count, s.first_seen, s.dns_queries_json, s.http_summaries_json, s.tls_sni_json
         FROM forensic_network_sessions s
         JOIN forensic_network_captures c ON c.id = s.capture_id
         WHERE s.case_id = ?`,
      )
      .all(caseId) as {
      id: string;
      evidence_id: string;
      protocol: string;
      src_ip: string;
      src_port: number | null;
      dst_ip: string;
      dst_port: number | null;
      packet_count: number;
      first_seen: string | null;
      dns_queries_json: string;
      http_summaries_json: string;
      tls_sni_json: string;
    }[];

    for (const sess of sessions) {
      const dns = JSON.parse(sess.dns_queries_json) as string[];
      const http = JSON.parse(sess.http_summaries_json) as string[];
      const sni = JSON.parse(sess.tls_sni_json) as string[];
      const detail =
        dns.length > 0
          ? `DNS query ${dns[0]}`
          : http.length > 0
            ? http[0]!
            : sni.length > 0
              ? `TLS SNI ${sni[0]}`
              : `${sess.packet_count} packet(s)`;
      if (
        this.addEvent({
          caseId,
          evidenceId: sess.evidence_id,
          sourceType:
            sess.protocol === 'DNS'
              ? 'dns-activity'
              : sess.protocol === 'HTTP'
                ? 'http-activity'
                : 'network-capture',
          targetHost: sess.dst_ip,
          category: `network-${sess.protocol.toLowerCase()}`,
          summary: `${sess.protocol} ${sess.src_ip}:${sess.src_port ?? '-'} -> ${sess.dst_ip}:${sess.dst_port ?? '-'} (${detail})`,
          originalTimestamp: sess.first_seen,
          epistemicClass: 'parsed-fact',
          confidence: sess.first_seen ? 'high' : 'low',
          groupKey: `${sess.src_ip}->${sess.dst_ip}`,
          dedupKey: `sess:${sess.id}`,
        })
      ) {
        addedEvents++;
      }
    }

    // 3. Deterministic cross-source correlation links from IOC matches & shared IPs
    let addedCorrelations = 0;
    const now = new Date().toISOString();
    const insertCorr = db.prepare(
      `INSERT OR IGNORE INTO forensic_correlations (
        id, case_id, correlation_type, entity_value, from_ref_type, from_ref_id,
        to_ref_type, to_ref_id, explanation, confidence, epistemic_class, dedup_key, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const matchesByIoc = db
      .prepare(
        `SELECT m.ioc_id, i.ioc_type, i.value, m.evidence_id
         FROM forensic_ioc_matches m
         JOIN forensic_iocs i ON i.id = m.ioc_id
         WHERE m.case_id = ?`,
      )
      .all(caseId) as { ioc_id: string; ioc_type: string; value: string; evidence_id: string }[];

    const grouped = new Map<string, { iocType: string; value: string; evidenceIds: string[] }>();
    for (const m of matchesByIoc) {
      const entry = grouped.get(m.ioc_id) ?? { iocType: m.ioc_type, value: m.value, evidenceIds: [] };
      if (!entry.evidenceIds.includes(m.evidence_id)) entry.evidenceIds.push(m.evidence_id);
      grouped.set(m.ioc_id, entry);
    }

    for (const [iocId, group] of grouped.entries()) {
      if (group.evidenceIds.length < 2) continue;
      for (let i = 0; i < group.evidenceIds.length - 1; i++) {
        const a = group.evidenceIds[i]!;
        const b = group.evidenceIds[i + 1]!;
        const cType: ForensicCorrelationRecord['correlationType'] =
          group.iocType === 'ipv4' || group.iocType === 'ipv6'
            ? 'shared-ip'
            : group.iocType === 'domain' || group.iocType === 'url'
              ? 'shared-domain'
              : group.iocType === 'sha256' || group.iocType === 'sha1' || group.iocType === 'md5'
                ? 'shared-hash'
                : group.iocType === 'email'
                  ? 'shared-account'
                  : 'evidence-chain';
        const dedup = `ioc:${iocId}:${a}:${b}`;
        const info = insertCorr.run(
          `corr-${randomUUID()}`,
          caseId,
          cType,
          group.value,
          'evidence',
          a,
          'evidence',
          b,
          `Indicator "${group.value}" (${group.iocType}) appears in both artefacts. Shared occurrence warrants review; correlation alone does not prove causality.`,
          'medium',
          'derived-finding',
          dedup,
          now,
        );
        if (info.changes > 0) addedCorrelations++;
      }
    }

    // 4. Cross-host network flow correlations
    for (const sess of sessions.slice(0, 60)) {
      if (sess.src_ip === sess.dst_ip || sess.src_ip === 'layer2') continue;
      const dedup = `flow:${sess.protocol}:${sess.src_ip}:${sess.dst_ip}`;
      const info = insertCorr.run(
        `corr-${randomUUID()}`,
        caseId,
        'cross-host-flow',
        `${sess.src_ip} -> ${sess.dst_ip}`,
        'host',
        sess.src_ip,
        'host',
        sess.dst_ip,
        `Observed ${sess.protocol} packet exchange between ${sess.src_ip} and ${sess.dst_ip} (${sess.packet_count} packet(s)).`,
        'high',
        'parsed-fact',
        dedup,
        now,
      );
      if (info.changes > 0) addedCorrelations++;
    }

    this.audit.record({
      eventType: 'forensic.timeline_built',
      actor,
      labId: caseRow.lab_id,
      decision: 'allow',
      outcome: 'completed',
      message: `Rebuilt timeline for case ${caseId}: +${addedEvents} event(s), +${addedCorrelations} correlation(s).`,
      metadata: { caseId, addedEvents, addedCorrelations },
    });

    return {
      addedEvents,
      addedCorrelations,
      timeline: this.listTimeline(caseId),
      correlations: this.listCorrelations(caseId),
    };
  }

  listTimeline(caseId: string): TimelineEventRecord[] {
    const rows = this.database
      .getConnection()
      .prepare(
        `SELECT * FROM forensic_timeline_events
         WHERE case_id = ?
         ORDER BY CASE WHEN normalized_timestamp IS NULL THEN 1 ELSE 0 END,
                  normalized_timestamp ASC, created_at ASC`,
      )
      .all(caseId) as TimelineRow[];
    return rows.map((r) => ({
      id: r.id,
      caseId: r.case_id,
      evidenceId: r.evidence_id,
      sourceType: r.source_type,
      targetHost: r.target_host,
      category: r.category,
      summary: r.summary,
      originalTimestamp: r.original_timestamp,
      normalizedTimestamp: r.normalized_timestamp,
      timestampConfidence: r.timestamp_confidence,
      clockNote: r.clock_note,
      epistemicClass: r.epistemic_class,
      confidence: r.confidence,
      groupKey: r.group_key,
      analystNote: r.analyst_note,
      createdAt: r.created_at,
    }));
  }

  listCorrelations(caseId: string): ForensicCorrelationRecord[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_correlations WHERE case_id = ? ORDER BY created_at DESC')
      .all(caseId) as CorrRow[];
    return rows.map((r) => ({
      id: r.id,
      caseId: r.case_id,
      correlationType: r.correlation_type,
      entityValue: r.entity_value,
      fromRefType: r.from_ref_type,
      fromRefId: r.from_ref_id,
      toRefType: r.to_ref_type,
      toRefId: r.to_ref_id,
      explanation: r.explanation,
      confidence: r.confidence,
      epistemicClass: r.epistemic_class,
      createdAt: r.created_at,
    }));
  }
}
