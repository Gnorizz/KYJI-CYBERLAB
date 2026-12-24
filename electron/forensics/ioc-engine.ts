import { randomUUID } from 'node:crypto';
import {
  FORENSIC_LIMITS,
  type ConfidenceLevel,
  type EpistemicClass,
  type IocClassification,
  type IocMatchRecord,
  type IocRecord,
  type IocType,
} from '@shared/contracts/forensics';
import type { DatabaseService } from '../services/database.service';
import type { SecurityAuditService } from '../execution/audit.service';
import { redactSecretsText } from '../security/redaction';
import { ForensicError } from './errors';

/**
 * Provider interface for future external threat-intelligence enrichment.
 * Phase 8 ships ZERO external network queries or evidence uploads.
 */
export interface ThreatIntelProvider {
  readonly id: string;
  readonly displayName: string;
  readonly enabled: boolean;
  lookup(iocType: IocType, value: string): Promise<{ available: boolean; note: string }>;
}

export class OfflineThreatIntelProvider implements ThreatIntelProvider {
  readonly id = 'offline-local';
  readonly displayName = 'Local Offline IOC Engine';
  readonly enabled = false;

  async lookup(): Promise<{ available: boolean; note: string }> {
    return {
      available: false,
      note: 'External threat-intelligence feeds are disabled. Lab evidence is never transmitted outside this workstation.',
    };
  }
}

interface IocRow {
  id: string;
  case_id: string;
  ioc_type: IocType;
  value: string;
  normalized_value: string;
  classification: IocClassification;
  confidence: ConfidenceLevel;
  provenance: string;
  epistemic_class: EpistemicClass;
  source_evidence_id: string | null;
  notes: string;
  created_at: string;
}

interface IocMatchRow {
  id: string;
  case_id: string;
  ioc_id: string;
  ioc_type: IocType;
  ioc_value: string;
  evidence_id: string;
  evidence_label: string;
  match_field: string;
  snippet: string;
  explanation: string;
  created_at: string;
}

function normalizeIocValue(iocType: IocType, raw: string): string {
  const trimmed = raw.trim();
  if (iocType === 'domain' || iocType === 'hostname' || iocType === 'email' || iocType === 'sha256' || iocType === 'sha1' || iocType === 'md5') {
    return trimmed.toLowerCase();
  }
  return trimmed;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export class ForensicIocEngine {
  private readonly database: DatabaseService;
  private readonly audit: SecurityAuditService;

  constructor(database: DatabaseService, audit: SecurityAuditService) {
    this.database = database;
    this.audit = audit;
  }

  createIoc(params: {
    caseId: string;
    iocType: IocType;
    value: string;
    classification?: IocClassification;
    confidence?: ConfidenceLevel;
    provenance: string;
    epistemicClass?: EpistemicClass;
    sourceEvidenceId?: string | null;
    notes?: string;
    actor: string;
  }): IocRecord {
    const db = this.database.getConnection();
    const caseExists = db
      .prepare('SELECT id FROM forensic_cases WHERE id = ?')
      .get(params.caseId) as { id: string } | undefined;
    if (!caseExists) {
      throw new ForensicError('FORENSIC_CASE_NOT_FOUND', `Investigation case "${params.caseId}" was not found.`);
    }

    if (params.sourceEvidenceId) {
      const ev = db
        .prepare('SELECT case_id FROM forensic_evidence WHERE id = ?')
        .get(params.sourceEvidenceId) as { case_id: string } | undefined;
      if (!ev || ev.case_id !== params.caseId) {
        throw new ForensicError(
          'FORENSIC_CROSS_CASE_DENIED',
          `Source evidence "${params.sourceEvidenceId}" does not belong to case "${params.caseId}".`,
        );
      }
    }

    const normalized = normalizeIocValue(params.iocType, params.value);
    const existing = db
      .prepare('SELECT * FROM forensic_iocs WHERE case_id = ? AND ioc_type = ? AND normalized_value = ?')
      .get(params.caseId, params.iocType, normalized) as IocRow | undefined;
    if (existing) {
      return this.mapIocRow(existing);
    }

    const countRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM forensic_iocs WHERE case_id = ?')
      .get(params.caseId) as { cnt: number };
    if (countRow.cnt >= FORENSIC_LIMITS.maxIocsPerCase) {
      throw new ForensicError('RESOURCE_LIMIT_EXCEEDED', `Case IOC limit (${FORENSIC_LIMITS.maxIocsPerCase}) reached.`);
    }

    const id = `ioc-${randomUUID()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO forensic_iocs (
        id, case_id, ioc_type, value, normalized_value, classification,
        confidence, provenance, epistemic_class, source_evidence_id, notes, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      params.caseId,
      params.iocType,
      params.value.trim(),
      normalized,
      params.classification ?? 'unclassified',
      params.confidence ?? 'medium',
      params.provenance,
      params.epistemicClass ?? 'observed-fact',
      params.sourceEvidenceId ?? null,
      redactSecretsText(params.notes ?? ''),
      now,
    );

    this.audit.record({
      eventType: 'forensic.ioc_created',
      actor: params.actor,
      decision: 'allow',
      outcome: 'created',
      message: `Recorded IOC (${params.iocType}: ${params.value.trim().slice(0, 80)}) in case ${params.caseId}.`,
      metadata: { caseId: params.caseId, iocId: id, iocType: params.iocType },
    });

    const row = db.prepare('SELECT * FROM forensic_iocs WHERE id = ?').get(id) as IocRow;
    return this.mapIocRow(row);
  }

  /**
   * Deterministically correlates every IOC in a case against preserved evidence
   * text previews, SHA-256 digests, filenames, file analysis excerpts, and
   * parsed PCAP network sessions. A match indicates string/field presence only —
   * never asserts maliciousness automatically.
   */
  correlateCaseIocs(caseId: string, actor: string): { matchCount: number; matches: IocMatchRecord[] } {
    const db = this.database.getConnection();
    const iocs = this.listIocs(caseId);
    const evRows = db
      .prepare('SELECT id, original_filename, source_identifier, sha256, text_preview FROM forensic_evidence WHERE case_id = ?')
      .all(caseId) as { id: string; original_filename: string | null; source_identifier: string; sha256: string; text_preview: string | null }[];

    const sessRows = db
      .prepare(
        `SELECT s.id, c.evidence_id, s.src_ip, s.dst_ip, s.dns_queries_json, s.dns_answers_json,
                s.http_summaries_json, s.tls_sni_json
         FROM forensic_network_sessions s
         JOIN forensic_network_captures c ON c.id = s.capture_id
         WHERE s.case_id = ?`,
      )
      .all(caseId) as {
      id: string;
      evidence_id: string;
      src_ip: string;
      dst_ip: string;
      dns_queries_json: string;
      dns_answers_json: string;
      http_summaries_json: string;
      tls_sni_json: string;
    }[];

    let newMatches = 0;
    const now = new Date().toISOString();

    const insertMatch = db.prepare(
      `INSERT OR IGNORE INTO forensic_ioc_matches (
        id, case_id, ioc_id, evidence_id, match_field, snippet, explanation, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const ioc of iocs) {
      const needle = ioc.normalizedValue;
      const boundaryRe = new RegExp(`(?:^|[^a-zA-Z0-9._-])${escapeRegExp(needle)}(?:$|[^a-zA-Z0-9._-])`, 'i');

      for (const ev of evRows) {
        if (ioc.iocType === 'sha256' && ev.sha256.toLowerCase() === needle) {
          const info = insertMatch.run(
            `iocm-${randomUUID()}`,
            caseId,
            ioc.id,
            ev.id,
            'evidence.sha256',
            ev.sha256,
            `Exact SHA-256 digest match against preserved artefact "${ev.original_filename ?? ev.source_identifier}". Match confirms identical bytes, not intent.`,
            now,
          );
          if (info.changes > 0) newMatches++;
        }

        if (ioc.iocType === 'filename' && ev.original_filename?.toLowerCase().includes(needle)) {
          const info = insertMatch.run(
            `iocm-${randomUUID()}`,
            caseId,
            ioc.id,
            ev.id,
            'evidence.filename',
            ev.original_filename,
            `Filename substring match on "${ev.original_filename}". Review provenance before treating as related.`,
            now,
          );
          if (info.changes > 0) newMatches++;
        }

        if (ev.text_preview && boundaryRe.test(ev.text_preview)) {
          const idx = ev.text_preview.toLowerCase().indexOf(needle);
          const snippet =
            idx >= 0
              ? redactSecretsText(ev.text_preview.slice(Math.max(0, idx - 32), idx + needle.length + 48).replace(/\s+/g, ' '))
              : needle;
          const info = insertMatch.run(
            `iocm-${randomUUID()}`,
            caseId,
            ioc.id,
            ev.id,
            'evidence.content',
            snippet,
            `Deterministic token match for ${ioc.iocType} "${ioc.value}". Verify surrounding context to rule out benign/baseline occurrences.`,
            now,
          );
          if (info.changes > 0) newMatches++;
        }
      }

      for (const sess of sessRows) {
        const haystack = [
          sess.src_ip,
          sess.dst_ip,
          sess.dns_queries_json,
          sess.dns_answers_json,
          sess.http_summaries_json,
          sess.tls_sni_json,
        ].join(' ');
        if (boundaryRe.test(haystack)) {
          const info = insertMatch.run(
            `iocm-${randomUUID()}`,
            caseId,
            ioc.id,
            sess.evidence_id,
            `network.session:${sess.id.slice(0, 12)}`,
            redactSecretsText(`${sess.src_ip} <-> ${sess.dst_ip}`),
            `Indicator matched parsed PCAP session metadata (${sess.src_ip} <-> ${sess.dst_ip}).`,
            now,
          );
          if (info.changes > 0) newMatches++;
        }
      }
    }

    this.audit.record({
      eventType: 'forensic.ioc_correlated',
      actor,
      decision: 'allow',
      outcome: 'completed',
      message: `Correlated ${iocs.length} IOC(s) in case ${caseId}; recorded ${newMatches} new deterministic match(es).`,
      metadata: { caseId, iocCount: iocs.length, newMatches },
    });

    const matches = this.listMatches(caseId);
    return { matchCount: matches.length, matches };
  }

  private mapIocRow(row: IocRow): IocRecord {
    const cnt = this.database
      .getConnection()
      .prepare('SELECT COUNT(*) AS c FROM forensic_ioc_matches WHERE ioc_id = ?')
      .get(row.id) as { c: number };
    return {
      id: row.id,
      caseId: row.case_id,
      iocType: row.ioc_type,
      value: row.value,
      normalizedValue: row.normalized_value,
      classification: row.classification,
      confidence: row.confidence,
      provenance: row.provenance,
      epistemicClass: row.epistemic_class,
      sourceEvidenceId: row.source_evidence_id,
      notes: row.notes,
      matchCount: cnt.c,
      createdAt: row.created_at,
    };
  }

  listIocs(caseId: string): IocRecord[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM forensic_iocs WHERE case_id = ? ORDER BY created_at DESC')
      .all(caseId) as IocRow[];
    return rows.map((r) => this.mapIocRow(r));
  }

  listMatches(caseId: string): IocMatchRecord[] {
    const rows = this.database
      .getConnection()
      .prepare(
        `SELECT m.id, m.case_id, m.ioc_id, i.ioc_type, i.value AS ioc_value,
                m.evidence_id, COALESCE(e.original_filename, e.source_identifier) AS evidence_label,
                m.match_field, m.snippet, m.explanation, m.created_at
         FROM forensic_ioc_matches m
         JOIN forensic_iocs i ON i.id = m.ioc_id
         JOIN forensic_evidence e ON e.id = m.evidence_id
         WHERE m.case_id = ?
         ORDER BY m.created_at DESC`,
      )
      .all(caseId) as IocMatchRow[];
    return rows.map((r) => ({
      id: r.id,
      caseId: r.case_id,
      iocId: r.ioc_id,
      iocType: r.ioc_type,
      iocValue: r.ioc_value,
      evidenceId: r.evidence_id,
      evidenceLabel: r.evidence_label,
      matchField: r.match_field,
      snippet: r.snippet,
      explanation: r.explanation,
      createdAt: r.created_at,
    }));
  }
}
