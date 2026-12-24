import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Phase 8 additive migration: Intelligence, Digital Forensics & Investigation Engine.
 *
 * Strictly non-destructive: preserves all Phase 1–7 tables and schema history.
 * Creates 13 tables with indexes and provenance-preservation guard triggers on
 * forensic_evidence immutable fields (note: local SQLite triggers prevent accidental
 * application mutation, NOT tampering by an OS administrator with disk access).
 */
export const migration009IntelligenceForensics: MigrationDefinition = {
  version: 9,
  name: '009_intelligence_forensics',
  description:
    'Add Phase 8 tables for forensic cases, preserved evidence, provenance links, acquisition jobs, file analyses, PCAP captures/sessions, IOCs/matches, dual-timestamp timeline, correlations, findings, and immutable report snapshots.',
  destructive: false,
  up(db: Database.Database): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS forensic_cases (
        id TEXT PRIMARY KEY NOT NULL,
        case_number TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        organisation TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK (
          status IN ('open','active','contained','review','closed','archived')
        ) DEFAULT 'open',
        severity TEXT NOT NULL CHECK (
          severity IN ('low','medium','high','critical')
        ) DEFAULT 'medium',
        lab_id TEXT REFERENCES labs(id) ON DELETE SET NULL,
        environment_id TEXT,
        pack_id TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_cases_status ON forensic_cases(status, updated_at DESC);

      CREATE TABLE IF NOT EXISTS forensic_evidence (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        source_lab_id TEXT,
        source_target_id TEXT,
        acquisition_job_id TEXT,
        approval_id TEXT,
        acquisition_method TEXT NOT NULL,
        source_identifier TEXT NOT NULL,
        original_filename TEXT,
        mime_type TEXT NOT NULL,
        recognized_type TEXT NOT NULL,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
        raw_content_b64 TEXT NOT NULL,
        text_preview TEXT,
        origin_class TEXT NOT NULL CHECK (
          origin_class IN (
            'live-lab-acquisition','parsed-derivative','analyst-annotation',
            'imported-artefact','reference-pack','kyji-telemetry','unavailable'
          )
        ),
        epistemic_class TEXT NOT NULL CHECK (
          epistemic_class IN (
            'observed-fact','parsed-fact','derived-finding',
            'analyst-interpretation','unverified-hypothesis','unavailable-incomplete'
          )
        ),
        parsing_status TEXT NOT NULL CHECK (
          parsing_status IN (
            'unparsed','parsed','partial','unsupported','malformed','oversized','failed'
          )
        ) DEFAULT 'unparsed',
        integrity_status TEXT NOT NULL CHECK (
          integrity_status IN ('verified','mismatch','unchecked','unavailable')
        ) DEFAULT 'verified',
        limitations TEXT NOT NULL DEFAULT '',
        collector_actor TEXT NOT NULL,
        source_timestamp TEXT,
        collected_at TEXT NOT NULL,
        last_verified_at TEXT,
        external_ref_type TEXT,
        external_ref_id TEXT,
        duplicate_of_evidence_id TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_evidence_case ON forensic_evidence(case_id, collected_at DESC);
      CREATE INDEX IF NOT EXISTS idx_forensic_evidence_sha ON forensic_evidence(case_id, sha256);

      CREATE TRIGGER IF NOT EXISTS trg_forensic_evidence_immutable_provenance
      BEFORE UPDATE ON forensic_evidence
      WHEN
        NEW.id != OLD.id OR
        NEW.case_id != OLD.case_id OR
        NEW.sha256 != OLD.sha256 OR
        NEW.size_bytes != OLD.size_bytes OR
        NEW.raw_content_b64 != OLD.raw_content_b64 OR
        NEW.origin_class != OLD.origin_class OR
        COALESCE(NEW.source_lab_id, '') != COALESCE(OLD.source_lab_id, '') OR
        COALESCE(NEW.source_target_id, '') != COALESCE(OLD.source_target_id, '') OR
        NEW.collector_actor != OLD.collector_actor OR
        NEW.collected_at != OLD.collected_at
      BEGIN
        SELECT RAISE(ABORT, 'Immutable forensic evidence provenance or raw bytes cannot be modified');
      END;

      CREATE TABLE IF NOT EXISTS forensic_evidence_links (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        from_evidence_id TEXT NOT NULL REFERENCES forensic_evidence(id) ON DELETE CASCADE,
        to_evidence_id TEXT NOT NULL REFERENCES forensic_evidence(id) ON DELETE CASCADE,
        relation_type TEXT NOT NULL CHECK (
          relation_type IN (
            'derived-from','duplicate-of','references','corroborates','contradicts','sequenced-after'
          )
        ),
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_ev_links_case ON forensic_evidence_links(case_id);

      CREATE TABLE IF NOT EXISTS forensic_acquisition_jobs (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        lab_id TEXT,
        target_id TEXT,
        kind TEXT NOT NULL,
        broker_job_id TEXT,
        approval_id TEXT,
        topology_revision INTEGER,
        target_identity_revision INTEGER,
        requested_path TEXT,
        status TEXT NOT NULL CHECK (
          status IN (
            'pending-approval','running','completed','unavailable',
            'denied','failed','cancelled','recovery-required'
          )
        ),
        evidence_id TEXT,
        limitations TEXT NOT NULL DEFAULT '',
        error_detail TEXT,
        created_at TEXT NOT NULL,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_acq_case ON forensic_acquisition_jobs(case_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS forensic_file_analyses (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL UNIQUE REFERENCES forensic_evidence(id) ON DELETE CASCADE,
        detected_format TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        magic_hex TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        entropy_bits REAL NOT NULL,
        parsing_status TEXT NOT NULL,
        path_flags_json TEXT NOT NULL DEFAULT '[]',
        suspicious_json TEXT NOT NULL DEFAULT '[]',
        document_meta_json TEXT NOT NULL DEFAULT '{}',
        archive_entries_json TEXT NOT NULL DEFAULT '[]',
        log_entry_count INTEGER NOT NULL DEFAULT 0,
        extracted_timestamps_json TEXT NOT NULL DEFAULT '[]',
        extracted_iocs_json TEXT NOT NULL DEFAULT '[]',
        text_excerpt TEXT NOT NULL DEFAULT '',
        limitations TEXT NOT NULL DEFAULT '',
        analyzed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS forensic_network_captures (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL UNIQUE REFERENCES forensic_evidence(id) ON DELETE CASCADE,
        format TEXT NOT NULL CHECK (format IN ('pcap','pcapng','unsupported')),
        link_type INTEGER,
        link_type_label TEXT NOT NULL,
        total_packets INTEGER NOT NULL DEFAULT 0,
        parsed_packets INTEGER NOT NULL DEFAULT 0,
        truncated INTEGER NOT NULL DEFAULT 0,
        total_bytes INTEGER NOT NULL DEFAULT 0,
        first_packet_at TEXT,
        last_packet_at TEXT,
        protocol_counts_json TEXT NOT NULL DEFAULT '{}',
        observed_hosts_json TEXT NOT NULL DEFAULT '[]',
        session_count INTEGER NOT NULL DEFAULT 0,
        unsupported_count INTEGER NOT NULL DEFAULT 0,
        parsing_status TEXT NOT NULL,
        limitations TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_captures_case ON forensic_network_captures(case_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS forensic_network_sessions (
        id TEXT PRIMARY KEY NOT NULL,
        capture_id TEXT NOT NULL REFERENCES forensic_network_captures(id) ON DELETE CASCADE,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        protocol TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        src_port INTEGER,
        dst_ip TEXT NOT NULL,
        dst_port INTEGER,
        packet_count INTEGER NOT NULL,
        byte_count INTEGER NOT NULL,
        first_seen TEXT,
        last_seen TEXT,
        tcp_flags_json TEXT NOT NULL DEFAULT '[]',
        dns_queries_json TEXT NOT NULL DEFAULT '[]',
        dns_answers_json TEXT NOT NULL DEFAULT '[]',
        http_summaries_json TEXT NOT NULL DEFAULT '[]',
        tls_sni_json TEXT NOT NULL DEFAULT '[]',
        tls_versions_json TEXT NOT NULL DEFAULT '[]',
        observations_json TEXT NOT NULL DEFAULT '[]',
        epistemic_class TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_sessions_case ON forensic_network_sessions(case_id, capture_id);

      CREATE TABLE IF NOT EXISTS forensic_iocs (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        ioc_type TEXT NOT NULL,
        value TEXT NOT NULL,
        normalized_value TEXT NOT NULL,
        classification TEXT NOT NULL,
        confidence TEXT NOT NULL,
        provenance TEXT NOT NULL,
        epistemic_class TEXT NOT NULL,
        source_evidence_id TEXT,
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        UNIQUE(case_id, ioc_type, normalized_value)
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_iocs_case ON forensic_iocs(case_id, ioc_type);

      CREATE TABLE IF NOT EXISTS forensic_ioc_matches (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        ioc_id TEXT NOT NULL REFERENCES forensic_iocs(id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL REFERENCES forensic_evidence(id) ON DELETE CASCADE,
        match_field TEXT NOT NULL,
        snippet TEXT NOT NULL,
        explanation TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(ioc_id, evidence_id, match_field)
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_ioc_matches_case ON forensic_ioc_matches(case_id);

      CREATE TABLE IF NOT EXISTS forensic_timeline_events (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        evidence_id TEXT,
        source_type TEXT NOT NULL,
        target_host TEXT,
        category TEXT NOT NULL,
        summary TEXT NOT NULL,
        original_timestamp TEXT,
        normalized_timestamp TEXT,
        timestamp_confidence TEXT NOT NULL,
        clock_note TEXT,
        epistemic_class TEXT NOT NULL,
        confidence TEXT NOT NULL,
        group_key TEXT,
        analyst_note TEXT NOT NULL DEFAULT '',
        dedup_key TEXT,
        created_at TEXT NOT NULL,
        UNIQUE(case_id, dedup_key)
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_timeline_case ON forensic_timeline_events(case_id, normalized_timestamp ASC);

      CREATE TABLE IF NOT EXISTS forensic_correlations (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        correlation_type TEXT NOT NULL,
        entity_value TEXT NOT NULL,
        from_ref_type TEXT NOT NULL,
        from_ref_id TEXT NOT NULL,
        to_ref_type TEXT NOT NULL,
        to_ref_id TEXT NOT NULL,
        explanation TEXT NOT NULL,
        confidence TEXT NOT NULL,
        epistemic_class TEXT NOT NULL,
        dedup_key TEXT,
        created_at TEXT NOT NULL,
        UNIQUE(case_id, dedup_key)
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_corr_case ON forensic_correlations(case_id);

      CREATE TABLE IF NOT EXISTS forensic_findings (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence TEXT NOT NULL,
        epistemic_class TEXT NOT NULL,
        statement TEXT NOT NULL,
        limitations TEXT NOT NULL DEFAULT '',
        supporting_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        author_actor TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_findings_case ON forensic_findings(case_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS forensic_reports (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL REFERENCES forensic_cases(id) ON DELETE CASCADE,
        case_number TEXT NOT NULL,
        title TEXT NOT NULL,
        format_version TEXT NOT NULL,
        sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
        payload_json TEXT NOT NULL,
        evidence_count INTEGER NOT NULL,
        finding_count INTEGER NOT NULL,
        ioc_count INTEGER NOT NULL,
        timeline_count INTEGER NOT NULL,
        generated_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_forensic_reports_case ON forensic_reports(case_id, created_at DESC);

      CREATE TRIGGER IF NOT EXISTS trg_forensic_reports_immutable
      BEFORE UPDATE ON forensic_reports
      BEGIN
        SELECT RAISE(ABORT, 'Immutable forensic report snapshots cannot be modified');
      END;
    `);
  },
};
