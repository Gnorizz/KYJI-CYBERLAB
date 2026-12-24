import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Migration 007 — Phase 6: Defensive Security, Threat Detection & Incident Response.
 *
 * Strictly additive and non-destructive: preserves all Phase 1–5.1 tables and data.
 * Adds tables for:
 * - defensive_collection_runs (audit-linked lab-scoped telemetry collection & fixture pack runs)
 * - security_events (redacted, normalized, SHA-256 hashed, deduplicated, retention-bounded events)
 * - detection_rules (schema-validated non-executable defensive detection rule pack)
 * - detection_runs (deterministic evaluation run reports)
 * - defensive_alerts & defensive_alert_events (deduplicated alerts with validated lifecycle states)
 * - investigations, investigation_alerts, investigation_events, investigation_findings,
 *   incident_timeline_entries (correlative investigation workspace with epistemic labels)
 * - defensive_response_actions (user-approved, ExecutionBroker-gated bounded response records)
 *
 * Also widens `mission_evidence` and `mission_validations` trust CHECK constraints cleanly
 * to accept `'defensive-observation'` while preserving all existing mission records.
 */
export const migration007DefensiveSecurity: MigrationDefinition = {
  version: 7,
  name: '007_defensive_security',
  description:
    'Add Phase 6 Defensive Security tables (telemetry collection, normalized events, detection rules, alerts, investigations, timeline, and bounded response actions).',
  destructive: false,
  up(db: Database.Database): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS defensive_collection_runs (
        id TEXT PRIMARY KEY NOT NULL,
        job_id TEXT UNIQUE,
        lab_id TEXT REFERENCES labs(id) ON DELETE CASCADE,
        target_id TEXT REFERENCES targets(id) ON DELETE SET NULL,
        source_type TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN (
          'completed', 'partial', 'failed', 'blocked', 'unavailable', 'unsupported'
        )),
        execution_truth TEXT NOT NULL CHECK (execution_truth IN ('not-executed', 'real', 'simulated')),
        raw_count INTEGER NOT NULL DEFAULT 0 CHECK (raw_count >= 0),
        normalized_count INTEGER NOT NULL DEFAULT 0 CHECK (normalized_count >= 0),
        deduplicated_count INTEGER NOT NULL DEFAULT 0 CHECK (deduplicated_count >= 0),
        redacted_count INTEGER NOT NULL DEFAULT 0 CHECK (redacted_count >= 0),
        truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
        failure_reason TEXT,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        FOREIGN KEY (job_id) REFERENCES execution_jobs(id) ON DELETE SET NULL
      );

      CREATE INDEX IF NOT EXISTS idx_def_collections_lab
        ON defensive_collection_runs (lab_id, started_at DESC);

      CREATE TABLE IF NOT EXISTS security_events (
        id TEXT PRIMARY KEY NOT NULL,
        scope_key TEXT NOT NULL,
        lab_id TEXT REFERENCES labs(id) ON DELETE CASCADE,
        target_id TEXT REFERENCES targets(id) ON DELETE SET NULL,
        collection_run_id TEXT REFERENCES defensive_collection_runs(id) ON DELETE SET NULL,
        source_type TEXT NOT NULL,
        source_ref TEXT NOT NULL,
        event_timestamp TEXT NOT NULL,
        timestamp_valid INTEGER NOT NULL DEFAULT 1 CHECK (timestamp_valid IN (0, 1)),
        ingested_at TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
        category TEXT NOT NULL CHECK (category IN (
          'authentication', 'privilege-escalation', 'network-connection', 'dns-query',
          'http-request', 'web-attack-indicator', 'process-activity', 'service-state',
          'operational-telemetry', 'audit-event', 'other'
        )),
        actor_user TEXT,
        source_ip TEXT,
        destination_ip TEXT,
        destination_port INTEGER CHECK (destination_port IS NULL OR (destination_port >= 1 AND destination_port <= 65535)),
        protocol TEXT,
        process_name TEXT,
        http_method TEXT,
        http_path TEXT,
        http_status INTEGER CHECK (http_status IS NULL OR (http_status >= 100 AND http_status <= 599)),
        dns_query TEXT,
        action_outcome TEXT,
        message TEXT NOT NULL,
        raw_excerpt TEXT NOT NULL,
        normalized_attributes_json TEXT NOT NULL,
        trust_classification TEXT NOT NULL CHECK (trust_classification IN (
          'real-lab-telemetry', 'kyji-tool-observation', 'kyji-audit-record', 'controlled-fixture'
        )),
        content_hash TEXT NOT NULL CHECK (length(content_hash) = 64),
        fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
        redacted INTEGER NOT NULL DEFAULT 0 CHECK (redacted IN (0, 1)),
        pinned_for_investigation INTEGER NOT NULL DEFAULT 0 CHECK (pinned_for_investigation IN (0, 1)),
        UNIQUE (scope_key, fingerprint)
      );

      CREATE INDEX IF NOT EXISTS idx_sec_events_lab_time
        ON security_events (lab_id, event_timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_sec_events_sev_time
        ON security_events (severity, event_timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_sec_events_src_cat
        ON security_events (source_type, category);
      CREATE INDEX IF NOT EXISTS idx_sec_events_retention
        ON security_events (pinned_for_investigation, ingested_at ASC);

      CREATE TABLE IF NOT EXISTS detection_rules (
        id TEXT PRIMARY KEY NOT NULL,
        version TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
        category TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('field-match', 'threshold-window', 'sequence', 'entity-correlation')),
        provenance TEXT NOT NULL CHECK (provenance IN ('kyji-bundled', 'user-configured')),
        enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
        definition_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS detection_runs (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT REFERENCES labs(id) ON DELETE CASCADE,
        evaluated_at TEXT NOT NULL,
        rules_evaluated INTEGER NOT NULL CHECK (rules_evaluated >= 0),
        rules_matched INTEGER NOT NULL CHECK (rules_matched >= 0),
        rules_skipped_missing INTEGER NOT NULL CHECK (rules_skipped_missing >= 0),
        alerts_created INTEGER NOT NULL CHECK (alerts_created >= 0),
        alerts_updated INTEGER NOT NULL CHECK (alerts_updated >= 0),
        outcomes_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_detection_runs_time
        ON detection_runs (evaluated_at DESC);

      CREATE TABLE IF NOT EXISTS defensive_alerts (
        id TEXT PRIMARY KEY NOT NULL,
        scope_key TEXT NOT NULL,
        lab_id TEXT REFERENCES labs(id) ON DELETE CASCADE,
        target_id TEXT REFERENCES targets(id) ON DELETE SET NULL,
        rule_id TEXT NOT NULL REFERENCES detection_rules(id) ON DELETE RESTRICT,
        rule_name TEXT NOT NULL,
        rule_version TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
        category TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN (
          'new', 'acknowledged', 'investigating', 'resolved', 'false-positive', 'reopened'
        )),
        fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
        title TEXT NOT NULL,
        explanation TEXT NOT NULL,
        evidence_summary TEXT NOT NULL,
        hit_count INTEGER NOT NULL DEFAULT 1 CHECK (hit_count >= 1),
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        analyst_notes TEXT NOT NULL DEFAULT '',
        resolution_summary TEXT,
        trust_classification TEXT NOT NULL CHECK (trust_classification IN (
          'real-lab-telemetry', 'kyji-tool-observation', 'kyji-audit-record', 'controlled-fixture'
        )),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (scope_key, fingerprint)
      );

      CREATE INDEX IF NOT EXISTS idx_def_alerts_lab_status
        ON defensive_alerts (lab_id, status, last_seen_at DESC);
      CREATE INDEX IF NOT EXISTS idx_def_alerts_severity
        ON defensive_alerts (severity, last_seen_at DESC);

      CREATE TABLE IF NOT EXISTS defensive_alert_events (
        alert_id TEXT NOT NULL REFERENCES defensive_alerts(id) ON DELETE CASCADE,
        event_id TEXT NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
        linked_at TEXT NOT NULL,
        PRIMARY KEY (alert_id, event_id)
      );

      CREATE TABLE IF NOT EXISTS investigations (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT REFERENCES labs(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
        status TEXT NOT NULL CHECK (status IN ('open', 'active', 'contained', 'closed')),
        resolution_summary TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_investigations_status
        ON investigations (status, updated_at DESC);

      CREATE TABLE IF NOT EXISTS investigation_alerts (
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL REFERENCES defensive_alerts(id) ON DELETE CASCADE,
        linked_at TEXT NOT NULL,
        PRIMARY KEY (investigation_id, alert_id)
      );

      CREATE TABLE IF NOT EXISTS investigation_events (
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        event_id TEXT NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
        linked_at TEXT NOT NULL,
        PRIMARY KEY (investigation_id, event_id)
      );

      CREATE TABLE IF NOT EXISTS investigation_findings (
        id TEXT PRIMARY KEY NOT NULL,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        kind TEXT NOT NULL CHECK (kind IN ('observed-fact', 'inferred-correlation', 'analyst-conclusion')),
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        linked_event_ids_json TEXT NOT NULL,
        linked_alert_ids_json TEXT NOT NULL,
        author TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_inv_findings_inv
        ON investigation_findings (investigation_id, created_at ASC);

      CREATE TABLE IF NOT EXISTS incident_timeline_entries (
        id TEXT PRIMARY KEY NOT NULL,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        timestamp TEXT NOT NULL,
        entry_kind TEXT NOT NULL CHECK (entry_kind IN (
          'security-event', 'detection-alert', 'analyst-finding', 'response-action', 'status-change'
        )),
        epistemic_kind TEXT NOT NULL CHECK (epistemic_kind IN (
          'observed-fact', 'inferred-correlation', 'analyst-conclusion'
        )),
        title TEXT NOT NULL,
        detail TEXT NOT NULL,
        source_ref_id TEXT,
        trust_classification TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_timeline_inv_ts
        ON incident_timeline_entries (investigation_id, timestamp ASC);

      CREATE TABLE IF NOT EXISTS defensive_response_actions (
        id TEXT PRIMARY KEY NOT NULL,
        job_id TEXT UNIQUE,
        approval_id TEXT,
        lab_id TEXT NOT NULL REFERENCES labs(id) ON DELETE CASCADE,
        target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
        investigation_id TEXT REFERENCES investigations(id) ON DELETE SET NULL,
        alert_id TEXT REFERENCES defensive_alerts(id) ON DELETE SET NULL,
        action TEXT NOT NULL CHECK (action IN (
          'inspect-target-state', 'recheck-service', 'collect-targeted-logs',
          'isolate-lab-target', 'stop-lab-target', 'record-containment-decision'
        )),
        status TEXT NOT NULL CHECK (status IN (
          'awaiting-approval', 'completed', 'denied', 'failed', 'blocked', 'unavailable'
        )),
        execution_truth TEXT NOT NULL CHECK (execution_truth IN ('not-executed', 'real', 'simulated')),
        rationale TEXT NOT NULL,
        expected_effect TEXT NOT NULL,
        parameters_json TEXT NOT NULL,
        resulting_state_verified INTEGER NOT NULL DEFAULT 0 CHECK (resulting_state_verified IN (0, 1)),
        verification_detail TEXT,
        error_message TEXT,
        created_at TEXT NOT NULL,
        completed_at TEXT,
        FOREIGN KEY (job_id) REFERENCES execution_jobs(id) ON DELETE SET NULL
      );

      CREATE INDEX IF NOT EXISTS idx_def_response_lab
        ON defensive_response_actions (lab_id, created_at DESC);

      -- Widen Phase 4/5 mission trust CHECK constraints to allow Phase 6 'defensive-observation'.
      CREATE TABLE mission_evidence_v7 (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT,
        evidence_type TEXT NOT NULL,
        source TEXT NOT NULL,
        trust_class TEXT NOT NULL CHECK (trust_class IN (
          'controlled-fixture', 'user-submission', 'trusted-lab-metadata',
          'tool-observation', 'defensive-observation', 'provider-fact', 'validation-record'
        )),
        validation_status TEXT NOT NULL CHECK (validation_status IN (
          'verified', 'rejected', 'inconclusive', 'unavailable', 'invalid-evidence'
        )),
        content_hash TEXT NOT NULL,
        summary TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      INSERT INTO mission_evidence_v7 SELECT * FROM mission_evidence;
      DROP TABLE mission_evidence;
      ALTER TABLE mission_evidence_v7 RENAME TO mission_evidence;
      CREATE INDEX IF NOT EXISTS idx_mission_evidence_instance
        ON mission_evidence (instance_id, created_at DESC);

      CREATE TABLE mission_validations_v7 (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT NOT NULL,
        validator_type TEXT NOT NULL,
        validator_version TEXT NOT NULL,
        trust_level TEXT NOT NULL CHECK (trust_level IN (
          'controlled-fixture', 'user-submission', 'trusted-lab-metadata',
          'tool-observation', 'defensive-observation', 'provider-fact', 'validation-record'
        )),
        verdict TEXT NOT NULL CHECK (verdict IN (
          'verified', 'rejected', 'inconclusive', 'unavailable', 'invalid-evidence'
        )),
        score_awarded INTEGER NOT NULL DEFAULT 0 CHECK (score_awarded >= 0),
        reason TEXT NOT NULL,
        evidence_refs_json TEXT NOT NULL,
        input_digest TEXT NOT NULL,
        evaluated_at TEXT NOT NULL
      );
      INSERT INTO mission_validations_v7 SELECT * FROM mission_validations;
      DROP TABLE mission_validations;
      ALTER TABLE mission_validations_v7 RENAME TO mission_validations;
      CREATE INDEX IF NOT EXISTS idx_mission_validations_instance
        ON mission_validations (instance_id, objective_id, evaluated_at DESC);
    `);
  },
};
