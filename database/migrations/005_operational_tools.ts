import type { MigrationDefinition } from '../schema/types';

/**
 * Migration 005 — Phase 5 First Real Operations.
 *
 * Strictly additive: preserves all Phase 1–4 tables and records.
 * Adds tables for:
 * - operational_runs (broker-gated execution records for registered tools)
 * - operational_evidence (redacted, SHA-256 hashed tool observations)
 * - discovered_hosts (real persisted hosts observed in isolated lab subnets)
 * - observed_services (real persisted TCP/UDP service observations)
 * - lab_sessions (isolated, container-bound diagnostic sessions; never host shells)
 * - lab_session_events (bounded command/output/rejection audit log per session)
 *
 * NOTE: Local SQLite storage is NOT tamper-proof against a local OS administrator.
 * Hashes detect accidental corruption and inconsistent edits, not privileged tampering.
 */
export const migration005OperationalTools: MigrationDefinition = {
  version: 5,
  name: 'operational_tools',
  description:
    'Adds operational runs, redacted evidence records, discovered hosts, observed services, and isolated lab session tables for Phase 5.',
  destructive: false,
  up(db) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS operational_runs (
        id TEXT PRIMARY KEY,
        job_id TEXT UNIQUE,
        approval_id TEXT,
        lab_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        tool_id TEXT NOT NULL CHECK (tool_id IN (
          'network-discovery',
          'service-enumeration',
          'http-inspection',
          'dns-inspection',
          'web-security-check'
        )),
        operation_category TEXT NOT NULL,
        parameters_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN (
          'ready',
          'queued',
          'running',
          'completed',
          'failed',
          'cancelled',
          'timed-out',
          'blocked',
          'unavailable',
          'inconclusive'
        )),
        confidence TEXT NOT NULL CHECK (confidence IN (
          'confirmed',
          'potential',
          'inconclusive',
          'unavailable'
        )),
        execution_truth TEXT NOT NULL CHECK (execution_truth IN ('not-executed', 'real', 'simulated')),
        topology_revision INTEGER NOT NULL CHECK (topology_revision >= 1),
        target_identity_revision INTEGER NOT NULL CHECK (target_identity_revision >= 1),
        structured_result_json TEXT,
        raw_output TEXT NOT NULL DEFAULT '',
        output_truncated INTEGER NOT NULL DEFAULT 0 CHECK (output_truncated IN (0, 1)),
        summary TEXT,
        error_message TEXT,
        started_at TEXT,
        completed_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
        FOREIGN KEY (job_id) REFERENCES execution_jobs(id) ON DELETE SET NULL
      );

      CREATE INDEX IF NOT EXISTS idx_operational_runs_lab ON operational_runs(lab_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_operational_runs_tool ON operational_runs(tool_id, status);
      CREATE INDEX IF NOT EXISTS idx_operational_runs_status ON operational_runs(status);

      CREATE TABLE IF NOT EXISTS operational_evidence (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        lab_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        tool_id TEXT NOT NULL,
        evidence_type TEXT NOT NULL CHECK (evidence_type IN (
          'network-discovery-result',
          'service-enumeration-result',
          'http-inspection-result',
          'dns-inspection-result',
          'web-security-result',
          'raw-output-excerpt'
        )),
        trust_class TEXT NOT NULL CHECK (trust_class IN (
          'tool-observation',
          'provider-fact',
          'user-submission'
        )),
        confidence TEXT NOT NULL CHECK (confidence IN (
          'confirmed',
          'potential',
          'inconclusive',
          'unavailable'
        )),
        content_hash TEXT NOT NULL CHECK (length(content_hash) = 64),
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
        redacted INTEGER NOT NULL DEFAULT 0 CHECK (redacted IN (0, 1)),
        summary TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES operational_runs(id) ON DELETE CASCADE,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_operational_evidence_run ON operational_evidence(run_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_operational_evidence_lab ON operational_evidence(lab_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS discovered_hosts (
        id TEXT PRIMARY KEY,
        lab_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        hostname TEXT,
        reachable INTEGER NOT NULL CHECK (reachable IN (0, 1)),
        latency_ms REAL,
        method TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        UNIQUE (lab_id, ip_address),
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE,
        FOREIGN KEY (run_id) REFERENCES operational_runs(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_discovered_hosts_lab ON discovered_hosts(lab_id, observed_at DESC);

      CREATE TABLE IF NOT EXISTS observed_services (
        id TEXT PRIMARY KEY,
        lab_id TEXT NOT NULL,
        target_id TEXT,
        run_id TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        port INTEGER NOT NULL CHECK (port >= 1 AND port <= 65535),
        protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
        state TEXT NOT NULL CHECK (state IN ('open', 'closed', 'filtered', 'unknown')),
        service_name TEXT,
        banner TEXT,
        observed_at TEXT NOT NULL,
        UNIQUE (lab_id, ip_address, port, protocol),
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE,
        FOREIGN KEY (run_id) REFERENCES operational_runs(id) ON DELETE CASCADE,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE SET NULL
      );

      CREATE INDEX IF NOT EXISTS idx_observed_services_lab ON observed_services(lab_id, observed_at DESC);

      CREATE TABLE IF NOT EXISTS lab_sessions (
        id TEXT PRIMARY KEY,
        lab_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        target_name TEXT NOT NULL,
        container_ref TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN (
          'active',
          'closed',
          'expired',
          'invalidated',
          'unavailable'
        )),
        topology_revision INTEGER NOT NULL CHECK (topology_revision >= 1),
        output_bytes_used INTEGER NOT NULL DEFAULT 0 CHECK (output_bytes_used >= 0),
        max_output_bytes INTEGER NOT NULL CHECK (max_output_bytes > 0),
        expires_at TEXT NOT NULL,
        close_reason TEXT,
        created_at TEXT NOT NULL,
        closed_at TEXT,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_lab_sessions_lab ON lab_sessions(lab_id, state);
      CREATE INDEX IF NOT EXISTS idx_lab_sessions_state ON lab_sessions(state);

      CREATE TABLE IF NOT EXISTS lab_session_events (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        event_kind TEXT NOT NULL CHECK (event_kind IN (
          'opened',
          'command',
          'output',
          'rejected',
          'closed',
          'invalidated'
        )),
        command_text TEXT,
        output_text TEXT,
        exit_code INTEGER,
        truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
        created_at TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES lab_sessions(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_lab_session_events_session ON lab_session_events(session_id, created_at ASC);

      -- Widen Phase 4 mission trust CHECK constraints to allow Phase 5 'tool-observation' provenance.
      CREATE TABLE mission_evidence_v5 (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT,
        evidence_type TEXT NOT NULL,
        source TEXT NOT NULL,
        trust_class TEXT NOT NULL CHECK (trust_class IN (
          'controlled-fixture', 'user-submission', 'trusted-lab-metadata',
          'tool-observation', 'provider-fact', 'validation-record'
        )),
        validation_status TEXT NOT NULL CHECK (validation_status IN (
          'verified', 'rejected', 'inconclusive', 'unavailable', 'invalid-evidence'
        )),
        content_hash TEXT NOT NULL,
        summary TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      INSERT INTO mission_evidence_v5 SELECT * FROM mission_evidence;
      DROP TABLE mission_evidence;
      ALTER TABLE mission_evidence_v5 RENAME TO mission_evidence;
      CREATE INDEX IF NOT EXISTS idx_mission_evidence_instance
        ON mission_evidence (instance_id, created_at DESC);

      CREATE TABLE mission_validations_v5 (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT NOT NULL,
        validator_type TEXT NOT NULL,
        validator_version TEXT NOT NULL,
        trust_level TEXT NOT NULL CHECK (trust_level IN (
          'controlled-fixture', 'user-submission', 'trusted-lab-metadata',
          'tool-observation', 'provider-fact', 'validation-record'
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
      INSERT INTO mission_validations_v5 SELECT * FROM mission_validations;
      DROP TABLE mission_validations;
      ALTER TABLE mission_validations_v5 RENAME TO mission_validations;
      CREATE INDEX IF NOT EXISTS idx_mission_validations_instance
        ON mission_validations (instance_id, objective_id, evaluated_at DESC);
    `);
  },
};
