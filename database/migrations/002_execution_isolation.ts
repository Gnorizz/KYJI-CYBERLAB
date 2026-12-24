import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Phase 2 additive migration: Execution & Isolation Foundation.
 *
 * Non-destructive: preserves all Phase 1 tables and data untouched.
 * Tables created:
 * - labs: trusted lab identity & monotonic topology_revision
 * - targets: trusted target identity bound to parent lab via FK
 * - lab_scopes: explicit default-deny scope allowlists per lab
 * - execution_approvals: single-use operation-bound approval records (stores token SHA-256 hash only)
 * - execution_jobs: broker-managed job records with explicit lifecycle and cleanup state
 * - security_audit_events: append-oriented local security audit log with update/delete guard triggers
 *
 * Note: Local SQLite triggers discourage accidental mutation by application code; they are NOT
 * tamper-proof against an administrator with local disk access.
 */
export const migration002ExecutionIsolation: MigrationDefinition = {
  version: 2,
  name: '002_execution_isolation',
  description:
    'Add Phase 2 tables for lab/target identity, default-deny scopes, single-use approvals, execution jobs, and append-oriented security audit events.',
  destructive: false,
  up(db: Database.Database): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS labs (
        id TEXT PRIMARY KEY NOT NULL,
        name TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        lifecycle_state TEXT NOT NULL CHECK (
          lifecycle_state IN ('draft','provisioning','ready','running','stopping','stopped','resetting','error','destroyed')
        ),
        topology_revision INTEGER NOT NULL CHECK (topology_revision >= 1),
        owner TEXT NOT NULL,
        provenance TEXT NOT NULL CHECK (provenance IN ('user-created','mission-template','system-test')),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS targets (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT NOT NULL,
        name TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK (
          target_type IN ('linux-host','windows-host','web-app','database','network-service','log-source','container','vm')
        ),
        provider_ref TEXT,
        lifecycle_state TEXT NOT NULL CHECK (
          lifecycle_state IN ('registered','starting','ready','stopped','unreachable','error','removed')
        ),
        ip_address TEXT,
        hostname TEXT,
        allowed_ports_json TEXT NOT NULL,
        identity_revision INTEGER NOT NULL CHECK (identity_revision >= 1),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT
      );
      CREATE INDEX IF NOT EXISTS idx_targets_lab_id ON targets(lab_id);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_targets_lab_provider_ref
        ON targets(lab_id, provider_ref)
        WHERE provider_ref IS NOT NULL;

      CREATE TABLE IF NOT EXISTS lab_scopes (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT NOT NULL UNIQUE,
        allowed_target_ids_json TEXT NOT NULL,
        allowed_operations_json TEXT NOT NULL,
        allowed_cidrs_json TEXT NOT NULL,
        allowed_hostnames_json TEXT NOT NULL,
        allowed_ports_json TEXT NOT NULL,
        allow_public_targets INTEGER NOT NULL CHECK (allow_public_targets IN (0, 1)),
        status TEXT NOT NULL CHECK (status IN ('active','revoked','expired')),
        policy_revision INTEGER NOT NULL CHECK (policy_revision >= 1),
        expires_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT
      );

      CREATE TABLE IF NOT EXISTS execution_approvals (
        id TEXT PRIMARY KEY NOT NULL,
        job_id TEXT,
        lab_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        topology_revision INTEGER NOT NULL CHECK (topology_revision >= 1),
        target_identity_revision INTEGER NOT NULL CHECK (target_identity_revision >= 1),
        operation TEXT NOT NULL,
        request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
        token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
        status TEXT NOT NULL CHECK (status IN ('pending','granted','denied','expired','revoked','consumed')),
        summary_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        decided_at TEXT,
        consumed_at TEXT,
        invalidation_reason TEXT,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT
      );
      CREATE INDEX IF NOT EXISTS idx_approvals_status ON execution_approvals(status);
      CREATE INDEX IF NOT EXISTS idx_approvals_lab_target ON execution_approvals(lab_id, target_id);
      CREATE INDEX IF NOT EXISTS idx_approvals_job_id ON execution_approvals(job_id);

      CREATE TABLE IF NOT EXISTS execution_jobs (
        id TEXT PRIMARY KEY NOT NULL,
        idempotency_key TEXT UNIQUE,
        lab_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        topology_revision INTEGER NOT NULL CHECK (topology_revision >= 1),
        target_identity_revision INTEGER NOT NULL CHECK (target_identity_revision >= 1),
        operation TEXT NOT NULL,
        request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
        parameters_json TEXT NOT NULL,
        initiated_by TEXT NOT NULL CHECK (initiated_by IN ('user','system','ai-proposal')),
        state TEXT NOT NULL CHECK (
          state IN (
            'proposed','awaiting_approval','rejected','authorised','queued','running',
            'cancelling','cancelled','timed_out','completed','failed','cleanup_required'
          )
        ),
        execution_truth TEXT NOT NULL CHECK (execution_truth IN ('not-executed','real','simulated')),
        provider_id TEXT,
        approval_id TEXT,
        policy_reason_code TEXT,
        policy_explanation TEXT,
        resource_policy_json TEXT NOT NULL,
        failure_reason TEXT,
        cleanup_status TEXT NOT NULL CHECK (cleanup_status IN ('not-needed','pending','verified','failed')),
        cleanup_detail TEXT,
        exit_code INTEGER,
        output_truncated INTEGER NOT NULL CHECK (output_truncated IN (0, 1)),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        started_at TEXT,
        completed_at TEXT,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT
      );
      CREATE INDEX IF NOT EXISTS idx_jobs_state ON execution_jobs(state);
      CREATE INDEX IF NOT EXISTS idx_jobs_lab_target ON execution_jobs(lab_id, target_id);
      CREATE INDEX IF NOT EXISTS idx_jobs_created_at ON execution_jobs(created_at DESC);

      CREATE TABLE IF NOT EXISTS security_audit_events (
        id TEXT PRIMARY KEY NOT NULL,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        job_id TEXT,
        lab_id TEXT,
        target_id TEXT,
        operation TEXT,
        decision TEXT CHECK (decision IS NULL OR decision IN ('allow','deny','info','error')),
        reason_code TEXT,
        approval_id TEXT,
        provider_id TEXT,
        outcome TEXT NOT NULL,
        error_code TEXT,
        message TEXT NOT NULL,
        metadata_json TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON security_audit_events(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_event_type ON security_audit_events(event_type);
      CREATE INDEX IF NOT EXISTS idx_audit_job_id ON security_audit_events(job_id);
      CREATE INDEX IF NOT EXISTS idx_audit_lab_id ON security_audit_events(lab_id);
      CREATE INDEX IF NOT EXISTS idx_audit_approval_id ON security_audit_events(approval_id);

      -- Reinforce append-oriented discipline against accidental application mutations.
      -- Does NOT replace external tamper-evident storage.
      CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
      BEFORE UPDATE ON security_audit_events
      BEGIN
        SELECT RAISE(ABORT, 'security_audit_events is append-oriented and cannot be updated');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
      BEFORE DELETE ON security_audit_events
      BEGIN
        SELECT RAISE(ABORT, 'security_audit_events is append-oriented and cannot be deleted');
      END;
    `);
  },
};
