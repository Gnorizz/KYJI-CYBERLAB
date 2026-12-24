import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Phase 3 additive migration: Cyber Range Engine.
 *
 * Non-destructive: preserves all Phase 1 and Phase 2 tables and data untouched.
 * Tables created:
 * - managed_lab_configs: extended lab metadata (requested/provider/last-known states, limits, cleanup)
 * - managed_target_configs: target resource limits, hardening profile, and last-known health JSON
 * - lab_networks: dedicated per-lab isolated network policy and provider network ID
 * - lab_images: controlled image reference, trust class, pull policy, and local presence record
 * - managed_resources: KYJI-owned provider resources verified by ownership labels
 * - reconciliation_issues: non-destructive mismatch, missing, and orphan findings
 */
export const migration003CyberRangeEngine: MigrationDefinition = {
  version: 3,
  name: '003_cyber_range_engine',
  description:
    'Add Phase 3 tables for managed lab configs, target hardening/limits, isolated lab networks, controlled images, owned resources, and reconciliation issues.',
  destructive: false,
  up(db: Database.Database): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS managed_lab_configs (
        lab_id TEXT PRIMARY KEY NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        config_revision INTEGER NOT NULL CHECK (config_revision >= 1),
        requested_state TEXT,
        provider_state TEXT NOT NULL DEFAULT 'not-provisioned',
        last_known_state TEXT NOT NULL DEFAULT 'draft',
        verification_status TEXT NOT NULL CHECK (
          verification_status IN ('verified','stale','mismatch','unknown','unverified')
        ) DEFAULT 'unverified',
        cleanup_status TEXT NOT NULL CHECK (
          cleanup_status IN ('not-needed','pending','verified','failed')
        ) DEFAULT 'not-needed',
        cleanup_detail TEXT,
        last_error TEXT,
        last_inspected_at TEXT,
        lab_limits_json TEXT NOT NULL,
        resource_enforcement_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT
      );

      CREATE TABLE IF NOT EXISTS managed_target_configs (
        target_id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT NOT NULL,
        image_id TEXT NOT NULL,
        resource_limits_json TEXT NOT NULL,
        hardening_json TEXT NOT NULL,
        last_health_json TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT
      );
      CREATE INDEX IF NOT EXISTS idx_managed_target_configs_lab_id
        ON managed_target_configs(lab_id);

      CREATE TABLE IF NOT EXISTS lab_networks (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        provider_network_id TEXT,
        subnet_cidr TEXT NOT NULL,
        gateway_ip TEXT,
        isolation_mode TEXT NOT NULL CHECK (isolation_mode IN ('isolated-internal')),
        allow_internet INTEGER NOT NULL CHECK (allow_internet IN (0, 1)) DEFAULT 0,
        allow_host_network INTEGER NOT NULL CHECK (allow_host_network = 0) DEFAULT 0,
        allow_cross_lab INTEGER NOT NULL CHECK (allow_cross_lab = 0) DEFAULT 0,
        published_ports_json TEXT NOT NULL DEFAULT '[]',
        state TEXT NOT NULL CHECK (
          state IN ('planned','active','missing','cleanup_required','removed','unknown')
        ) DEFAULT 'planned',
        enforcement_status TEXT NOT NULL CHECK (
          enforcement_status IN ('enforced','supported-not-configured','unsupported','unknown')
        ) DEFAULT 'unknown',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT
      );

      CREATE TABLE IF NOT EXISTS lab_images (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT NOT NULL,
        reference TEXT NOT NULL,
        source TEXT NOT NULL,
        digest TEXT,
        version_tag TEXT NOT NULL,
        trust_class TEXT NOT NULL CHECK (
          trust_class IN ('trusted-local','pinned-registry','unverified')
        ),
        purpose TEXT NOT NULL,
        pull_policy TEXT NOT NULL CHECK (pull_policy IN ('never-pull')) DEFAULT 'never-pull',
        present_locally INTEGER CHECK (present_locally IS NULL OR present_locally IN (0, 1)),
        last_checked_at TEXT,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT
      );
      CREATE INDEX IF NOT EXISTS idx_lab_images_lab_id ON lab_images(lab_id);

      CREATE TABLE IF NOT EXISTS managed_resources (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT NOT NULL,
        target_id TEXT,
        provider_id TEXT NOT NULL,
        provider_resource_id TEXT NOT NULL,
        resource_type TEXT NOT NULL CHECK (resource_type IN ('network','container','volume')),
        resource_name TEXT NOT NULL,
        config_revision INTEGER NOT NULL CHECK (config_revision >= 1),
        ownership_verified INTEGER NOT NULL CHECK (ownership_verified IN (0, 1)),
        provider_state TEXT NOT NULL,
        cleanup_status TEXT NOT NULL CHECK (
          cleanup_status IN ('active','pending','verified','failed','unknown')
        ) DEFAULT 'active',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE RESTRICT
      );
      CREATE INDEX IF NOT EXISTS idx_managed_resources_lab_id ON managed_resources(lab_id);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_managed_resources_provider_ref
        ON managed_resources(provider_id, resource_type, provider_resource_id);

      CREATE TABLE IF NOT EXISTS reconciliation_issues (
        id TEXT PRIMARY KEY NOT NULL,
        kind TEXT NOT NULL CHECK (
          kind IN (
            'orphan-managed-resource',
            'missing-provider-resource',
            'state-mismatch',
            'interrupted-operation',
            'ownership-unverified',
            'cleanup-failed'
          )
        ),
        severity TEXT NOT NULL CHECK (severity IN ('info','warning','error')),
        lab_id TEXT,
        resource_id TEXT,
        resource_type TEXT CHECK (resource_type IS NULL OR resource_type IN ('network','container','volume')),
        resource_name TEXT,
        ownership_verified INTEGER NOT NULL CHECK (ownership_verified IN (0, 1)) DEFAULT 0,
        summary TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        resolved_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_reconciliation_issues_open
        ON reconciliation_issues(resolved_at);
      CREATE INDEX IF NOT EXISTS idx_reconciliation_issues_lab_id
        ON reconciliation_issues(lab_id);
    `);
  },
};
