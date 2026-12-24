import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Phase 7 additive migration: Advanced Environments, Multi-Host Networks & Optional VM Providers.
 *
 * Strictly non-destructive: preserves all Phase 1–6 tables and records untouched.
 * Tables created:
 * - environments: coordinated multi-target configuration bound to a managed lab
 * - environment_networks: multiple isolated internal network segments per environment
 * - environment_target_roles: target roles, multi-homing authorization, hardening & limits
 * - environment_network_attachments: explicit target-to-network segment mappings
 * - environment_comm_rules: intended communication relationships with honest enforcement modes
 * - environment_revisions: monotonic revision history for topology & config changes
 * - environment_provisioning_runs: step-level provisioning/rollback tracking
 * - vm_provider_states: last-checked status for optional VM providers (Hyper-V, VirtualBox)
 * - vm_registered_resources: ownership-tracked VM registrations (read-only/verified only)
 */
export const migration008AdvancedEnvironments: MigrationDefinition = {
  version: 8,
  name: '008_advanced_environments',
  description:
    'Add Phase 7 tables for multi-host environments, segmented internal networks, target roles/attachments, templates, revisions, provisioning tracking, and optional VM provider state.',
  destructive: false,
  up(db: Database.Database): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS environments (
        id TEXT PRIMARY KEY NOT NULL,
        lab_id TEXT NOT NULL UNIQUE REFERENCES labs(id) ON DELETE RESTRICT,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        template_id TEXT,
        template_version TEXT,
        template_sha256 TEXT,
        provider_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK (
          state IN (
            'planned','provisioning','partially-provisioned','ready','degraded',
            'stopping','stopped','failed','cleanup-required','recovery-required'
          )
        ) DEFAULT 'planned',
        topology_revision INTEGER NOT NULL CHECK (topology_revision >= 1) DEFAULT 1,
        config_revision INTEGER NOT NULL CHECK (config_revision >= 1) DEFAULT 1,
        limits_json TEXT NOT NULL,
        resource_estimate_json TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK (
          verification_status IN ('verified','unverified','mismatch','degraded','unavailable')
        ) DEFAULT 'unverified',
        last_error TEXT,
        last_verified_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_environments_state ON environments(state, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_environments_provider ON environments(provider_id);

      CREATE TABLE IF NOT EXISTS environment_networks (
        id TEXT PRIMARY KEY NOT NULL,
        environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        lab_id TEXT NOT NULL REFERENCES labs(id) ON DELETE RESTRICT,
        segment_key TEXT NOT NULL,
        name TEXT NOT NULL,
        docker_network_name TEXT NOT NULL UNIQUE,
        provider_network_id TEXT,
        subnet_cidr TEXT NOT NULL,
        gateway_ip TEXT,
        purpose TEXT NOT NULL CHECK (
          purpose IN (
            'dmz','internal-app','data-tier','dns-services',
            'monitoring','lab-workstation','segmented-general'
          )
        ),
        isolation_mode TEXT NOT NULL CHECK (isolation_mode IN ('isolated-internal')) DEFAULT 'isolated-internal',
        allow_internet INTEGER NOT NULL CHECK (allow_internet = 0) DEFAULT 0,
        allow_host_network INTEGER NOT NULL CHECK (allow_host_network = 0) DEFAULT 0,
        allow_cross_lab INTEGER NOT NULL CHECK (allow_cross_lab = 0) DEFAULT 0,
        state TEXT NOT NULL CHECK (
          state IN ('planned','active','missing','cleanup-required','removed','unknown')
        ) DEFAULT 'planned',
        enforcement_status TEXT NOT NULL CHECK (
          enforcement_status IN ('enforced','supported-not-configured','unsupported','unknown')
        ) DEFAULT 'unknown',
        ownership_verified INTEGER NOT NULL CHECK (ownership_verified IN (0, 1)) DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (environment_id, segment_key)
      );
      CREATE INDEX IF NOT EXISTS idx_env_networks_env ON environment_networks(environment_id);
      CREATE INDEX IF NOT EXISTS idx_env_networks_lab ON environment_networks(lab_id);

      CREATE TABLE IF NOT EXISTS environment_target_roles (
        target_id TEXT PRIMARY KEY NOT NULL REFERENCES targets(id) ON DELETE RESTRICT,
        environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        lab_id TEXT NOT NULL REFERENCES labs(id) ON DELETE RESTRICT,
        role TEXT NOT NULL CHECK (
          role IN (
            'web-server','app-server','database','dns-server','client',
            'attacker-workstation','vulnerable-target','monitoring','gateway','generic-linux'
          )
        ),
        multi_homed_authorized INTEGER NOT NULL CHECK (multi_homed_authorized IN (0, 1)) DEFAULT 0,
        image_reference TEXT NOT NULL,
        image_present_locally INTEGER CHECK (image_present_locally IS NULL OR image_present_locally IN (0, 1)),
        resource_limits_json TEXT NOT NULL,
        hardening_json TEXT NOT NULL,
        health_status TEXT NOT NULL CHECK (
          health_status IN ('healthy','unhealthy','starting','stopped','paused','missing','unknown')
        ) DEFAULT 'unknown',
        last_checked_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_env_target_roles_env ON environment_target_roles(environment_id);

      CREATE TABLE IF NOT EXISTS environment_network_attachments (
        id TEXT PRIMARY KEY NOT NULL,
        environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        lab_id TEXT NOT NULL REFERENCES labs(id) ON DELETE RESTRICT,
        network_id TEXT NOT NULL REFERENCES environment_networks(id) ON DELETE CASCADE,
        target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE RESTRICT,
        ip_address TEXT NOT NULL,
        is_primary INTEGER NOT NULL CHECK (is_primary IN (0, 1)) DEFAULT 0,
        state TEXT NOT NULL CHECK (
          state IN ('planned','attached','detached','mismatch','missing')
        ) DEFAULT 'planned',
        ownership_verified INTEGER NOT NULL CHECK (ownership_verified IN (0, 1)) DEFAULT 0,
        attached_at TEXT NOT NULL,
        detached_at TEXT,
        UNIQUE (network_id, target_id)
      );
      CREATE INDEX IF NOT EXISTS idx_env_attach_env ON environment_network_attachments(environment_id);
      CREATE INDEX IF NOT EXISTS idx_env_attach_target ON environment_network_attachments(target_id);

      CREATE TABLE IF NOT EXISTS environment_comm_rules (
        id TEXT PRIMARY KEY NOT NULL,
        environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        from_network_id TEXT NOT NULL REFERENCES environment_networks(id) ON DELETE CASCADE,
        to_network_id TEXT NOT NULL REFERENCES environment_networks(id) ON DELETE CASCADE,
        protocol TEXT NOT NULL CHECK (protocol IN ('tcp','udp','icmp','any')),
        ports_json TEXT NOT NULL,
        direction TEXT NOT NULL CHECK (direction IN ('allow-intent','deny-segment')),
        enforcement_mode TEXT NOT NULL CHECK (
          enforcement_mode IN ('docker-segment-isolation','policy-only-unverified','unavailable')
        ),
        description TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_env_comm_rules_env ON environment_comm_rules(environment_id);

      CREATE TABLE IF NOT EXISTS environment_revisions (
        id TEXT PRIMARY KEY NOT NULL,
        environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL CHECK (revision >= 1),
        change_kind TEXT NOT NULL CHECK (
          change_kind IN (
            'created','network-added','attachment-added','attachment-removed',
            'rule-updated','lifecycle-changed','topology-verified'
          )
        ),
        summary TEXT NOT NULL,
        actor TEXT NOT NULL,
        snapshot_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_env_revisions_env
        ON environment_revisions(environment_id, revision DESC);

      CREATE TABLE IF NOT EXISTS environment_provisioning_runs (
        id TEXT PRIMARY KEY NOT NULL,
        environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        job_id TEXT,
        action TEXT NOT NULL CHECK (
          action IN ('provision','start','stop','pause','resume','restart-target','remove')
        ),
        status TEXT NOT NULL CHECK (
          status IN ('running','completed','partial','failed','rolled-back','cleanup-required')
        ),
        total_steps INTEGER NOT NULL CHECK (total_steps >= 0),
        completed_steps INTEGER NOT NULL CHECK (completed_steps >= 0),
        failed_step TEXT,
        rollback_status TEXT NOT NULL CHECK (
          rollback_status IN ('not-needed','verified','failed','partial')
        ) DEFAULT 'not-needed',
        detail TEXT,
        started_at TEXT NOT NULL,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_env_prov_runs_env
        ON environment_provisioning_runs(environment_id, started_at DESC);

      CREATE TABLE IF NOT EXISTS vm_provider_states (
        provider_id TEXT PRIMARY KEY NOT NULL,
        provider_kind TEXT NOT NULL CHECK (provider_kind IN ('docker','hyper-v','virtualbox')),
        availability TEXT NOT NULL CHECK (
          availability IN ('available','unavailable','stopped','inaccessible','unsupported','unknown')
        ),
        version TEXT,
        capabilities_json TEXT NOT NULL,
        message TEXT NOT NULL,
        guidance TEXT,
        checked_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS vm_registered_resources (
        id TEXT PRIMARY KEY NOT NULL,
        environment_id TEXT REFERENCES environments(id) ON DELETE SET NULL,
        provider_id TEXT NOT NULL,
        vm_id TEXT NOT NULL,
        vm_name TEXT NOT NULL,
        state TEXT NOT NULL,
        ownership_verified INTEGER NOT NULL CHECK (ownership_verified IN (0, 1)) DEFAULT 0,
        network_mode TEXT,
        isolated INTEGER NOT NULL CHECK (isolated IN (0, 1)) DEFAULT 0,
        memory_mb INTEGER,
        cpu_count INTEGER,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        last_inspected_at TEXT NOT NULL,
        UNIQUE (provider_id, vm_id)
      );
    `);
  },
};
