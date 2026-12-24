import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Migration 004 — Phase 4: Mission & Challenge Engine.
 *
 * Strictly additive and non-destructive: preserves all Phase 1–3 tables and rows.
 * Persists validated mission catalogue version metadata, independent mission attempts
 * (history never overwritten), objective progress, bounded challenge submissions,
 * hint usage, evidence provenance, deterministic validation records, and score breakdowns.
 */
export const migration004MissionEngine: MigrationDefinition = {
  version: 4,
  name: '004_mission_engine',
  description:
    'Adds mission catalogue metadata, attempts, objective progress, interactions, hints, evidence, and validations.',
  destructive: false,
  up(db: Database.Database) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS mission_catalog_versions (
        mission_id TEXT NOT NULL,
        version TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        difficulty TEXT NOT NULL,
        environment_mode TEXT NOT NULL CHECK (environment_mode IN ('fixture-only', 'docker-lab')),
        retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
        loaded_at TEXT NOT NULL,
        PRIMARY KEY (mission_id, version)
      );

      CREATE TABLE IF NOT EXISTS mission_instances (
        id TEXT PRIMARY KEY NOT NULL,
        mission_id TEXT NOT NULL,
        mission_version TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN (
          'not-started', 'preparing', 'provisioning', 'ready', 'running',
          'paused', 'validating', 'completed', 'failed', 'cancelled',
          'resetting', 'recovery-required'
        )),
        lab_id TEXT REFERENCES labs(id) ON DELETE SET NULL,
        last_lab_topology_rev INTEGER,
        owner TEXT NOT NULL,
        started_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT,
        duration_ms INTEGER,
        failure_reason TEXT,
        recovery_detail TEXT,
        score_json TEXT,
        FOREIGN KEY (mission_id, mission_version)
          REFERENCES mission_catalog_versions(mission_id, version)
      );

      CREATE INDEX IF NOT EXISTS idx_mission_instances_mission
        ON mission_instances (mission_id, started_at DESC);

      CREATE INDEX IF NOT EXISTS idx_mission_instances_state
        ON mission_instances (state, updated_at DESC);

      CREATE TABLE IF NOT EXISTS mission_objective_progress (
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN (
          'locked', 'available', 'in-progress', 'validation-pending',
          'completed', 'failed', 'skipped'
        )),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        completed_at TEXT,
        failure_reason TEXT,
        last_validation_id TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (instance_id, objective_id)
      );

      CREATE TABLE IF NOT EXISTS mission_interactions (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT NOT NULL,
        interaction_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        submitted_by TEXT NOT NULL,
        validation_status TEXT NOT NULL CHECK (validation_status IN (
          'verified', 'rejected', 'inconclusive', 'unavailable', 'invalid-evidence'
        )),
        submitted_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_mission_interactions_instance
        ON mission_interactions (instance_id, objective_id, submitted_at DESC);

      CREATE TABLE IF NOT EXISTS mission_hint_usage (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT NOT NULL,
        hint_id TEXT NOT NULL,
        hint_level INTEGER NOT NULL CHECK (hint_level >= 1),
        score_penalty INTEGER NOT NULL CHECK (score_penalty >= 0),
        revealed_at TEXT NOT NULL,
        UNIQUE (instance_id, hint_id)
      );

      CREATE TABLE IF NOT EXISTS mission_evidence (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT,
        evidence_type TEXT NOT NULL,
        source TEXT NOT NULL,
        trust_class TEXT NOT NULL CHECK (trust_class IN (
          'controlled-fixture', 'user-submission', 'trusted-lab-metadata',
          'provider-fact', 'validation-record'
        )),
        validation_status TEXT NOT NULL CHECK (validation_status IN (
          'verified', 'rejected', 'inconclusive', 'unavailable', 'invalid-evidence'
        )),
        content_hash TEXT NOT NULL,
        summary TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_mission_evidence_instance
        ON mission_evidence (instance_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS mission_validations (
        id TEXT PRIMARY KEY NOT NULL,
        instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        objective_id TEXT NOT NULL,
        validator_type TEXT NOT NULL,
        validator_version TEXT NOT NULL,
        trust_level TEXT NOT NULL CHECK (trust_level IN (
          'controlled-fixture', 'user-submission', 'trusted-lab-metadata',
          'provider-fact', 'validation-record'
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

      CREATE INDEX IF NOT EXISTS idx_mission_validations_instance
        ON mission_validations (instance_id, objective_id, evaluated_at DESC);
    `);
  },
};
