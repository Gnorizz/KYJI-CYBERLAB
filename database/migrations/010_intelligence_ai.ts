import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

export const migration010IntelligenceAi: MigrationDefinition = {
  version: 10,
  name: '010_intelligence_ai',
  description:
    'Adds AI provider configuration, OS-encrypted main-process credential storage, redacted advisory interactions, approval-gated action proposals, and evidence-grounded AI report drafts.',
  destructive: false,
  up(db: Database.Database) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS ai_provider_configs (
        provider_id TEXT PRIMARY KEY NOT NULL CHECK (provider_id IN ('gemini', 'ollama')),
        is_active INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
        enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
        model_name TEXT NOT NULL,
        endpoint_url TEXT,
        thinking_level TEXT NOT NULL DEFAULT 'medium' CHECK (thinking_level IN ('minimal', 'low', 'medium', 'high')),
        updated_at TEXT NOT NULL
      );

      INSERT OR IGNORE INTO ai_provider_configs (
        provider_id, is_active, enabled, model_name, endpoint_url, thinking_level, updated_at
      ) VALUES
        ('gemini', 1, 1, 'gemini-helium', NULL, 'medium', '2026-01-01T00:00:00.000Z'),
        ('ollama', 0, 1, 'llama3.2', 'http://127.0.0.1:11434', 'medium', '2026-01-01T00:00:00.000Z');

      CREATE TABLE IF NOT EXISTS ai_provider_credentials (
        provider_id TEXT PRIMARY KEY NOT NULL CHECK (provider_id IN ('gemini', 'ollama')),
        storage_mode TEXT NOT NULL CHECK (storage_mode IN ('safeStorage')),
        ciphertext_b64 TEXT NOT NULL,
        fingerprint_sha256 TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_interactions (
        id TEXT PRIMARY KEY NOT NULL,
        provider_id TEXT NOT NULL CHECK (provider_id IN ('gemini', 'ollama')),
        model_name TEXT NOT NULL,
        mode TEXT NOT NULL CHECK (mode IN ('assistant', 'report-draft')),
        scope_type TEXT NOT NULL CHECK (scope_type IN ('general', 'operation-run', 'mission-instance', 'defensive-investigation', 'network-lab', 'forensic-case')),
        scope_ref_id TEXT,
        user_prompt_redacted TEXT NOT NULL,
        redacted_context_summary TEXT NOT NULL,
        response_json TEXT,
        epistemic_label TEXT NOT NULL DEFAULT 'ai-interpretation' CHECK (epistemic_label IN ('ai-interpretation', 'ai-assisted-draft')),
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'cancelled', 'failed')),
        error_code TEXT,
        error_message TEXT,
        created_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_ai_interactions_created
        ON ai_interactions (created_at DESC);

      CREATE TABLE IF NOT EXISTS ai_action_proposals (
        id TEXT PRIMARY KEY NOT NULL,
        interaction_id TEXT NOT NULL,
        lab_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        proposal_kind TEXT NOT NULL CHECK (proposal_kind IN ('tool-operation', 'forensic-acquisition')),
        tool_id TEXT NOT NULL,
        operation_category TEXT NOT NULL,
        parameters_json TEXT NOT NULL,
        risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
        rationale TEXT NOT NULL,
        expected_effect TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('proposed', 'submitted-for-approval', 'rejected', 'expired')),
        linked_approval_id TEXT,
        linked_job_id TEXT,
        linked_run_id TEXT,
        created_at TEXT NOT NULL,
        decided_at TEXT,
        FOREIGN KEY (interaction_id) REFERENCES ai_interactions(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_ai_proposals_interaction
        ON ai_action_proposals (interaction_id, status);

      CREATE TABLE IF NOT EXISTS ai_report_drafts (
        id TEXT PRIMARY KEY NOT NULL,
        case_id TEXT NOT NULL,
        interaction_id TEXT NOT NULL,
        provider_id TEXT NOT NULL CHECK (provider_id IN ('gemini', 'ollama')),
        model_name TEXT NOT NULL,
        title TEXT NOT NULL,
        executive_summary TEXT NOT NULL,
        observed_facts_refs_json TEXT NOT NULL,
        interpretations_json TEXT NOT NULL,
        recommendations_json TEXT NOT NULL,
        uncertainty_notes TEXT NOT NULL,
        source_evidence_ids_json TEXT NOT NULL,
        epistemic_label TEXT NOT NULL DEFAULT 'ai-assisted-draft' CHECK (epistemic_label = 'ai-assisted-draft'),
        redacted INTEGER NOT NULL DEFAULT 1 CHECK (redacted = 1),
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE CASCADE,
        FOREIGN KEY (interaction_id) REFERENCES ai_interactions(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_ai_report_drafts_case
        ON ai_report_drafts (case_id, created_at DESC);
    `);
  },
};
