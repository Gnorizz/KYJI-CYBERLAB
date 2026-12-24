import type Database from 'better-sqlite3';
import type { MigrationDefinition } from '../schema/types';

/**
 * Migration 011 — Phase 9: Academy, Learning Progression, Mission Authoring & Campaigns.
 *
 * Strictly additive and non-destructive: preserves all Phases 1–8 tables and records.
 * Note on existing Phase 4 tables: `mission_catalog_versions` continues to store
 * active/historical mission versions; `authored_mission_versions` holds immutable
 * published authored definitions with SQLite update/delete protection triggers.
 */
export const migration011Phase9AcademyAuthoring: MigrationDefinition = {
  version: 11,
  name: '011_phase9_academy_authoring',
  description:
    'Adds Academy learning paths, courses, enrolments, lesson/assessment progress, achievements, mission authoring drafts/reviews/versions, and campaign evidence links.',
  destructive: false,
  up(db: Database.Database) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS academy_learning_paths (
        id TEXT PRIMARY KEY NOT NULL,
        title TEXT NOT NULL,
        subtitle TEXT NOT NULL,
        difficulty TEXT NOT NULL CHECK (difficulty IN ('introductory', 'intermediate', 'advanced', 'expert')),
        estimated_hours REAL NOT NULL CHECK (estimated_hours > 0),
        course_count INTEGER NOT NULL CHECK (course_count >= 1),
        content_sha256 TEXT NOT NULL,
        synced_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS academy_courses (
        id TEXT PRIMARY KEY NOT NULL,
        path_id TEXT NOT NULL REFERENCES academy_learning_paths(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        difficulty TEXT NOT NULL CHECK (difficulty IN ('introductory', 'intermediate', 'advanced', 'expert')),
        estimated_minutes INTEGER NOT NULL CHECK (estimated_minutes >= 5),
        module_count INTEGER NOT NULL CHECK (module_count >= 1),
        lesson_count INTEGER NOT NULL CHECK (lesson_count >= 1),
        passing_score_percent INTEGER NOT NULL CHECK (passing_score_percent BETWEEN 50 AND 100),
        content_sha256 TEXT NOT NULL,
        synced_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_academy_courses_path
        ON academy_courses (path_id, difficulty);

      CREATE TABLE IF NOT EXISTS academy_enrolments (
        course_id TEXT PRIMARY KEY NOT NULL REFERENCES academy_courses(id) ON DELETE CASCADE,
        status TEXT NOT NULL CHECK (status IN ('enrolled', 'in-progress', 'completed')),
        current_module_id TEXT,
        current_lesson_id TEXT,
        enrolled_at TEXT NOT NULL,
        last_activity_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS academy_lesson_progress (
        course_id TEXT NOT NULL REFERENCES academy_courses(id) ON DELETE CASCADE,
        lesson_id TEXT NOT NULL,
        viewed_at TEXT,
        knowledge_check_passed INTEGER NOT NULL DEFAULT 0 CHECK (knowledge_check_passed IN (0, 1)),
        practical_verified INTEGER NOT NULL DEFAULT 0 CHECK (practical_verified IN (0, 1)),
        practical_evidence_ref TEXT,
        completed INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
        completed_at TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (course_id, lesson_id)
      );

      CREATE INDEX IF NOT EXISTS idx_academy_lesson_progress_completed
        ON academy_lesson_progress (course_id, completed);

      CREATE TABLE IF NOT EXISTS academy_assessment_attempts (
        id TEXT PRIMARY KEY NOT NULL,
        course_id TEXT NOT NULL REFERENCES academy_courses(id) ON DELETE CASCADE,
        total_questions INTEGER NOT NULL CHECK (total_questions >= 1),
        correct_answers INTEGER NOT NULL CHECK (correct_answers >= 0),
        score_percent INTEGER NOT NULL CHECK (score_percent BETWEEN 0 AND 100),
        passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
        answers_digest TEXT NOT NULL,
        evaluated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_academy_assessments_course
        ON academy_assessment_attempts (course_id, evaluated_at DESC);

      CREATE TABLE IF NOT EXISTS academy_achievements (
        id TEXT PRIMARY KEY NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('course-completed', 'path-completed', 'mission-completed', 'campaign-completed')),
        ref_id TEXT NOT NULL,
        title TEXT NOT NULL,
        detail TEXT NOT NULL,
        earned_at TEXT NOT NULL,
        UNIQUE (kind, ref_id)
      );

      CREATE TABLE IF NOT EXISTS mission_authoring_drafts (
        id TEXT PRIMARY KEY NOT NULL,
        mission_id TEXT NOT NULL,
        version TEXT NOT NULL,
        title TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN (
          'draft', 'validation-failed', 'ready-for-review', 'approved', 'published', 'archived'
        )),
        definition_json TEXT NOT NULL,
        validation_errors_json TEXT NOT NULL DEFAULT '[]',
        ai_generated INTEGER NOT NULL DEFAULT 0 CHECK (ai_generated IN (0, 1)),
        ai_interaction_id TEXT,
        author_notes TEXT NOT NULL DEFAULT '',
        reviewer_notes TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        approved_by TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        approved_at TEXT,
        published_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_mission_authoring_drafts_status
        ON mission_authoring_drafts (status, updated_at DESC);

      CREATE INDEX IF NOT EXISTS idx_mission_authoring_drafts_mission
        ON mission_authoring_drafts (mission_id, version);

      CREATE TABLE IF NOT EXISTS authored_mission_versions (
        mission_id TEXT NOT NULL,
        version TEXT NOT NULL,
        draft_id TEXT NOT NULL REFERENCES mission_authoring_drafts(id),
        definition_json TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        source_class TEXT NOT NULL CHECK (source_class IN ('user-authored', 'ai-assisted-reviewed')),
        approved_by TEXT NOT NULL,
        retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
        published_at TEXT NOT NULL,
        PRIMARY KEY (mission_id, version)
      );

      CREATE TRIGGER IF NOT EXISTS trg_authored_mission_versions_immutable_update
      BEFORE UPDATE ON authored_mission_versions
      WHEN NEW.definition_json != OLD.definition_json
        OR NEW.content_sha256 != OLD.content_sha256
        OR NEW.mission_id != OLD.mission_id
        OR NEW.version != OLD.version
        OR NEW.source_class != OLD.source_class
        OR NEW.approved_by != OLD.approved_by
      BEGIN
        SELECT RAISE(ABORT, 'authored_mission_versions published definitions are immutable');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_authored_mission_versions_immutable_delete
      BEFORE DELETE ON authored_mission_versions
      BEGIN
        SELECT RAISE(ABORT, 'authored_mission_versions published records cannot be deleted');
      END;

      CREATE TABLE IF NOT EXISTS mission_authoring_reviews (
        id TEXT PRIMARY KEY NOT NULL,
        draft_id TEXT NOT NULL REFERENCES mission_authoring_drafts(id) ON DELETE CASCADE,
        reviewer TEXT NOT NULL,
        action TEXT NOT NULL CHECK (action IN (
          'validate', 'submit-for-review', 'request-changes', 'approve', 'reject', 'publish', 'archive'
        )),
        validation_passed INTEGER NOT NULL CHECK (validation_passed IN (0, 1)),
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_mission_authoring_reviews_draft
        ON mission_authoring_reviews (draft_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS campaign_progress_links (
        id TEXT PRIMARY KEY NOT NULL,
        campaign_id TEXT NOT NULL,
        stage_order INTEGER NOT NULL CHECK (stage_order >= 1),
        mission_id TEXT NOT NULL,
        mission_instance_id TEXT NOT NULL REFERENCES mission_instances(id) ON DELETE CASCADE,
        linked_lab_id TEXT REFERENCES labs(id) ON DELETE SET NULL,
        linked_case_id TEXT REFERENCES forensic_cases(id) ON DELETE SET NULL,
        linked_investigation_id TEXT REFERENCES investigations(id) ON DELETE SET NULL,
        evidence_source_mode TEXT NOT NULL CHECK (evidence_source_mode IN ('real-persisted-lab', 'controlled-dataset')),
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_campaign_progress_links_campaign
        ON campaign_progress_links (campaign_id, stage_order, created_at DESC);
    `);
  },
};
