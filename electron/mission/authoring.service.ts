import { z } from 'zod';
import type {
  AuthoredMissionVersionSummary,
  AuthoringDraftStatus,
  AuthoringValidationIssue,
  MissionAuthoringDraftRecord,
  MissionAuthoringReviewRecord,
  ReviewAuthoringDraftInput,
  SaveAuthoringDraftInput,
} from '@shared/contracts/academy';
import type { IpcErrorCode } from '@shared/contracts/errors';
import type { AuditEventType } from '@shared/contracts/execution';
import {
  MissionDefinitionSchema,
  type MissionDefinition,
} from '@shared/contracts/mission';
import type { SecurityAuditService } from '../execution/audit.service';
import { generateSecureId } from '../execution/canonical';
import { redactString } from '../security/redaction';
import type { DatabaseService } from '../services/database.service';
import type { LoggerService } from '../services/logger.service';
import {
  computeMissionContentHash,
  MissionDefinitionError,
  validateMissionDefinition,
} from './definition-validator';
import type { MissionEngineService } from './mission-engine.service';

export class AuthoringError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'AuthoringError';
    this.code = code;
  }
}

interface DraftRow {
  id: string;
  mission_id: string;
  version: string;
  title: string;
  status: AuthoringDraftStatus;
  definition_json: string;
  validation_errors_json: string;
  ai_generated: number;
  ai_interaction_id: string | null;
  author_notes: string;
  reviewer_notes: string;
  created_by: string;
  approved_by: string | null;
  created_at: string;
  updated_at: string;
  approved_at: string | null;
  published_at: string | null;
}

interface ReviewRow {
  id: string;
  draft_id: string;
  reviewer: string;
  action: MissionAuthoringReviewRecord['action'];
  validation_passed: number;
  notes: string;
  created_at: string;
}

interface AuthoredVersionRow {
  mission_id: string;
  version: string;
  draft_id: string;
  definition_json: string;
  content_sha256: string;
  source_class: 'user-authored' | 'ai-assisted-reviewed';
  approved_by: string;
  retired: number;
  published_at: string;
}

const DraftCandidateSchema = MissionDefinitionSchema.omit({ contentSha256: true }).extend({
  contentSha256: z.string().optional(),
});

function mapDraftRow(row: DraftRow): MissionAuthoringDraftRecord {
  let validationErrors: AuthoringValidationIssue[] = [];
  try {
    validationErrors = JSON.parse(row.validation_errors_json) as AuthoringValidationIssue[];
  } catch {
    validationErrors = [];
  }
  return {
    id: row.id,
    missionId: row.mission_id,
    version: row.version,
    title: row.title,
    status: row.status,
    definitionJson: row.definition_json,
    validationErrors,
    aiGenerated: row.ai_generated === 1,
    aiInteractionId: row.ai_interaction_id,
    authorNotes: row.author_notes,
    reviewerNotes: row.reviewer_notes,
    createdBy: row.created_by,
    approvedBy: row.approved_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    approvedAt: row.approved_at,
    publishedAt: row.published_at,
  };
}

function mapReviewRow(row: ReviewRow): MissionAuthoringReviewRecord {
  return {
    id: row.id,
    draftId: row.draft_id,
    reviewer: row.reviewer,
    action: row.action,
    validationPassed: row.validation_passed === 1,
    notes: row.notes,
    createdAt: row.created_at,
  };
}

function mapVersionSummary(row: AuthoredVersionRow): AuthoredMissionVersionSummary {
  return {
    missionId: row.mission_id,
    version: row.version,
    draftId: row.draft_id,
    contentSha256: row.content_sha256,
    sourceClass: row.source_class,
    approvedBy: row.approved_by,
    retired: row.retired === 1,
    publishedAt: row.published_at,
  };
}

/**
 * Loads active (non-retired) published authored missions from SQLite and
 * verifies each definition's schema, security constraints, and SHA-256 integrity.
 */
export function loadActiveAuthoredMissions(database: DatabaseService): MissionDefinition[] {
  const db = database.getConnection();
  const rows = db
    .prepare(
      `SELECT * FROM authored_mission_versions
       WHERE retired = 0
       ORDER BY published_at ASC`,
    )
    .all() as AuthoredVersionRow[];

  const latestByMission = new Map<string, MissionDefinition>();
  for (const row of rows) {
    const raw = JSON.parse(row.definition_json) as unknown;
    const validated = validateMissionDefinition(raw, { verifyContentHash: true });
    if (validated.contentSha256 !== row.content_sha256) {
      throw new MissionDefinitionError(
        `Published authored mission "${row.mission_id}@${row.version}" SHA-256 mismatch against database column.`,
        row.mission_id,
      );
    }
    latestByMission.set(validated.id, validated);
  }
  return [...latestByMission.values()];
}

/**
 * Merges bundled missions with published authored missions.
 * When a published authored mission shares a bundled ID with a newer version,
 * it supersedes that entry; otherwise it appends cleanly.
 */
export function mergeCatalogueWithAuthoredMissions(
  bundled: readonly MissionDefinition[],
  authored: readonly MissionDefinition[],
): MissionDefinition[] {
  const merged = new Map<string, MissionDefinition>();
  for (const def of bundled) {
    merged.set(def.id, def);
  }
  for (const def of authored) {
    merged.set(def.id, def);
  }
  return [...merged.values()];
}

export class MissionAuthoringService {
  private readonly database: DatabaseService;
  private readonly engine: MissionEngineService;
  private readonly bundledDefinitions: readonly MissionDefinition[];
  private readonly audit: SecurityAuditService;
  private readonly logger?: LoggerService;

  constructor(deps: {
    database: DatabaseService;
    engine: MissionEngineService;
    bundledDefinitions: readonly MissionDefinition[];
    audit: SecurityAuditService;
    logger?: LoggerService;
  }) {
    this.database = deps.database;
    this.engine = deps.engine;
    this.bundledDefinitions = deps.bundledDefinitions;
    this.audit = deps.audit;
    this.logger = deps.logger;
  }

  private emitAudit(input: {
    eventType: AuditEventType;
    actor: string;
    decision?: 'allow' | 'deny' | 'info' | 'error';
    outcome: string;
    message: string;
    metadata?: Record<string, unknown>;
  }): void {
    try {
      this.audit.record({
        eventType: input.eventType,
        actor: input.actor,
        decision: input.decision ?? 'info',
        outcome: input.outcome,
        message: input.message,
        metadata: input.metadata,
      });
    } catch {
      this.logger?.warn('authoring', 'audit-write-warning', `Failed to emit "${input.eventType}".`);
    }
  }

  private requireDraftRow(draftId: string): DraftRow {
    const row = this.database
      .getConnection()
      .prepare('SELECT * FROM mission_authoring_drafts WHERE id = ?')
      .get(draftId) as DraftRow | undefined;
    if (!row) {
      throw new AuthoringError('AUTHORING_DRAFT_NOT_FOUND', `Authoring draft "${draftId}" was not found.`);
    }
    return row;
  }

  syncCatalogueFromDatabase(): void {
    const authored = loadActiveAuthoredMissions(this.database);
    const merged = mergeCatalogueWithAuthoredMissions(this.bundledDefinitions, authored);
    this.engine.reloadCatalogueDefinitions(merged);
  }

  listDrafts(): MissionAuthoringDraftRecord[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM mission_authoring_drafts ORDER BY updated_at DESC')
      .all() as DraftRow[];
    return rows.map(mapDraftRow);
  }

  getDraft(draftId: string): MissionAuthoringDraftRecord {
    return mapDraftRow(this.requireDraftRow(draftId));
  }

  listReviews(draftId: string): MissionAuthoringReviewRecord[] {
    this.requireDraftRow(draftId);
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM mission_authoring_reviews WHERE draft_id = ? ORDER BY created_at DESC')
      .all(draftId) as ReviewRow[];
    return rows.map(mapReviewRow);
  }

  listPublishedVersions(): AuthoredMissionVersionSummary[] {
    const rows = this.database
      .getConnection()
      .prepare('SELECT * FROM authored_mission_versions ORDER BY published_at DESC')
      .all() as AuthoredVersionRow[];
    return rows.map(mapVersionSummary);
  }

  private collectKnownMissionIds(): Set<string> {
    const ids = new Set(this.bundledDefinitions.map((d) => d.id));
    for (const def of loadActiveAuthoredMissions(this.database)) {
      ids.add(def.id);
    }
    return ids;
  }

  /**
   * Validates candidate draft JSON and returns structured field-path diagnostics
   * alongside a canonical SHA-256-sealed MissionDefinition when valid.
   */
  private evaluateCandidateDefinition(params: {
    definitionJson: string;
    expectedMissionId: string;
    expectedVersion: string;
    aiGenerated: boolean;
  }): {
    issues: AuthoringValidationIssue[];
    validatedDefinition: MissionDefinition | null;
  } {
    const issues: AuthoringValidationIssue[] = [];
    let rawObj: unknown;
    try {
      rawObj = JSON.parse(params.definitionJson);
    } catch (err) {
      issues.push({
        path: 'definitionJson',
        message: `Invalid JSON syntax: ${err instanceof Error ? err.message : 'parse error'}`,
      });
      return { issues, validatedDefinition: null };
    }

    const schemaCheck = DraftCandidateSchema.safeParse(rawObj);
    if (!schemaCheck.success) {
      for (const issue of schemaCheck.error.issues.slice(0, 12)) {
        issues.push({
          path: issue.path.join('.') || 'root',
          message: issue.message,
        });
      }
      return { issues, validatedDefinition: null };
    }

    const candidateBody = { ...schemaCheck.data } as Record<string, unknown>;
    delete candidateBody.contentSha256;
    candidateBody.source = params.aiGenerated ? 'ai-assisted-reviewed' : 'user-authored';

    if (candidateBody.id !== params.expectedMissionId) {
      issues.push({
        path: 'id',
        message: `Mission JSON id "${String(candidateBody.id)}" must match draft missionId "${params.expectedMissionId}".`,
      });
    }
    if (candidateBody.version !== params.expectedVersion) {
      issues.push({
        path: 'version',
        message: `Mission JSON version "${String(candidateBody.version)}" must match draft version "${params.expectedVersion}".`,
      });
    }

    const knownIds = this.collectKnownMissionIds();
    knownIds.add(params.expectedMissionId);
    const prereqs = Array.isArray(candidateBody.prerequisites)
      ? (candidateBody.prerequisites as string[])
      : [];
    for (const prereq of prereqs) {
      if (prereq === params.expectedMissionId) {
        issues.push({ path: 'prerequisites', message: 'Mission cannot list itself as a prerequisite.' });
      } else if (!knownIds.has(prereq)) {
        issues.push({
          path: 'prerequisites',
          message: `Unknown prerequisite mission ID "${prereq}".`,
        });
      }
    }

    const sealedCandidate: MissionDefinition = {
      ...(candidateBody as Omit<MissionDefinition, 'contentSha256'>),
      contentSha256: computeMissionContentHash(
        candidateBody as Omit<MissionDefinition, 'contentSha256'>,
      ),
    };

    try {
      const verified = validateMissionDefinition(sealedCandidate, { verifyContentHash: true });
      if (issues.length > 0) {
        return { issues, validatedDefinition: null };
      }
      return { issues: [], validatedDefinition: verified };
    } catch (err) {
      issues.push({
        path: 'semantic',
        message: err instanceof Error ? err.message : 'Mission semantic validation failed.',
      });
      return { issues, validatedDefinition: null };
    }
  }

  saveDraft(input: SaveAuthoringDraftInput, actor = 'local-user'): MissionAuthoringDraftRecord {
    const db = this.database.getConnection();
    const now = new Date().toISOString();

    const duplicateVersion = db
      .prepare('SELECT 1 FROM authored_mission_versions WHERE mission_id = ? AND version = ?')
      .get(input.missionId, input.version);
    if (duplicateVersion) {
      throw new AuthoringError(
        'AUTHORING_INVALID_STATE',
        `Mission "${input.missionId}" version "${input.version}" is already published immutably. Increment the version string to publish updates.`,
      );
    }

    if (input.draftId) {
      const existing = this.requireDraftRow(input.draftId);
      if (existing.status === 'published' || existing.status === 'archived') {
        throw new AuthoringError(
          'AUTHORING_INVALID_STATE',
          `Draft "${existing.id}" is "${existing.status}" and cannot be edited in place. Create a new draft version instead.`,
        );
      }
      db.prepare(
        `UPDATE mission_authoring_drafts
         SET mission_id = ?, version = ?, title = ?, status = 'draft',
             definition_json = ?, validation_errors_json = '[]',
             author_notes = ?, approved_by = NULL, approved_at = NULL, updated_at = ?
         WHERE id = ?`,
      ).run(
        input.missionId,
        input.version,
        redactString(input.title.trim()),
        input.definitionJson,
        redactString((input.authorNotes ?? '').trim()),
        now,
        existing.id,
      );

      this.emitAudit({
        eventType: 'authoring.draft_saved',
        actor,
        outcome: 'updated',
        message: `Updated mission draft "${existing.id}" (${input.missionId}@${input.version}).`,
        metadata: { draftId: existing.id, missionId: input.missionId, version: input.version },
      });

      return this.getDraft(existing.id);
    }

    const draftId = generateSecureId('dft');
    db.prepare(
      `INSERT INTO mission_authoring_drafts (
         id, mission_id, version, title, status, definition_json, validation_errors_json,
         ai_generated, ai_interaction_id, author_notes, reviewer_notes,
         created_by, approved_by, created_at, updated_at, approved_at, published_at
       ) VALUES (?, ?, ?, ?, 'draft', ?, '[]', 0, NULL, ?, '', ?, NULL, ?, ?, NULL, NULL)`,
    ).run(
      draftId,
      input.missionId,
      input.version,
      redactString(input.title.trim()),
      input.definitionJson,
      redactString((input.authorNotes ?? '').trim()),
      actor,
      now,
      now,
    );

    this.emitAudit({
      eventType: 'authoring.draft_saved',
      actor,
      outcome: 'created',
      message: `Created mission draft "${draftId}" (${input.missionId}@${input.version}).`,
      metadata: { draftId, missionId: input.missionId, version: input.version },
    });

    return this.getDraft(draftId);
  }

  /**
   * Stores an AI-assisted candidate mission strictly as an unreviewed draft.
   * NEVER marks the draft approved or published.
   */
  createFromAiScenarioDraft(
    input: {
      candidateDef: Record<string, unknown>;
      aiInteractionId: string;
      authorNotes?: string;
    },
    actor = 'local-user',
  ): { draft: MissionAuthoringDraftRecord; validationPassed: boolean } {
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const rawId =
      typeof input.candidateDef.id === 'string' && /^[a-z0-9][a-z0-9-]{2,79}$/.test(input.candidateDef.id)
        ? input.candidateDef.id
        : `mission-ai-${generateSecureId('m').slice(-8).toLowerCase()}`;
    const rawVersion =
      typeof input.candidateDef.version === 'string' && /^\d+\.\d+\.\d+$/.test(input.candidateDef.version)
        ? input.candidateDef.version
        : '1.0.0';
    const rawTitle =
      typeof input.candidateDef.title === 'string' && input.candidateDef.title.trim().length >= 3
        ? input.candidateDef.title.trim().slice(0, 120)
        : 'AI Candidate Mission Draft';

    const sanitizedCandidate: Record<string, unknown> = {
      ...input.candidateDef,
      id: rawId,
      version: rawVersion,
      title: rawTitle,
      source: 'ai-assisted-reviewed',
    };
    delete sanitizedCandidate.contentSha256;

    const definitionJson = JSON.stringify(sanitizedCandidate, null, 2);
    const evalRes = this.evaluateCandidateDefinition({
      definitionJson,
      expectedMissionId: rawId,
      expectedVersion: rawVersion,
      aiGenerated: true,
    });

    const validationPassed = evalRes.issues.length === 0;
    const status: AuthoringDraftStatus = validationPassed ? 'draft' : 'validation-failed';
    const draftId = generateSecureId('dft');

    db.prepare(
      `INSERT INTO mission_authoring_drafts (
         id, mission_id, version, title, status, definition_json, validation_errors_json,
         ai_generated, ai_interaction_id, author_notes, reviewer_notes,
         created_by, approved_by, created_at, updated_at, approved_at, published_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 'ai-generated-unreviewed', ?, NULL, ?, ?, NULL, NULL)`,
    ).run(
      draftId,
      rawId,
      rawVersion,
      redactString(rawTitle),
      status,
      definitionJson,
      JSON.stringify(evalRes.issues),
      input.aiInteractionId,
      redactString((input.authorNotes ?? 'Generated via AI Assistant; requires human validation & review before approval.').trim()),
      actor,
      now,
      now,
    );

    this.emitAudit({
      eventType: 'authoring.draft_saved',
      actor,
      outcome: 'ai-draft-saved',
      message: `Saved unreviewed AI scenario draft "${draftId}" (${rawId}@${rawVersion}); human approval required before catalogue inclusion.`,
      metadata: {
        draftId,
        aiInteractionId: input.aiInteractionId,
        validationPassed,
      },
    });

    return {
      draft: this.getDraft(draftId),
      validationPassed,
    };
  }

  validateDraft(draftId: string, actor = 'local-user'): MissionAuthoringDraftRecord {
    const row = this.requireDraftRow(draftId);
    if (row.status === 'published' || row.status === 'archived') {
      throw new AuthoringError(
        'AUTHORING_INVALID_STATE',
        `Cannot validate draft "${row.id}" in "${row.status}" state.`,
      );
    }

    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const { issues } = this.evaluateCandidateDefinition({
      definitionJson: row.definition_json,
      expectedMissionId: row.mission_id,
      expectedVersion: row.version,
      aiGenerated: row.ai_generated === 1,
    });

    const validationPassed = issues.length === 0;
    const nextStatus: AuthoringDraftStatus = validationPassed
      ? row.status === 'validation-failed'
        ? 'draft'
        : row.status
      : 'validation-failed';

    const tx = db.transaction(() => {
      db.prepare(
        `UPDATE mission_authoring_drafts
         SET status = ?, validation_errors_json = ?, updated_at = ?
         WHERE id = ?`,
      ).run(nextStatus, JSON.stringify(issues), now, row.id);

      db.prepare(
        `INSERT INTO mission_authoring_reviews (
           id, draft_id, reviewer, action, validation_passed, notes, created_at
         ) VALUES (?, ?, ?, 'validate', ?, ?, ?)`,
      ).run(
        generateSecureId('rev'),
        row.id,
        actor,
        validationPassed ? 1 : 0,
        validationPassed
          ? 'Schema, security, and scoring validation passed.'
          : `${issues.length} validation diagnostic(s) reported.`,
        now,
      );
    });
    tx();

    this.emitAudit({
      eventType: 'authoring.draft_validated',
      actor,
      decision: validationPassed ? 'allow' : 'deny',
      outcome: validationPassed ? 'valid' : 'validation-failed',
      message: `Validated draft "${row.id}" (${validationPassed ? '0 errors' : `${issues.length} error(s)`}).`,
      metadata: { draftId: row.id, issueCount: issues.length },
    });

    return this.getDraft(row.id);
  }

  reviewDraft(input: ReviewAuthoringDraftInput, actor = 'local-user'): MissionAuthoringDraftRecord {
    const row = this.requireDraftRow(input.draftId);
    const db = this.database.getConnection();
    const now = new Date().toISOString();
    const note = redactString((input.notes ?? '').trim());

    const evalRes = this.evaluateCandidateDefinition({
      definitionJson: row.definition_json,
      expectedMissionId: row.mission_id,
      expectedVersion: row.version,
      aiGenerated: row.ai_generated === 1,
    });
    const validationPassed = evalRes.issues.length === 0 && evalRes.validatedDefinition !== null;

    if (input.decision === 'submit-for-review') {
      if (row.status !== 'draft' && row.status !== 'validation-failed') {
        throw new AuthoringError(
          'AUTHORING_INVALID_STATE',
          `Draft "${row.id}" must be in "draft" or "validation-failed" state before submitting for review.`,
        );
      }
      if (!validationPassed) {
        db.prepare(
          `UPDATE mission_authoring_drafts
           SET status = 'validation-failed', validation_errors_json = ?, updated_at = ?
           WHERE id = ?`,
        ).run(JSON.stringify(evalRes.issues), now, row.id);
        throw new AuthoringError(
          'AUTHORING_VALIDATION_FAILED',
          `Draft failed validation (${evalRes.issues[0]?.path}: ${evalRes.issues[0]?.message}). Fix diagnostics before review submission.`,
        );
      }

      db.transaction(() => {
        db.prepare(
          `UPDATE mission_authoring_drafts
           SET status = 'ready-for-review', validation_errors_json = '[]',
               reviewer_notes = COALESCE(NULLIF(?, ''), reviewer_notes), updated_at = ?
           WHERE id = ?`,
        ).run(note, now, row.id);
        db.prepare(
          `INSERT INTO mission_authoring_reviews (
             id, draft_id, reviewer, action, validation_passed, notes, created_at
           ) VALUES (?, ?, ?, 'submit-for-review', 1, ?, ?)`,
        ).run(generateSecureId('rev'), row.id, actor, note || 'Submitted for human review.', now);
      })();

      this.emitAudit({
        eventType: 'authoring.draft_reviewed',
        actor,
        outcome: 'ready-for-review',
        message: `Draft "${row.id}" submitted for review.`,
        metadata: { draftId: row.id },
      });
      return this.getDraft(row.id);
    }

    if (input.decision === 'request-changes' || input.decision === 'reject') {
      if (row.status !== 'ready-for-review' && row.status !== 'approved') {
        throw new AuthoringError(
          'AUTHORING_INVALID_STATE',
          `Cannot reject/request changes on draft "${row.id}" in "${row.status}" state.`,
        );
      }
      db.transaction(() => {
        db.prepare(
          `UPDATE mission_authoring_drafts
           SET status = 'draft', approved_by = NULL, approved_at = NULL,
               reviewer_notes = ?, updated_at = ?
           WHERE id = ?`,
        ).run(note || `Changes requested (${input.decision}).`, now, row.id);
        db.prepare(
          `INSERT INTO mission_authoring_reviews (
             id, draft_id, reviewer, action, validation_passed, notes, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          generateSecureId('rev'),
          row.id,
          actor,
          input.decision,
          validationPassed ? 1 : 0,
          note || `Returned draft to author (${input.decision}).`,
          now,
        );
      })();

      this.emitAudit({
        eventType: 'authoring.draft_reviewed',
        actor,
        decision: 'deny',
        outcome: input.decision,
        message: `Reviewer action "${input.decision}" on draft "${row.id}".`,
        metadata: { draftId: row.id },
      });
      return this.getDraft(row.id);
    }

    if (input.decision === 'approve') {
      if (row.status !== 'ready-for-review') {
        throw new AuthoringError(
          'AUTHORING_INVALID_STATE',
          `Draft "${row.id}" must be "ready-for-review" before approval (current: "${row.status}").`,
        );
      }
      if (!validationPassed) {
        throw new AuthoringError(
          'AUTHORING_VALIDATION_FAILED',
          `Cannot approve draft "${row.id}": definition failed strict validation.`,
        );
      }
      db.transaction(() => {
        db.prepare(
          `UPDATE mission_authoring_drafts
           SET status = 'approved', validation_errors_json = '[]',
               approved_by = ?, approved_at = ?,
               reviewer_notes = ?, updated_at = ?
           WHERE id = ?`,
        ).run(actor, now, note || 'Approved for publication.', now, row.id);
        db.prepare(
          `INSERT INTO mission_authoring_reviews (
             id, draft_id, reviewer, action, validation_passed, notes, created_at
           ) VALUES (?, ?, ?, 'approve', 1, ?, ?)`,
        ).run(generateSecureId('rev'), row.id, actor, note || 'Approved for publication.', now);
      })();

      this.emitAudit({
        eventType: 'authoring.draft_reviewed',
        actor,
        decision: 'allow',
        outcome: 'approved',
        message: `Approved draft "${row.id}" (${row.mission_id}@${row.version}).`,
        metadata: { draftId: row.id, aiGenerated: row.ai_generated === 1 },
      });
      return this.getDraft(row.id);
    }

    if (input.decision === 'publish') {
      if (row.status !== 'approved' || !row.approved_by) {
        throw new AuthoringError(
          'AUTHORING_INVALID_STATE',
          `Draft "${row.id}" must be explicitly approved before publishing.`,
        );
      }
      if (!validationPassed || !evalRes.validatedDefinition) {
        throw new AuthoringError(
          'AUTHORING_VALIDATION_FAILED',
          `Draft "${row.id}" failed final publication validation checks.`,
        );
      }

      const duplicate = db
        .prepare('SELECT 1 FROM authored_mission_versions WHERE mission_id = ? AND version = ?')
        .get(evalRes.validatedDefinition.id, evalRes.validatedDefinition.version);
      if (duplicate) {
        throw new AuthoringError(
          'AUTHORING_INVALID_STATE',
          `Version "${evalRes.validatedDefinition.id}@${evalRes.validatedDefinition.version}" already exists immutably.`,
        );
      }

      const verifiedDef = evalRes.validatedDefinition;
      const sourceClass = row.ai_generated === 1 ? 'ai-assisted-reviewed' : 'user-authored';

      db.transaction(() => {
        db.prepare(
          `INSERT INTO authored_mission_versions (
             mission_id, version, draft_id, definition_json, content_sha256,
             source_class, approved_by, retired, published_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`,
        ).run(
          verifiedDef.id,
          verifiedDef.version,
          row.id,
          JSON.stringify(verifiedDef),
          verifiedDef.contentSha256,
          sourceClass,
          row.approved_by,
          now,
        );

        db.prepare(
          `UPDATE mission_authoring_drafts
           SET status = 'published', published_at = ?, updated_at = ?
           WHERE id = ?`,
        ).run(now, now, row.id);

        db.prepare(
          `INSERT INTO mission_authoring_reviews (
             id, draft_id, reviewer, action, validation_passed, notes, created_at
           ) VALUES (?, ?, ?, 'publish', 1, ?, ?)`,
        ).run(
          generateSecureId('rev'),
          row.id,
          actor,
          note || `Published immutable ${sourceClass} mission version.`,
          now,
        );
      })();

      this.syncCatalogueFromDatabase();

      this.emitAudit({
        eventType: 'authoring.version_published',
        actor,
        decision: 'allow',
        outcome: 'published',
        message: `Published mission "${verifiedDef.id}" v${verifiedDef.version} (${sourceClass}, sha256=${verifiedDef.contentSha256.slice(0, 12)}...).`,
        metadata: {
          draftId: row.id,
          missionId: verifiedDef.id,
          version: verifiedDef.version,
          sourceClass,
          contentSha256: verifiedDef.contentSha256,
        },
      });
      return this.getDraft(row.id);
    }

    // archive
    if (row.status === 'published') {
      throw new AuthoringError(
        'AUTHORING_INVALID_STATE',
        'Use archivePublishedVersion for already published versions.',
      );
    }
    db.transaction(() => {
      db.prepare(
        `UPDATE mission_authoring_drafts SET status = 'archived', updated_at = ? WHERE id = ?`,
      ).run(now, row.id);
      db.prepare(
        `INSERT INTO mission_authoring_reviews (
           id, draft_id, reviewer, action, validation_passed, notes, created_at
         ) VALUES (?, ?, ?, 'archive', ?, ?, ?)`,
      ).run(generateSecureId('rev'), row.id, actor, validationPassed ? 1 : 0, note || 'Archived draft.', now);
    })();

    return this.getDraft(row.id);
  }

  archivePublishedVersion(
    missionId: string,
    version: string,
    actor = 'local-user',
  ): AuthoredMissionVersionSummary {
    const db = this.database.getConnection();
    const row = db
      .prepare('SELECT * FROM authored_mission_versions WHERE mission_id = ? AND version = ?')
      .get(missionId, version) as AuthoredVersionRow | undefined;
    if (!row) {
      throw new AuthoringError(
        'AUTHORING_DRAFT_NOT_FOUND',
        `Published version "${missionId}@${version}" was not found.`,
      );
    }
    const now = new Date().toISOString();
    db.transaction(() => {
      // Only flips `retired = 1`; immutable definition_json/sha256 triggers stay intact.
      db.prepare(
        `UPDATE authored_mission_versions SET retired = 1 WHERE mission_id = ? AND version = ?`,
      ).run(missionId, version);
      db.prepare(
        `UPDATE mission_authoring_drafts SET status = 'archived', updated_at = ? WHERE id = ?`,
      ).run(now, row.draft_id);
      db.prepare(
        `INSERT INTO mission_authoring_reviews (
           id, draft_id, reviewer, action, validation_passed, notes, created_at
         ) VALUES (?, ?, ?, 'archive', 1, ?, ?)`,
      ).run(generateSecureId('rev'), row.draft_id, actor, `Retired published version ${version}.`, now);
    })();

    this.syncCatalogueFromDatabase();

    this.emitAudit({
      eventType: 'authoring.version_archived',
      actor,
      outcome: 'archived',
      message: `Retired authored mission version "${missionId}@${version}".`,
      metadata: { missionId, version },
    });

    const updated = db
      .prepare('SELECT * FROM authored_mission_versions WHERE mission_id = ? AND version = ?')
      .get(missionId, version) as AuthoredVersionRow;
    return mapVersionSummary(updated);
  }
}
