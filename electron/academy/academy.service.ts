import { createHash } from 'node:crypto';
import type {
  AcademyAchievement,
  AcademyProgressReport,
  AssessmentAttemptRecord,
  AssessmentOutcome,
  CourseDetailView,
  CourseSummary,
  KnowledgeCheckOutcome,
  LearningPathSummary,
  LessonDetailView,
  LessonProgressSummary,
  SubmitCourseAssessmentInput,
  SubmitKnowledgeCheckInput,
  VerifyLessonPracticalInput,
} from '@shared/contracts/academy';
import type { AuditEventType } from '@shared/contracts/execution';
import type { SecurityAuditService } from '../execution/audit.service';
import { generateSecureId } from '../execution/canonical';
import type { DatabaseService } from '../services/database.service';
import type { LoggerService } from '../services/logger.service';
import {
  ACADEMY_COURSES,
  ACADEMY_LEARNING_PATHS,
  computeCurriculumHash,
  type CourseDefinition,
  type LearningPathDefinition,
} from './curriculum';
import { AcademyError } from './errors';

interface EnrolmentRow {
  course_id: string;
  status: 'enrolled' | 'in-progress' | 'completed';
  current_module_id: string | null;
  current_lesson_id: string | null;
  enrolled_at: string;
  last_activity_at: string;
  completed_at: string | null;
}

interface LessonProgressRow {
  course_id: string;
  lesson_id: string;
  viewed_at: string | null;
  knowledge_check_passed: number;
  practical_verified: number;
  practical_evidence_ref: string | null;
  completed: number;
  completed_at: string | null;
  updated_at: string;
}

interface AssessmentAttemptRow {
  id: string;
  course_id: string;
  total_questions: number;
  correct_answers: number;
  score_percent: number;
  passed: number;
  answers_digest: string;
  evaluated_at: string;
}

interface AchievementRow {
  id: string;
  kind: AcademyAchievement['kind'];
  ref_id: string;
  title: string;
  detail: string;
  earned_at: string;
}

export interface CampaignMetaForAchievements {
  readonly campaignId: string;
  readonly codename: string;
  readonly missionIds: readonly string[];
}

export class AcademyService {
  private readonly database: DatabaseService;
  private readonly audit: SecurityAuditService;
  private readonly logger?: LoggerService;
  private readonly courseById: ReadonlyMap<string, CourseDefinition>;
  private readonly pathById: ReadonlyMap<string, LearningPathDefinition>;
  private campaignMetaProvider?: () => readonly CampaignMetaForAchievements[];
  private missionCountProvider?: () => number;

  constructor(deps: {
    database: DatabaseService;
    audit: SecurityAuditService;
    logger?: LoggerService;
  }) {
    this.database = deps.database;
    this.audit = deps.audit;
    this.logger = deps.logger;
    this.courseById = new Map(ACADEMY_COURSES.map((c) => [c.id, c]));
    this.pathById = new Map(ACADEMY_LEARNING_PATHS.map((p) => [p.id, p]));
  }

  bindMissionMetadataProviders(providers: {
    getCampaignMeta: () => readonly CampaignMetaForAchievements[];
    getTotalMissionsCount: () => number;
  }): void {
    this.campaignMetaProvider = providers.getCampaignMeta;
    this.missionCountProvider = providers.getTotalMissionsCount;
  }

  private emitAudit(input: {
    eventType: AuditEventType;
    actor: string;
    outcome: string;
    decision?: 'allow' | 'deny' | 'info' | 'error';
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
      this.logger?.warn('academy', 'audit-write-warning', `Could not write academy audit event "${input.eventType}".`);
    }
  }

  /**
   * Synchronizes bundled learning paths and courses into SQLite.
   */
  syncCurriculum(): void {
    const db = this.database.getConnection();
    const now = new Date().toISOString();

    const pathStmt = db.prepare(`
      INSERT INTO academy_learning_paths (
        id, title, subtitle, difficulty, estimated_hours, course_count, content_sha256, synced_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        title = excluded.title,
        subtitle = excluded.subtitle,
        difficulty = excluded.difficulty,
        estimated_hours = excluded.estimated_hours,
        course_count = excluded.course_count,
        content_sha256 = excluded.content_sha256,
        synced_at = excluded.synced_at
    `);

    const courseStmt = db.prepare(`
      INSERT INTO academy_courses (
        id, path_id, title, difficulty, estimated_minutes, module_count,
        lesson_count, passing_score_percent, content_sha256, synced_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        path_id = excluded.path_id,
        title = excluded.title,
        difficulty = excluded.difficulty,
        estimated_minutes = excluded.estimated_minutes,
        module_count = excluded.module_count,
        lesson_count = excluded.lesson_count,
        passing_score_percent = excluded.passing_score_percent,
        content_sha256 = excluded.content_sha256,
        synced_at = excluded.synced_at
    `);

    const tx = db.transaction(() => {
      for (const path of ACADEMY_LEARNING_PATHS) {
        pathStmt.run(
          path.id,
          path.title,
          path.subtitle,
          path.difficulty,
          path.estimatedHours,
          path.courseIds.length,
          computeCurriculumHash(path),
          now,
        );
      }

      for (const course of ACADEMY_COURSES) {
        const lessonCount = course.modules.reduce((acc, m) => acc + m.lessons.length, 0);
        courseStmt.run(
          course.id,
          course.pathId,
          course.title,
          course.difficulty,
          course.estimatedMinutes,
          course.modules.length,
          lessonCount,
          course.passingScorePercent,
          computeCurriculumHash(course),
          now,
        );
      }
    });
    tx();
  }

  private requireCourse(courseId: string): CourseDefinition {
    const course = this.courseById.get(courseId);
    if (!course) {
      throw new AcademyError('ACADEMY_NOT_FOUND', `Course "${courseId}" was not found.`);
    }
    return course;
  }

  private requireLesson(course: CourseDefinition, lessonId: string) {
    for (const mod of course.modules) {
      const lesson = mod.lessons.find((l) => l.id === lessonId);
      if (lesson) {
        return { module: mod, lesson };
      }
    }
    throw new AcademyError(
      'ACADEMY_NOT_FOUND',
      `Lesson "${lessonId}" was not found in course "${course.id}".`,
    );
  }

  private getCompletedCourseIdSet(): Set<string> {
    const rows = this.database
      .getConnection()
      .prepare("SELECT course_id FROM academy_enrolments WHERE status = 'completed'")
      .all() as Array<{ course_id: string }>;
    return new Set(rows.map((r) => r.course_id));
  }

  private buildCourseSummary(
    course: CourseDefinition,
    completedCourseIds: ReadonlySet<string>,
  ): CourseSummary {
    const db = this.database.getConnection();
    const enrolment = db
      .prepare('SELECT * FROM academy_enrolments WHERE course_id = ?')
      .get(course.id) as EnrolmentRow | undefined;

    const lessonCount = course.modules.reduce((sum, m) => sum + m.lessons.length, 0);
    const completedLessonsRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM academy_lesson_progress WHERE course_id = ? AND completed = 1')
      .get(course.id) as { cnt: number };

    const bestAttempt = db
      .prepare(
        `SELECT MAX(score_percent) AS best_score, MAX(passed) AS any_passed
         FROM academy_assessment_attempts WHERE course_id = ?`,
      )
      .get(course.id) as { best_score: number | null; any_passed: number | null };

    const missingPrereqs = course.prerequisites.filter((p) => !completedCourseIds.has(p));
    const missingPrerequisiteTitles = missingPrereqs.map(
      (id) => this.courseById.get(id)?.title ?? id,
    );

    return {
      id: course.id,
      pathId: course.pathId,
      title: course.title,
      description: course.description,
      difficulty: course.difficulty,
      estimatedMinutes: course.estimatedMinutes,
      prerequisites: [...course.prerequisites],
      learningObjectives: [...course.learningObjectives],
      linkedMissionIds: [...course.linkedMissionIds],
      moduleCount: course.modules.length,
      lessonCount,
      completedLessonsCount: completedLessonsRow.cnt,
      passingScorePercent: course.passingScorePercent,
      enrolmentStatus: enrolment?.status ?? 'not-enrolled',
      bestAssessmentScore: bestAttempt.best_score ?? null,
      assessmentPassed: (bestAttempt.any_passed ?? 0) === 1,
      prerequisitesMet: missingPrereqs.length === 0,
      missingPrerequisiteTitles,
    };
  }

  listLearningPaths(): LearningPathSummary[] {
    const completedCourseIds = this.getCompletedCourseIdSet();
    return ACADEMY_LEARNING_PATHS.map((p) => {
      const completedCoursesCount = p.courseIds.filter((cid) => completedCourseIds.has(cid)).length;
      const totalCoursesCount = p.courseIds.length;
      return {
        id: p.id,
        title: p.title,
        subtitle: p.subtitle,
        description: p.description,
        difficulty: p.difficulty,
        estimatedHours: p.estimatedHours,
        courseIds: [...p.courseIds],
        completedCoursesCount,
        totalCoursesCount,
        completionPercent: Math.round((completedCoursesCount / Math.max(totalCoursesCount, 1)) * 100),
        capabilityNote: p.capabilityNote,
      };
    });
  }

  listCourses(pathId?: string): CourseSummary[] {
    const completedCourseIds = this.getCompletedCourseIdSet();
    const list = pathId
      ? ACADEMY_COURSES.filter((c) => c.pathId === pathId)
      : ACADEMY_COURSES;
    return list.map((c) => this.buildCourseSummary(c, completedCourseIds));
  }

  enrollCourse(courseId: string, actor = 'local-user'): CourseDetailView {
    const course = this.requireCourse(courseId);
    const completedCourseIds = this.getCompletedCourseIdSet();
    const missing = course.prerequisites.filter((p) => !completedCourseIds.has(p));
    if (missing.length > 0) {
      const titles = missing.map((id) => this.courseById.get(id)?.title ?? id).join(', ');
      throw new AcademyError(
        'ACADEMY_VALIDATION_ERROR',
        `Complete prerequisite course(s) before enrolling: ${titles}.`,
      );
    }

    const db = this.database.getConnection();
    const existing = db
      .prepare('SELECT * FROM academy_enrolments WHERE course_id = ?')
      .get(course.id) as EnrolmentRow | undefined;

    if (!existing) {
      const now = new Date().toISOString();
      const firstMod = course.modules[0];
      const firstLesson = firstMod?.lessons[0];
      db.prepare(
        `INSERT INTO academy_enrolments (
          course_id, status, current_module_id, current_lesson_id,
          enrolled_at, last_activity_at, completed_at
        ) VALUES (?, 'enrolled', ?, ?, ?, ?, NULL)`,
      ).run(course.id, firstMod?.id ?? null, firstLesson?.id ?? null, now, now);

      this.emitAudit({
        eventType: 'academy.course_enrolled',
        actor,
        decision: 'allow',
        outcome: 'enrolled',
        message: `Enrolled in Academy course "${course.title}".`,
        metadata: { courseId: course.id, pathId: course.pathId },
      });
    }

    return this.getCourseDetail(course.id);
  }

  private mapLessonProgressSummary(
    _courseId: string,
    lesson: CourseDefinition['modules'][number]['lessons'][number],
    row: LessonProgressRow | undefined,
  ): LessonProgressSummary {
    return {
      lessonId: lesson.id,
      moduleId: lesson.moduleId,
      order: lesson.order,
      title: lesson.title,
      summary: lesson.summary,
      estimatedMinutes: lesson.estimatedMinutes,
      hasPracticalRequirement: lesson.practicalRequirement !== null,
      viewedAt: row?.viewed_at ?? null,
      knowledgeCheckPassed: (row?.knowledge_check_passed ?? 0) === 1,
      practicalVerified: (row?.practical_verified ?? 0) === 1,
      completed: (row?.completed ?? 0) === 1,
      completedAt: row?.completed_at ?? null,
    };
  }

  getCourseDetail(courseId: string): CourseDetailView {
    const course = this.requireCourse(courseId);
    const completedCourseIds = this.getCompletedCourseIdSet();
    const summary = this.buildCourseSummary(course, completedCourseIds);
    const db = this.database.getConnection();

    const progressRows = db
      .prepare('SELECT * FROM academy_lesson_progress WHERE course_id = ?')
      .all(course.id) as LessonProgressRow[];
    const progressMap = new Map(progressRows.map((r) => [r.lesson_id, r]));

    const enrolment = db
      .prepare('SELECT * FROM academy_enrolments WHERE course_id = ?')
      .get(course.id) as EnrolmentRow | undefined;

    const modules = [...course.modules]
      .sort((a, b) => a.order - b.order)
      .map((m) => ({
        id: m.id,
        order: m.order,
        title: m.title,
        summary: m.summary,
        lessons: [...m.lessons]
          .sort((a, b) => a.order - b.order)
          .map((l) => this.mapLessonProgressSummary(course.id, l, progressMap.get(l.id))),
      }));

    const attemptRows = db
      .prepare(
        `SELECT * FROM academy_assessment_attempts
         WHERE course_id = ?
         ORDER BY evaluated_at DESC
         LIMIT 20`,
      )
      .all(course.id) as AssessmentAttemptRow[];

    const assessmentAttempts: AssessmentAttemptRecord[] = attemptRows.map((a) => ({
      id: a.id,
      courseId: a.course_id,
      totalQuestions: a.total_questions,
      correctAnswers: a.correct_answers,
      scorePercent: a.score_percent,
      passed: a.passed === 1,
      evaluatedAt: a.evaluated_at,
    }));

    return {
      summary,
      modules,
      assessmentQuestions: course.assessmentQuestions.map((q) => ({
        id: q.id,
        prompt: q.prompt,
        options: q.options.map((o) => ({ ...o })),
      })),
      assessmentAttempts,
      currentLessonId:
        enrolment?.current_lesson_id ?? modules[0]?.lessons[0]?.lessonId ?? null,
    };
  }

  /**
   * Lazy-loads rich lesson content blocks.
   * Recording `viewed_at` ONLY tracks reading timestamp — NEVER marks completion or grants score/achievements.
   */
  getLessonDetail(courseId: string, lessonId: string): LessonDetailView {
    const course = this.requireCourse(courseId);
    const { module, lesson } = this.requireLesson(course, lessonId);
    const db = this.database.getConnection();
    const now = new Date().toISOString();

    const existing = db
      .prepare('SELECT * FROM academy_lesson_progress WHERE course_id = ? AND lesson_id = ?')
      .get(course.id, lesson.id) as LessonProgressRow | undefined;

    if (!existing) {
      db.prepare(
        `INSERT INTO academy_lesson_progress (
          course_id, lesson_id, viewed_at, knowledge_check_passed,
          practical_verified, practical_evidence_ref, completed, completed_at, updated_at
        ) VALUES (?, ?, ?, 0, 0, NULL, 0, NULL, ?)`,
      ).run(course.id, lesson.id, now, now);
    } else if (!existing.viewed_at) {
      db.prepare(
        `UPDATE academy_lesson_progress SET viewed_at = ?, updated_at = ?
         WHERE course_id = ? AND lesson_id = ?`,
      ).run(now, now, course.id, lesson.id);
    }

    db.prepare(
      `UPDATE academy_enrolments
       SET current_module_id = ?, current_lesson_id = ?, last_activity_at = ?,
           status = CASE WHEN status = 'enrolled' THEN 'in-progress' ELSE status END
       WHERE course_id = ?`,
    ).run(module.id, lesson.id, now, course.id);

    const updated = db
      .prepare('SELECT * FROM academy_lesson_progress WHERE course_id = ? AND lesson_id = ?')
      .get(course.id, lesson.id) as LessonProgressRow;

    return {
      courseId: course.id,
      courseTitle: course.title,
      id: lesson.id,
      moduleId: lesson.moduleId,
      order: lesson.order,
      title: lesson.title,
      summary: lesson.summary,
      estimatedMinutes: lesson.estimatedMinutes,
      blocks: [...lesson.blocks],
      knowledgeCheck: {
        question: lesson.knowledgeCheck.question,
        options: lesson.knowledgeCheck.options.map((o) => ({ ...o })),
      },
      practicalRequirement: lesson.practicalRequirement,
      relatedMissionIds: [...lesson.relatedMissionIds],
      progress: this.mapLessonProgressSummary(course.id, lesson, updated),
    };
  }

  private ensureEnrolmentAllowed(course: CourseDefinition, now: string): void {
    const completedCourseIds = this.getCompletedCourseIdSet();
    const missing = course.prerequisites.filter((p) => !completedCourseIds.has(p));
    if (missing.length > 0) {
      const titles = missing.map((id) => this.courseById.get(id)?.title ?? id).join(', ');
      throw new AcademyError(
        'ACADEMY_VALIDATION_ERROR',
        `Complete prerequisite course(s) first: ${titles}.`,
      );
    }

    const db = this.database.getConnection();
    const existing = db
      .prepare('SELECT course_id FROM academy_enrolments WHERE course_id = ?')
      .get(course.id) as { course_id: string } | undefined;
    if (!existing) {
      const firstMod = course.modules[0];
      const firstLesson = firstMod?.lessons[0];
      db.prepare(
        `INSERT INTO academy_enrolments (
          course_id, status, current_module_id, current_lesson_id,
          enrolled_at, last_activity_at, completed_at
        ) VALUES (?, 'in-progress', ?, ?, ?, ?, NULL)`,
      ).run(course.id, firstMod?.id ?? null, firstLesson?.id ?? null, now, now);
    }
  }

  submitKnowledgeCheck(
    input: SubmitKnowledgeCheckInput,
    actor = 'local-user',
  ): KnowledgeCheckOutcome {
    const course = this.requireCourse(input.courseId);
    const { module, lesson } = this.requireLesson(course, input.lessonId);
    const now = new Date().toISOString();
    this.ensureEnrolmentAllowed(course, now);

    const passed = input.selectedOptionId === lesson.knowledgeCheck.expectedOptionId;
    const db = this.database.getConnection();

    if (passed) {
      const existing = db
        .prepare('SELECT * FROM academy_lesson_progress WHERE course_id = ? AND lesson_id = ?')
        .get(course.id, lesson.id) as LessonProgressRow | undefined;

      const practicalSatisfied =
        lesson.practicalRequirement === null || (existing?.practical_verified ?? 0) === 1;
      const completed = practicalSatisfied ? 1 : 0;
      const completedAt = completed === 1 ? existing?.completed_at ?? now : null;

      db.prepare(
        `INSERT INTO academy_lesson_progress (
          course_id, lesson_id, viewed_at, knowledge_check_passed,
          practical_verified, practical_evidence_ref, completed, completed_at, updated_at
        ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)
        ON CONFLICT(course_id, lesson_id) DO UPDATE SET
          viewed_at = COALESCE(academy_lesson_progress.viewed_at, excluded.viewed_at),
          knowledge_check_passed = 1,
          completed = CASE WHEN ? = 1 THEN 1 ELSE academy_lesson_progress.completed END,
          completed_at = COALESCE(academy_lesson_progress.completed_at, excluded.completed_at),
          updated_at = excluded.updated_at`,
      ).run(
        course.id,
        lesson.id,
        now,
        existing?.practical_verified ?? 0,
        existing?.practical_evidence_ref ?? null,
        completed,
        completedAt,
        now,
        completed,
      );

      db.prepare(
        `UPDATE academy_enrolments
         SET current_module_id = ?, current_lesson_id = ?, last_activity_at = ?,
             status = CASE WHEN status = 'enrolled' THEN 'in-progress' ELSE status END
         WHERE course_id = ?`,
      ).run(module.id, lesson.id, now, course.id);

      if (completed === 1) {
        this.emitAudit({
          eventType: 'academy.lesson_completed',
          actor,
          decision: 'allow',
          outcome: 'completed',
          message: `Completed Academy lesson "${lesson.title}" in "${course.title}".`,
          metadata: { courseId: course.id, lessonId: lesson.id },
        });
      }
    }

    return {
      passed,
      explanation: passed
        ? lesson.knowledgeCheck.explanation
        : 'Selected option does not match the expected technical answer. Review the lesson material and try again.',
      lesson: this.getLessonDetail(course.id, lesson.id),
    };
  }

  verifyLessonPractical(
    input: VerifyLessonPracticalInput,
    actor = 'local-user',
  ): LessonDetailView {
    const course = this.requireCourse(input.courseId);
    const { module, lesson } = this.requireLesson(course, input.lessonId);
    if (!lesson.practicalRequirement) {
      throw new AcademyError(
        'ACADEMY_VALIDATION_ERROR',
        `Lesson "${lesson.title}" does not define a practical verification requirement.`,
      );
    }

    const now = new Date().toISOString();
    this.ensureEnrolmentAllowed(course, now);
    const db = this.database.getConnection();
    const req = lesson.practicalRequirement;
    let evidenceRef = '';

    if (req.kind === 'linked-mission-completion') {
      if (!req.linkedMissionId) {
        throw new AcademyError('ACADEMY_VALIDATION_ERROR', 'Practical requirement lacks linkedMissionId.');
      }
      const completedRow = db
        .prepare(
          `SELECT id FROM mission_instances
           WHERE mission_id = ? AND state = 'completed'
           ORDER BY completed_at DESC LIMIT 1`,
        )
        .get(req.linkedMissionId) as { id: string } | undefined;

      if (!completedRow) {
        throw new AcademyError(
          'ACADEMY_VALIDATION_ERROR',
          `Practical requirement unsatisfied: complete linked mission "${req.linkedMissionId}" first.`,
        );
      }
      evidenceRef = completedRow.id;
    } else {
      if (!req.expectedKey || !req.expectedValuePattern) {
        throw new AcademyError('ACADEMY_VALIDATION_ERROR', 'Structured verification rule incomplete.');
      }
      const submittedVal = (input.values?.[req.expectedKey] ?? '').trim();
      const pattern = new RegExp(req.expectedValuePattern, 'i');
      if (!submittedVal || !pattern.test(submittedVal)) {
        throw new AcademyError(
          'ACADEMY_VALIDATION_ERROR',
          `Submitted value for "${req.expectedKey}" did not satisfy the expected verification criteria.`,
        );
      }
      evidenceRef = createHash('sha256')
        .update(`${lesson.id}:${req.expectedKey}:${submittedVal}`, 'utf8')
        .digest('hex');
    }

    const existing = db
      .prepare('SELECT * FROM academy_lesson_progress WHERE course_id = ? AND lesson_id = ?')
      .get(course.id, lesson.id) as LessonProgressRow | undefined;

    const kcPassed = (existing?.knowledge_check_passed ?? 0) === 1;
    const completed = kcPassed ? 1 : 0;
    const completedAt = completed === 1 ? existing?.completed_at ?? now : null;

    db.prepare(
      `INSERT INTO academy_lesson_progress (
        course_id, lesson_id, viewed_at, knowledge_check_passed,
        practical_verified, practical_evidence_ref, completed, completed_at, updated_at
      ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
      ON CONFLICT(course_id, lesson_id) DO UPDATE SET
        viewed_at = COALESCE(academy_lesson_progress.viewed_at, excluded.viewed_at),
        practical_verified = 1,
        practical_evidence_ref = excluded.practical_evidence_ref,
        completed = CASE WHEN academy_lesson_progress.knowledge_check_passed = 1 THEN 1 ELSE 0 END,
        completed_at = COALESCE(academy_lesson_progress.completed_at, excluded.completed_at),
        updated_at = excluded.updated_at`,
    ).run(
      course.id,
      lesson.id,
      now,
      existing?.knowledge_check_passed ?? 0,
      evidenceRef,
      completed,
      completedAt,
      now,
    );

    db.prepare(
      `UPDATE academy_enrolments
       SET current_module_id = ?, current_lesson_id = ?, last_activity_at = ?,
           status = CASE WHEN status = 'enrolled' THEN 'in-progress' ELSE status END
       WHERE course_id = ?`,
    ).run(module.id, lesson.id, now, course.id);

    if (completed === 1) {
      this.emitAudit({
        eventType: 'academy.lesson_completed',
        actor,
        decision: 'allow',
        outcome: 'completed',
        message: `Completed Academy lesson "${lesson.title}" (practical verified: ${evidenceRef}).`,
        metadata: { courseId: course.id, lessonId: lesson.id, evidenceRef },
      });
    }

    return this.getLessonDetail(course.id, lesson.id);
  }

  submitCourseAssessment(
    input: SubmitCourseAssessmentInput,
    actor = 'local-user',
  ): AssessmentOutcome {
    const course = this.requireCourse(input.courseId);
    const now = new Date().toISOString();
    this.ensureEnrolmentAllowed(course, now);
    const db = this.database.getConnection();

    // Enforce completion of every lesson in the course before grading completion credit.
    const totalLessons = course.modules.reduce((sum, m) => sum + m.lessons.length, 0);
    const completedRows = db
      .prepare('SELECT lesson_id FROM academy_lesson_progress WHERE course_id = ? AND completed = 1')
      .all(course.id) as Array<{ lesson_id: string }>;
    const completedSet = new Set(completedRows.map((r) => r.lesson_id));
    if (completedSet.size < totalLessons) {
      throw new AcademyError(
        'ACADEMY_VALIDATION_ERROR',
        `Complete all ${totalLessons} course lesson(s) (knowledge checks and practical tasks) before submitting the graded assessment (${completedSet.size}/${totalLessons} completed).`,
      );
    }

    const feedback: AssessmentOutcome['feedback'] = [];
    let correctAnswers = 0;

    for (const q of course.assessmentQuestions) {
      const selected = input.answers[q.id];
      const correct = selected === q.expectedOptionId;
      if (correct) correctAnswers += 1;
      feedback.push({
        questionId: q.id,
        correct,
        rationale: correct
          ? q.rationale
          : `Incorrect response. ${q.rationale}`,
      });
    }

    const totalQuestions = course.assessmentQuestions.length;
    const scorePercent = Math.round((correctAnswers / Math.max(totalQuestions, 1)) * 100);
    const passed = scorePercent >= course.passingScorePercent;
    const attemptId = generateSecureId('asm');
    const answersDigest = createHash('sha256')
      .update(JSON.stringify(input.answers), 'utf8')
      .digest('hex');

    let courseCompleted = false;

    const tx = db.transaction(() => {
      db.prepare(
        `INSERT INTO academy_assessment_attempts (
          id, course_id, total_questions, correct_answers, score_percent,
          passed, answers_digest, evaluated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        attemptId,
        course.id,
        totalQuestions,
        correctAnswers,
        scorePercent,
        passed ? 1 : 0,
        answersDigest,
        now,
      );

      if (passed) {
        db.prepare(
          `UPDATE academy_enrolments
           SET status = 'completed', completed_at = COALESCE(completed_at, ?), last_activity_at = ?
           WHERE course_id = ?`,
        ).run(now, now, course.id);
        courseCompleted = true;

        this.insertAchievementIfNew(db, {
          kind: 'course-completed',
          refId: course.id,
          title: `Course Completed: ${course.title}`,
          detail: `Passed assessment with ${scorePercent}% (${correctAnswers}/${totalQuestions}).`,
          earnedAt: now,
        });

        const pathDef = this.pathById.get(course.pathId);
        if (pathDef) {
          const completedCourses = this.getCompletedCourseIdSet();
          if (pathDef.courseIds.every((cid) => completedCourses.has(cid))) {
            this.insertAchievementIfNew(db, {
              kind: 'path-completed',
              refId: pathDef.id,
              title: `Learning Path Completed: ${pathDef.title}`,
              detail: `Completed all ${pathDef.courseIds.length} courses in "${pathDef.title}".`,
              earnedAt: now,
            });
          }
        }
      }
    });
    tx();

    this.emitAudit({
      eventType: 'academy.assessment_submitted',
      actor,
      decision: passed ? 'allow' : 'deny',
      outcome: passed ? 'passed' : 'failed',
      message: `Course assessment evaluated for "${course.title}": ${scorePercent}% (${passed ? 'passed' : 'below threshold'}).`,
      metadata: { courseId: course.id, attemptId, scorePercent, passed },
    });

    if (courseCompleted) {
      this.emitAudit({
        eventType: 'academy.course_completed',
        actor,
        decision: 'allow',
        outcome: 'completed',
        message: `Completed Academy course "${course.title}" (${scorePercent}%).`,
        metadata: { courseId: course.id, scorePercent },
      });
    }

    return {
      attempt: {
        id: attemptId,
        courseId: course.id,
        totalQuestions,
        correctAnswers,
        scorePercent,
        passed,
        evaluatedAt: now,
      },
      courseCompleted,
      feedback,
    };
  }

  private insertAchievementIfNew(
    db: ReturnType<DatabaseService['getConnection']>,
    input: {
      kind: AcademyAchievement['kind'];
      refId: string;
      title: string;
      detail: string;
      earnedAt: string;
    },
  ): void {
    const id = generateSecureId('ach');
    db.prepare(
      `INSERT OR IGNORE INTO academy_achievements (
        id, kind, ref_id, title, detail, earned_at
      ) VALUES (?, ?, ?, ?, ?, ?)`,
    ).run(id, input.kind, input.refId, input.title, input.detail, input.earnedAt);
  }

  /**
   * Synchronizes mission and campaign achievements from persisted mission_instances.
   */
  syncMissionAchievements(): void {
    const db = this.database.getConnection();
    const completedRows = db
      .prepare(
        `SELECT mission_id, MIN(completed_at) AS first_completed_at
         FROM mission_instances
         WHERE state = 'completed'
         GROUP BY mission_id`,
      )
      .all() as Array<{ mission_id: string; first_completed_at: string | null }>;

    if (completedRows.length === 0) return;

    const completedMap = new Map<string, string>();
    const now = new Date().toISOString();
    for (const r of completedRows) {
      completedMap.set(r.mission_id, r.first_completed_at ?? now);
    }

    const tx = db.transaction(() => {
      for (const [missionId, earnedAt] of completedMap.entries()) {
        const titleRow = db
          .prepare('SELECT title FROM mission_catalog_versions WHERE mission_id = ? LIMIT 1')
          .get(missionId) as { title: string } | undefined;
        this.insertAchievementIfNew(db, {
          kind: 'mission-completed',
          refId: missionId,
          title: `Mission Completed: ${titleRow?.title ?? missionId}`,
          detail: `Verified completion of mission "${missionId}" in SQLite.`,
          earnedAt,
        });
      }

      if (this.campaignMetaProvider) {
        for (const camp of this.campaignMetaProvider()) {
          if (
            camp.missionIds.length > 0 &&
            camp.missionIds.every((mid) => completedMap.has(mid))
          ) {
            this.insertAchievementIfNew(db, {
              kind: 'campaign-completed',
              refId: camp.campaignId,
              title: `Campaign Completed: ${camp.codename}`,
              detail: `Completed all ${camp.missionIds.length} stages of campaign "${camp.codename}".`,
              earnedAt: now,
            });
          }
        }
      }
    });
    tx();
  }

  getProgressReport(): AcademyProgressReport {
    this.syncMissionAchievements();
    const db = this.database.getConnection();

    const enrolledCountRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM academy_enrolments')
      .get() as { cnt: number };
    const completedCourseRow = db
      .prepare("SELECT COUNT(*) AS cnt FROM academy_enrolments WHERE status = 'completed'")
      .get() as { cnt: number };
    const completedLessonsRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM academy_lesson_progress WHERE completed = 1')
      .get() as { cnt: number };
    const passedAssessmentsRow = db
      .prepare('SELECT COUNT(DISTINCT course_id) AS cnt FROM academy_assessment_attempts WHERE passed = 1')
      .get() as { cnt: number };
    const completedMissionsRow = db
      .prepare("SELECT COUNT(DISTINCT mission_id) AS cnt FROM mission_instances WHERE state = 'completed'")
      .get() as { cnt: number };
    const totalCatalogMissionsRow = db
      .prepare('SELECT COUNT(DISTINCT mission_id) AS cnt FROM mission_catalog_versions WHERE retired = 0')
      .get() as { cnt: number };

    const achievementRows = db
      .prepare('SELECT * FROM academy_achievements ORDER BY earned_at DESC LIMIT 100')
      .all() as AchievementRow[];

    const recentAttemptRows = db
      .prepare('SELECT * FROM academy_assessment_attempts ORDER BY evaluated_at DESC LIMIT 20')
      .all() as AssessmentAttemptRow[];

    const totalLessons = ACADEMY_COURSES.reduce(
      (sum, c) => sum + c.modules.reduce((ms, m) => ms + m.lessons.length, 0),
      0,
    );

    const totalMissionsCount = this.missionCountProvider
      ? this.missionCountProvider()
      : totalCatalogMissionsRow.cnt;

    return {
      enrolledCourses: enrolledCountRow.cnt,
      completedCourses: completedCourseRow.cnt,
      totalCourses: ACADEMY_COURSES.length,
      completedLessons: completedLessonsRow.cnt,
      totalLessons,
      passedAssessments: passedAssessmentsRow.cnt,
      completedMissionsCount: completedMissionsRow.cnt,
      totalMissionsCount,
      achievements: achievementRows.map((r) => ({
        id: r.id,
        kind: r.kind,
        refId: r.ref_id,
        title: r.title,
        detail: r.detail,
        earnedAt: r.earned_at,
      })),
      recentAssessments: recentAttemptRows.map((a) => ({
        id: a.id,
        courseId: a.course_id,
        totalQuestions: a.total_questions,
        correctAnswers: a.correct_answers,
        scorePercent: a.score_percent,
        passed: a.passed === 1,
        evaluatedAt: a.evaluated_at,
      })),
      learningPaths: this.listLearningPaths(),
    };
  }
}
