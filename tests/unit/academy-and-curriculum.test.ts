import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SecurityAuditService } from '@electron/execution/audit.service';
import { AcademyService } from '@electron/academy/academy.service';
import { ACADEMY_COURSES, ACADEMY_LEARNING_PATHS } from '@electron/academy/curriculum';
import { AcademyError } from '@electron/academy/errors';
import { STARTER_MISSIONS } from '@electron/mission/starter-missions';
import { DatabaseService } from '@electron/services/database.service';
import { LoggerService } from '@electron/services/logger.service';
import {
  MISSION_CATEGORY_LABELS,
  type MissionCategory,
  type MissionDifficulty,
  type MissionPerspective,
} from '@shared/contracts/mission';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Phase 9 Academy curriculum, progression, assessments & 34 starter missions', () => {
  const workspaces: TempWorkspace[] = [];
  const openDbs: DatabaseService[] = [];

  afterEach(() => {
    while (openDbs.length > 0) openDbs.pop()?.close();
    while (workspaces.length > 0) workspaces.pop()?.cleanup();
  });

  async function createAcademyHarness() {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logger = new LoggerService({
      logFilePath: path.join(ws.dir, 'logs', 'academy.jsonl'),
      minLevel: 'info',
      writeToFile: false,
    });
    const database = new DatabaseService({
      databaseFilePath: path.join(ws.dir, 'data', 'academy.sqlite'),
      backupDir: path.join(ws.dir, 'backups'),
      logger,
    });
    openDbs.push(database);
    await database.initialize();

    const audit = new SecurityAuditService(database, logger);
    const academy = new AcademyService({ database, audit, logger });
    academy.bindMissionMetadataProviders({
      getCampaignMeta: () => [
        {
          campaignId: 'campaign-ledger-breach',
          codename: 'Operation Ledger Breach',
          missionIds: ['mission-campaign-ledger-adv', 'mission-campaign-ledger-def'],
        },
      ],
      getTotalMissionsCount: () => STARTER_MISSIONS.length,
    });
    academy.syncCurriculum();
    return { database, audit, academy };
  }

  it('covers all 17 mission categories, all 4 difficulties (including expert), all 4 perspectives, and 4 connected campaigns across 34 missions', () => {
    expect(STARTER_MISSIONS).toHaveLength(34);

    const categories = new Set(STARTER_MISSIONS.map((m) => m.category));
    const expectedCategories = Object.keys(MISSION_CATEGORY_LABELS) as MissionCategory[];
    expect(categories.size).toBe(expectedCategories.length);
    for (const cat of expectedCategories) {
      expect(categories.has(cat)).toBe(true);
    }

    const difficulties = new Set(STARTER_MISSIONS.map((m) => m.difficulty));
    for (const diff of ['introductory', 'intermediate', 'advanced', 'expert'] as MissionDifficulty[]) {
      expect(difficulties.has(diff)).toBe(true);
    }

    const perspectives = new Set(
      STARTER_MISSIONS.map((m) => m.perspective).filter((p): p is MissionPerspective => Boolean(p)),
    );
    for (const p of ['adversary', 'defender', 'purple', 'architect'] as MissionPerspective[]) {
      expect(perspectives.has(p)).toBe(true);
    }

    const campaignIds = new Set(
      STARTER_MISSIONS.map((m) => m.campaignId).filter((c): c is string => Boolean(c)),
    );
    expect(campaignIds.size).toBe(4);
  });

  it('syncs 4 Learning Paths and 12 Courses, preserves prerequisite gates, and refuses to credit lesson completion merely for viewing', async () => {
    const { academy } = await createAcademyHarness();

    const paths = academy.listLearningPaths();
    expect(paths).toHaveLength(4);
    expect(ACADEMY_LEARNING_PATHS).toHaveLength(4);
    expect(ACADEMY_COURSES).toHaveLength(12);
    expect(paths[3]?.capabilityNote).toMatch(/Hyper-V|VirtualBox/i);

    const courses = academy.listCourses();
    expect(courses).toHaveLength(12);

    // Enrolling in prerequisite-gated Linux Security course before completing Security Foundations must fail.
    expect(() => academy.enrollCourse('course-linux-sys-sec')).toThrow(AcademyError);

    const enrolled = academy.enrollCourse('course-sec-foundations');
    expect(enrolled.summary.enrolmentStatus).toBe('enrolled');
    expect(enrolled.assessmentQuestions).toHaveLength(3);

    // Viewing lesson records viewedAt ONLY and NEVER marks knowledgeCheckPassed, practicalVerified, or completed.
    const viewed = academy.getLessonDetail('course-sec-foundations', 'les-sec-isolation');
    expect(viewed.progress.viewedAt).not.toBeNull();
    expect(viewed.progress.knowledgeCheckPassed).toBe(false);
    expect(viewed.progress.practicalVerified).toBe(false);
    expect(viewed.progress.completed).toBe(false);
  });

  it('enforces inline knowledge checks, structured & mission-linked practicals, graded assessments, and deterministic achievements', async () => {
    const { database, academy } = await createAcademyHarness();

    // Test structured verification practical in course-recon-enum after enrolling in prerequisites or directly testing recon lesson.
    academy.enrollCourse('course-sec-foundations');

    // Wrong knowledge check fails deterministically
    const wrongKc = academy.submitKnowledgeCheck({
      courseId: 'course-sec-foundations',
      lessonId: 'les-sec-isolation',
      selectedOptionId: 'opt-all',
    });
    expect(wrongKc.passed).toBe(false);
    expect(wrongKc.lesson.progress.knowledgeCheckPassed).toBe(false);
    expect(wrongKc.lesson.progress.completed).toBe(false);

    // Correct knowledge check passes, but lesson remains incomplete until linked mission completes
    const rightKc1 = academy.submitKnowledgeCheck({
      courseId: 'course-sec-foundations',
      lessonId: 'les-sec-isolation',
      selectedOptionId: 'opt-loopback',
    });
    expect(rightKc1.passed).toBe(true);
    expect(rightKc1.lesson.progress.knowledgeCheckPassed).toBe(true);
    expect(rightKc1.lesson.progress.completed).toBe(false);

    // Attempting to verify linked mission practical before mission is actually completed in SQLite fails!
    expect(() =>
      academy.verifyLessonPractical({
        courseId: 'course-sec-foundations',
        lessonId: 'les-sec-isolation',
      }),
    ).toThrow(AcademyError);

    // Record genuine completed mission instances for both linked starter missions in SQLite
    const db = database.getConnection();
    const now = new Date().toISOString();
    for (const [idx, mId] of [
      'mission-intro-isolation-triage',
      'mission-incident-escalation-drill',
      'mission-dns-egress-forensics',
    ].entries()) {
      db.prepare(
        `INSERT OR IGNORE INTO mission_catalog_versions (
          mission_id, version, content_sha256, title, category, difficulty, environment_mode, retired, loaded_at
        ) VALUES (?, '1.0.0', 'sha', ?, 'network-security', 'introductory', 'fixture-only', 0, ?)`,
      ).run(mId, mId, now);
      db.prepare(
        `INSERT INTO mission_instances (
          id, mission_id, mission_version, state, owner, started_at, updated_at, completed_at, duration_ms, score_json
        ) VALUES (?, ?, '1.0.0', 'completed', 'local-user', ?, ?, ?, 1200, '{"finalScore":100,"passed":true}')`,
      ).run(`msn_test_${idx}`, mId, now, now, now);
    }

    // Complete lesson 1 practical & lesson 2 check + practical
    const verifiedL1 = academy.verifyLessonPractical({
      courseId: 'course-sec-foundations',
      lessonId: 'les-sec-isolation',
    });
    expect(verifiedL1.progress.practicalVerified).toBe(true);
    expect(verifiedL1.progress.completed).toBe(true);

    academy.submitKnowledgeCheck({
      courseId: 'course-sec-foundations',
      lessonId: 'les-sec-escalation',
      selectedOptionId: 'opt-facts',
    });
    const verifiedL2 = academy.verifyLessonPractical({
      courseId: 'course-sec-foundations',
      lessonId: 'les-sec-escalation',
    });
    expect(verifiedL2.progress.completed).toBe(true);

    // Submitting failing assessment scores < 70% and does NOT complete the course
    const failAssess = academy.submitCourseAssessment({
      courseId: 'course-sec-foundations',
      answers: { 'q-sec-1': 'b', 'q-sec-2': 'a', 'q-sec-3': 'a' },
    });
    expect(failAssess.attempt.passed).toBe(false);
    expect(failAssess.attempt.scorePercent).toBe(0);
    expect(failAssess.courseCompleted).toBe(false);

    // Passing assessment completes course, unlocks prerequisite for course-linux-sys-sec, and awards achievements
    const passAssess = academy.submitCourseAssessment({
      courseId: 'course-sec-foundations',
      answers: { 'q-sec-1': 'a', 'q-sec-2': 'b', 'q-sec-3': 'b' },
    });
    expect(passAssess.attempt.passed).toBe(true);
    expect(passAssess.attempt.scorePercent).toBe(100);
    expect(passAssess.courseCompleted).toBe(true);

    // Enrolling in course-recon-enum before completing prerequisite course-net-pcap fails closed
    expect(() => academy.enrollCourse('course-recon-enum')).toThrow(AcademyError);

    // Complete prerequisite course-net-pcap
    academy.enrollCourse('course-net-pcap');
    academy.submitKnowledgeCheck({
      courseId: 'course-net-pcap',
      lessonId: 'les-pcap-dns-tls',
      selectedOptionId: 'opt-meta',
    });
    academy.verifyLessonPractical({
      courseId: 'course-net-pcap',
      lessonId: 'les-pcap-dns-tls',
    });
    const pcapAssess = academy.submitCourseAssessment({
      courseId: 'course-net-pcap',
      answers: { 'q-pcap-1': 'a', 'q-pcap-2': 'b', 'q-pcap-3': 'a' },
    });
    expect(pcapAssess.courseCompleted).toBe(true);

    // Structured verification practical on unlocked course-recon-enum
    academy.enrollCourse('course-recon-enum');
    expect(() =>
      academy.verifyLessonPractical({
        courseId: 'course-recon-enum',
        lessonId: 'les-recon-cidr',
        values: { cidr: '0.0.0.0/0' },
      }),
    ).toThrow(AcademyError);

    academy.submitKnowledgeCheck({
      courseId: 'course-recon-enum',
      lessonId: 'les-recon-cidr',
      selectedOptionId: 'opt-deny',
    });
    const reconPractical = academy.verifyLessonPractical({
      courseId: 'course-recon-enum',
      lessonId: 'les-recon-cidr',
      values: { cidr: '172.28.10.0/24' },
    });
    expect(reconPractical.progress.practicalVerified).toBe(true);
    expect(reconPractical.progress.completed).toBe(true);

    academy.syncMissionAchievements();
    const report = academy.getProgressReport();
    expect(report.completedCourses).toBe(2);
    expect(report.completedLessons).toBe(4);
    expect(report.passedAssessments).toBe(2);
    expect(report.achievements.some((a) => a.kind === 'course-completed')).toBe(true);
    expect(report.achievements.some((a) => a.kind === 'mission-completed')).toBe(true);

    // Prerequisite course-linux-sys-sec is now unlocked
    const linuxCourse = academy.enrollCourse('course-linux-sys-sec');
    expect(linuxCourse.summary.prerequisitesMet).toBe(true);
  });
});
