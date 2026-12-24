import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  MISSION_CATEGORY_LABELS,
  MISSION_DIFFICULTY_LABELS,
  type MissionCategory,
  type MissionDifficulty,
  type MissionEnvironmentMode,
  type MissionPerspective,
} from '@shared/contracts/mission';
import type {
  AssessmentOutcome,
  CourseDetailView,
  LessonDetailView,
  MissionAuthoringDraftRecord,
  MissionAuthoringReviewRecord,
  ReviewAuthoringDraftInput,
} from '@shared/contracts/academy';
import type { AiProviderId } from '@shared/contracts/ai';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { KeyValueRow } from '@/components/ui/StatusText';
import type { NavDestination } from '@/components/layout/Sidebar';
import { MissionsView } from '@/features/missions/MissionsView';

type AcademyTab = 'overview' | 'courses' | 'campaigns-missions' | 'authoring';

export interface AcademyWorkspaceProps {
  readonly state: DesktopState;
  readonly onNavigate: (destination: NavDestination) => void;
}

const STARTER_DRAFT_TEMPLATE = {
  id: 'custom-log-triage-scenario',
  version: '1.0.0',
  title: 'Custom Auth Log Anomaly Review',
  shortDescription:
    'Author-created controlled scenario examining anomalous administrative login records across perimeter hosts.',
  scenarioNarrative:
    'Perimeter gateway audit logs record repeated key-based SSH authentication attempts followed by an unexpected maintenance session from an unapproved internal workstation. Review the supplied fixture excerpt, pinpoint the source host, and identify the primary containment priority.',
  category: 'defensive-investigation',
  difficulty: 'introductory',
  estimatedMinutes: 15,
  learningObjectives: [
    'Identify unexpected administrative source addresses in SSH audit logs',
    'Prioritise containment verification before rotating credentials',
  ],
  environmentMode: 'fixture-only',
  requiredCapabilities: ['local-sqlite', 'audit-log'],
  prerequisites: [],
  requiredLab: null,
  objectives: [
    {
      id: 'obj-identify-source',
      title: 'Identify unexpected source address',
      description: 'Inspect the gateway auth log excerpt and select the anomalous source IP.',
      kind: 'primary',
      order: 1,
      dependsOn: [],
      points: 100,
      allowSkip: false,
      interaction: {
        interactionType: 'single-choice',
        prompt: 'Which internal source IP authenticated unexpectedly to gw-edge-01?',
        options: [
          { id: 'opt-bastion', label: '10.24.10.10 (approved jump host)' },
          { id: 'opt-ws-19', label: '10.24.40.19 (unauthorised workstation)' },
          { id: 'opt-ntp', label: '10.24.10.5 (internal NTP relay)' },
        ],
        fixture: {
          label: 'gw-edge-01 /var/log/auth.log excerpt',
          disclaimer: 'Controlled training fixture dataset.',
          format: 'config-text',
          content:
            '2026-04-12T08:11:02Z gw-edge-01 sshd: Accepted publickey for ops from 10.24.10.10\n2026-04-12T08:19:44Z gw-edge-01 sshd: Accepted publickey for svc_deploy from 10.24.40.19',
        },
      },
      validation: {
        validatorType: 'choice-validator',
        validatorVersion: '1.0.0',
        trustLevel: 'user-submission',
        mode: 'all',
        conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-ws-19' }],
        failureBehaviour: 'reject-allow-retry',
        maxAttempts: 5,
      },
      evidenceRequirements: [
        {
          id: 'ev-source',
          evidenceType: 'challenge-submission',
          description: 'Verified selection of anomalous administrative SSH source IP.',
          requiredTrustClass: 'user-submission',
        },
      ],
    },
  ],
  hints: [
    {
      id: 'hint-svc',
      objectiveId: 'obj-identify-source',
      level: 1,
      title: 'Compare host roles against approved jump host',
      content: 'Look at the second entry where svc_deploy connects from 10.24.40.19.',
      scorePenalty: 10,
    },
  ],
  scoringRules: {
    maxScore: 100,
    passingScore: 70,
    minScoreFloor: 0,
    hintPenaltyCap: 25,
    evidenceQualityBonus: 0,
    requireAllPrimaryObjectives: true,
  },
  completionCriteria: {
    requireAllPrimaryObjectives: true,
    minSecondaryObjectives: 0,
    requirePassingScore: true,
    requireVerifiedLabState: false,
  },
  resetPolicy: 'preserve-history-only',
  author: 'Local Author',
  source: 'user-authored',
  perspective: 'defender',
};

function draftStatusTone(status: MissionAuthoringDraftRecord['status']): string {
  switch (status) {
    case 'published':
    case 'approved':
      return 'text-status-ready';
    case 'ready-for-review':
      return 'text-accent';
    case 'validation-failed':
      return 'text-status-unavailable';
    case 'archived':
      return 'text-text-muted';
    default:
      return 'text-status-scheduled';
  }
}

export function AcademyWorkspace({ state, onNavigate }: AcademyWorkspaceProps) {
  const [tab, setTab] = useState<AcademyTab>('overview');
  const [pathFilter, setPathFilter] = useState('');
  const [selectedCourseDetail, setSelectedCourseDetail] = useState<CourseDetailView | null>(null);
  const [selectedLesson, setSelectedLesson] = useState<LessonDetailView | null>(null);
  const [kcChoice, setKcChoice] = useState('');
  const [practicalInput, setPracticalInput] = useState('');
  const [assessmentAnswers, setAssessmentAnswers] = useState<Record<string, string>>({});
  const [lastAssessmentOutcome, setLastAssessmentOutcome] = useState<AssessmentOutcome | null>(
    null,
  );
  const [focusedMissionId, setFocusedMissionId] = useState<string | null>(null);
  const [focusNonce, setFocusNonce] = useState(0);

  // Authoring studio state
  const [activeDraftId, setActiveDraftId] = useState<string | undefined>(undefined);
  const [draftMissionId, setDraftMissionId] = useState<string>(STARTER_DRAFT_TEMPLATE.id);
  const [draftVersion, setDraftVersion] = useState<string>(STARTER_DRAFT_TEMPLATE.version);
  const [draftTitle, setDraftTitle] = useState<string>(STARTER_DRAFT_TEMPLATE.title);
  const [draftAuthorNotes, setDraftAuthorNotes] = useState<string>('');
  const [draftJson, setDraftJson] = useState<string>(
    JSON.stringify(STARTER_DRAFT_TEMPLATE, null, 2),
  );
  const [reviewNotes, setReviewNotes] = useState('');
  const [activeDraftReviews, setActiveDraftReviews] = useState<MissionAuthoringReviewRecord[]>([]);

  // AI Scenario Draft generator state
  const [showAiPanel, setShowAiPanel] = useState(false);
  const [aiProvider, setAiProvider] = useState<AiProviderId>('gemini');
  const [aiTopic, setAiTopic] = useState('');
  const [aiCategory, setAiCategory] = useState<MissionCategory>('defensive-investigation');
  const [aiDifficulty, setAiDifficulty] = useState<MissionDifficulty>('intermediate');
  const [aiPerspective, setAiPerspective] = useState<MissionPerspective>('defender');
  const [aiEnvMode, setAiEnvMode] = useState<MissionEnvironmentMode>('fixture-only');
  const [aiOrg, setAiOrg] = useState('Northwind Ledger Financial');

  const activeDraftRecord = useMemo(
    () => state.authoringDrafts.find((d) => d.id === activeDraftId) ?? null,
    [state.authoringDrafts, activeDraftId],
  );

  const filteredCourses = useMemo(() => {
    if (!pathFilter) return state.academyCourses;
    return state.academyCourses.filter((c) => c.pathId === pathFilter);
  }, [state.academyCourses, pathFilter]);

  const loadDraftIntoEditor = useCallback(
    async (draft: MissionAuthoringDraftRecord) => {
      setActiveDraftId(draft.id);
      setDraftMissionId(draft.missionId);
      setDraftVersion(draft.version);
      setDraftTitle(draft.title);
      setDraftAuthorNotes(draft.authorNotes);
      setDraftJson(draft.definitionJson);
      setReviewNotes('');
      const reviews = await state.listAuthoringReviews(draft.id);
      setActiveDraftReviews(reviews);
    },
    [state],
  );

  useEffect(() => {
    if (selectedCourseDetail) {
      const updated = state.academyCourses.find((c) => c.id === selectedCourseDetail.summary.id);
      if (updated) {
        void state.getAcademyCourseDetail(updated.id).then((fresh) => {
          if (fresh) setSelectedCourseDetail(fresh);
        });
      }
    }
  }, [state.academyCourses]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleOpenCourse = async (courseId: string) => {
    setLastAssessmentOutcome(null);
    setAssessmentAnswers({});
    const detail = await state.getAcademyCourseDetail(courseId);
    if (detail) {
      setSelectedCourseDetail(detail);
      setSelectedLesson(null);
      setTab('courses');
    }
  };

  const handleEnrollCourse = async (courseId: string) => {
    const detail = await state.enrollAcademyCourse(courseId);
    if (detail) {
      setSelectedCourseDetail(detail);
    }
  };

  const handleOpenLesson = async (courseId: string, lessonId: string) => {
    setKcChoice('');
    setPracticalInput('');
    const lesson = await state.getAcademyLessonDetail(courseId, lessonId);
    if (lesson) {
      setSelectedLesson(lesson);
    }
  };

  const handleJumpToMission = (missionId: string) => {
    setFocusedMissionId(missionId);
    setFocusNonce((n) => n + 1);
    setTab('campaigns-missions');
  };

  const handleSaveDraft = async () => {
    const saved = await state.saveAuthoringDraft({
      draftId: activeDraftId,
      missionId: draftMissionId.trim(),
      version: draftVersion.trim(),
      title: draftTitle.trim(),
      definitionJson: draftJson,
      authorNotes: draftAuthorNotes.trim() || undefined,
    });
    if (saved) {
      await loadDraftIntoEditor(saved);
    }
  };

  const handleValidateDraft = async () => {
    if (!activeDraftId) return;
    const validated = await state.validateAuthoringDraft(activeDraftId);
    if (validated) {
      await loadDraftIntoEditor(validated);
    }
  };

  const handleReviewDecision = async (decision: ReviewAuthoringDraftInput['decision']) => {
    if (!activeDraftId) return;
    const updated = await state.reviewAuthoringDraft({
      draftId: activeDraftId,
      decision,
      notes: reviewNotes.trim() || undefined,
    });
    if (updated) {
      await loadDraftIntoEditor(updated);
    }
  };

  const handleResetEditorToStarter = () => {
    setActiveDraftId(undefined);
    setDraftMissionId(STARTER_DRAFT_TEMPLATE.id);
    setDraftVersion(STARTER_DRAFT_TEMPLATE.version);
    setDraftTitle(STARTER_DRAFT_TEMPLATE.title);
    setDraftAuthorNotes('');
    setDraftJson(JSON.stringify(STARTER_DRAFT_TEMPLATE, null, 2));
    setActiveDraftReviews([]);
    setReviewNotes('');
  };

  const handleGenerateAiScenario = async () => {
    if (aiTopic.trim().length < 5) return;
    const result = await state.generateAiScenarioDraft({
      providerId: aiProvider,
      topic: aiTopic.trim(),
      category: aiCategory,
      difficulty: aiDifficulty,
      perspective: aiPerspective,
      environmentMode: aiEnvMode,
      organisationName: aiOrg.trim() || undefined,
    });
    if (result) {
      await loadDraftIntoEditor(result.draft);
      setShowAiPanel(false);
    }
  };

  const progress = state.academyProgressReport;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-5">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
            <span>Phase 9 — Academy &amp; Content Expansion</span>
            <span aria-hidden="true">·</span>
            <span>Structured Learning Paths, Campaigns &amp; Mission Authoring</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary max-w-2xl">
            Academy &amp; Missions Workspace
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
            Progress through structured learning paths, graded assessments, connected adversary and
            defender campaigns, 34 bundled cyber-range missions, and reviewed local mission
            authoring.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void state.refreshAcademy();
              void state.refreshCampaigns();
              void state.refreshAuthoring();
              void state.refreshMissionCatalogue();
            }}
          >
            Refresh Academy
          </Button>
        </div>
      </header>

      {state.actionFeedback && (
        <div
          role={state.actionFeedback.kind === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-xs ${
            state.actionFeedback.kind === 'error'
              ? 'border-red-900/50 bg-surface text-status-unavailable'
              : 'border-emerald-900/50 bg-surface text-status-ready'
          }`}
        >
          <span>{state.actionFeedback.message}</span>
          <Button variant="ghost" size="sm" onClick={state.clearFeedback}>
            Dismiss
          </Button>
        </div>
      )}

      {!state.bridge.available ? (
        <UnavailableState
          title="Academy Engine unavailable — browser preview"
          description={state.bridge.reason}
          detail="Learning paths, deterministic progression, connected campaigns, and mission authoring execute strictly inside the Electron main process with SQLite persistence."
        />
      ) : (
        <>
          <nav
            aria-label="Academy workspace sections"
            className="flex flex-wrap items-center gap-1 border-b border-border-subtle pb-3"
          >
            {(
              [
                { id: 'overview', label: `Paths & Overview (${state.academyPaths.length})` },
                { id: 'courses', label: `Courses & Lessons (${state.academyCourses.length})` },
                {
                  id: 'campaigns-missions',
                  label: `Missions & Campaigns (${state.missionCatalogue.length})`,
                },
                {
                  id: 'authoring',
                  label: `Authoring Studio (${state.authoringDrafts.length})`,
                },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  tab === item.id
                    ? 'bg-surface-elevated text-text-primary border border-border-subtle'
                    : 'text-text-secondary hover:text-text-primary'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          {tab === 'overview' && (
            <div className="space-y-6">
              <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
                {[
                  {
                    label: 'Learning Paths',
                    value: `${state.academyPaths.filter((p) => p.completionPercent === 100).length}/${state.academyPaths.length}`,
                    hint: 'Completed paths',
                  },
                  {
                    label: 'Courses Completed',
                    value: progress
                      ? `${progress.completedCourses}/${progress.totalCourses}`
                      : `0/${state.academyCourses.length}`,
                    hint: `${progress?.enrolledCourses ?? 0} enrolled`,
                  },
                  {
                    label: 'Lessons Verified',
                    value: progress
                      ? `${progress.completedLessons}/${progress.totalLessons}`
                      : '0/0',
                    hint: 'Requires check & practical',
                  },
                  {
                    label: 'Missions Completed',
                    value: progress
                      ? `${progress.completedMissionsCount}/${progress.totalMissionsCount}`
                      : `0/${state.missionCatalogue.length}`,
                    hint: `${state.campaigns.length} linked campaigns`,
                  },
                  {
                    label: 'Achievements',
                    value: String(progress?.achievements.length ?? 0),
                    hint: `${progress?.passedAssessments ?? 0} assessments passed`,
                  },
                ].map((metric) => (
                  <div
                    key={metric.label}
                    className="rounded-lg border border-border-subtle bg-surface p-4 space-y-1"
                  >
                    <div className="text-xs text-text-muted">{metric.label}</div>
                    <div className="text-xl font-semibold font-mono tabular-nums text-text-primary">
                      {metric.value}
                    </div>
                    <div className="text-[11px] text-text-muted">{metric.hint}</div>
                  </div>
                ))}
              </div>

              <Panel
                title="Structured Learning Paths"
                description="Courses gate prerequisites server-side and verify lessons only after both knowledge check and practical exercise pass."
              >
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  {state.academyPaths.map((lp) => (
                    <div
                      key={lp.id}
                      className="rounded-lg border border-border-subtle bg-canvas p-5 space-y-3 flex flex-col justify-between"
                    >
                      <div className="space-y-2">
                        <div className="flex items-center justify-between gap-2 text-xs text-text-muted">
                          <span>
                            {MISSION_DIFFICULTY_LABELS[lp.difficulty]} · {lp.estimatedHours} hrs ·{' '}
                            {lp.totalCoursesCount} courses
                          </span>
                          <span className="font-mono tabular-nums text-text-secondary">
                            {lp.completionPercent}% complete
                          </span>
                        </div>
                        <h3 className="text-base font-semibold text-text-primary">{lp.title}</h3>
                        <div className="text-xs font-medium text-text-secondary">{lp.subtitle}</div>
                        <p className="text-xs text-text-secondary leading-relaxed">
                          {lp.description}
                        </p>
                        {lp.capabilityNote && (
                          <div className="rounded border border-border-subtle bg-surface px-3 py-2 text-[11px] text-status-scheduled">
                            Environment note: {lp.capabilityNote}
                          </div>
                        )}
                      </div>

                      <div className="space-y-3 pt-2">
                        <div className="h-1.5 w-full rounded bg-surface-elevated overflow-hidden">
                          <div
                            className="h-full bg-accent transition-all"
                            style={{ width: `${lp.completionPercent}%` }}
                          />
                        </div>
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="text-text-muted font-mono tabular-nums">
                            {lp.completedCoursesCount}/{lp.totalCoursesCount} courses passed
                          </span>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => {
                              setPathFilter(lp.id);
                              setTab('courses');
                            }}
                          >
                            View Path Courses
                          </Button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </Panel>

              <Panel
                title={`Earned Achievements (${progress?.achievements.length ?? 0})`}
                description="Issued deterministically by the main process upon completing courses, learning paths, missions, and connected adversary-defender campaigns."
              >
                {!progress || progress.achievements.length === 0 ? (
                  <div className="text-xs text-text-muted">
                    No achievements recorded yet. Complete a lesson check + practical and pass a
                    course assessment or mission to record your first milestone.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    {progress.achievements.map((ach) => (
                      <div
                        key={ach.id}
                        className="rounded-md border border-border-subtle bg-canvas p-3.5 text-xs space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-text-primary">{ach.title}</span>
                          <span className="font-mono text-[11px] text-status-ready">{ach.kind}</span>
                        </div>
                        <p className="text-text-secondary">{ach.detail}</p>
                        <div className="text-[11px] text-text-muted">
                          Earned {formatTimestamp(ach.earnedAt)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            </div>
          )}

          {tab === 'courses' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <label htmlFor="academy-path-filter" className="text-xs text-text-muted">
                    Filter by path:
                  </label>
                  <select
                    id="academy-path-filter"
                    value={pathFilter}
                    onChange={(e) => setPathFilter(e.target.value)}
                    className="rounded-md border border-border-subtle bg-surface px-3 py-1.5 text-xs text-text-primary"
                  >
                    <option value="">All learning paths ({state.academyCourses.length})</option>
                    {state.academyPaths.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.title}
                      </option>
                    ))}
                  </select>
                </div>
                {selectedCourseDetail && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setSelectedCourseDetail(null);
                      setSelectedLesson(null);
                    }}
                  >
                    Back to Course List
                  </Button>
                )}
              </div>

              {!selectedCourseDetail ? (
                <Panel
                  title={`Courses (${filteredCourses.length})`}
                  description="Viewing lessons alone does not credit completion. Pass both each lesson's knowledge check and practical exercise, then pass the course assessment."
                  padded={false}
                >
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-border-subtle text-text-muted">
                          <th className="px-5 py-3 font-medium">Course</th>
                          <th className="px-5 py-3 font-medium">Difficulty</th>
                          <th className="px-5 py-3 font-medium">Progress</th>
                          <th className="px-5 py-3 font-medium">Status</th>
                          <th className="px-5 py-3 font-medium text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border-subtle">
                        {filteredCourses.map((c) => (
                          <tr key={c.id} className="hover:bg-surface-elevated/50">
                            <td className="px-5 py-3 max-w-md">
                              <div className="font-medium text-text-primary">{c.title}</div>
                              <div className="text-text-muted mt-0.5 leading-relaxed">
                                {c.moduleCount} modules · {c.lessonCount} lessons ·{' '}
                                {c.estimatedMinutes} min · pass {c.passingScorePercent}%
                              </div>
                              {!c.prerequisitesMet && c.missingPrerequisiteTitles.length > 0 && (
                                <div className="text-status-scheduled mt-1">
                                  Requires: {c.missingPrerequisiteTitles.join(', ')}
                                </div>
                              )}
                            </td>
                            <td className="px-5 py-3 whitespace-nowrap text-text-secondary">
                              {MISSION_DIFFICULTY_LABELS[c.difficulty]}
                            </td>
                            <td className="px-5 py-3 whitespace-nowrap font-mono tabular-nums text-text-secondary">
                              {c.completedLessonsCount}/{c.lessonCount} lessons
                              {c.bestAssessmentScore !== null ? ` · best ${c.bestAssessmentScore}%` : ''}
                            </td>
                            <td className="px-5 py-3 whitespace-nowrap font-mono text-text-secondary">
                              <span
                                className={
                                  c.enrolmentStatus === 'completed'
                                    ? 'text-status-ready'
                                    : c.enrolmentStatus === 'in-progress' ||
                                        c.enrolmentStatus === 'enrolled'
                                      ? 'text-accent'
                                      : 'text-text-muted'
                                }
                              >
                                {c.enrolmentStatus}
                              </span>
                            </td>
                            <td className="px-5 py-3 text-right whitespace-nowrap space-x-2">
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => void handleOpenCourse(c.id)}
                              >
                                Open Course
                              </Button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Panel>
              ) : (
                <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                  <div className="lg:col-span-4 space-y-4">
                    <Panel
                      title={selectedCourseDetail.summary.title}
                      description={`${MISSION_DIFFICULTY_LABELS[selectedCourseDetail.summary.difficulty]} · ${selectedCourseDetail.summary.estimatedMinutes} min · pass ${selectedCourseDetail.summary.passingScorePercent}%`}
                    >
                      <div className="space-y-4 text-xs">
                        <p className="text-text-secondary leading-relaxed">
                          {selectedCourseDetail.summary.description}
                        </p>

                        <dl>
                          <KeyValueRow
                            label="Enrolment"
                            value={selectedCourseDetail.summary.enrolmentStatus}
                            mono
                          />
                          <KeyValueRow
                            label="Lessons completed"
                            value={`${selectedCourseDetail.summary.completedLessonsCount}/${selectedCourseDetail.summary.lessonCount}`}
                            mono
                          />
                          <KeyValueRow
                            label="Best assessment"
                            value={
                              selectedCourseDetail.summary.bestAssessmentScore !== null
                                ? `${selectedCourseDetail.summary.bestAssessmentScore}%${selectedCourseDetail.summary.assessmentPassed ? ' (passed)' : ''}`
                                : 'Not attempted'
                            }
                            mono
                          />
                        </dl>

                        {!selectedCourseDetail.summary.prerequisitesMet && (
                          <div className="rounded border border-amber-900/50 bg-canvas p-3 text-status-scheduled">
                            Prerequisites incomplete:{' '}
                            {selectedCourseDetail.summary.missingPrerequisiteTitles.join(', ')}
                          </div>
                        )}

                        {selectedCourseDetail.summary.enrolmentStatus === 'not-enrolled' && (
                          <Button
                            variant="primary"
                            size="sm"
                            disabled={
                              !selectedCourseDetail.summary.prerequisitesMet ||
                              state.busyAction !== null
                            }
                            onClick={() => void handleEnrollCourse(selectedCourseDetail.summary.id)}
                          >
                            Enroll in Course
                          </Button>
                        )}
                      </div>
                    </Panel>

                    <Panel title="Modules & Lessons" padded={false}>
                      <div className="divide-y divide-border-subtle text-xs">
                        {selectedCourseDetail.modules.map((mod) => (
                          <div key={mod.id} className="p-4 space-y-2">
                            <div className="font-medium text-text-primary">
                              {mod.order}. {mod.title}
                            </div>
                            <div className="space-y-1">
                              {mod.lessons.map((les) => (
                                <button
                                  key={les.lessonId}
                                  type="button"
                                  onClick={() =>
                                    void handleOpenLesson(
                                      selectedCourseDetail.summary.id,
                                      les.lessonId,
                                    )
                                  }
                                  className={`w-full text-left rounded-md border px-3 py-2 transition-colors ${
                                    selectedLesson?.id === les.lessonId
                                      ? 'border-accent bg-surface-elevated text-text-primary'
                                      : 'border-border-subtle bg-canvas text-text-secondary hover:text-text-primary'
                                  }`}
                                >
                                  <div className="flex items-center justify-between gap-2">
                                    <span className="font-medium truncate">
                                      {les.order}. {les.title}
                                    </span>
                                    <span
                                      className={`font-mono text-[11px] shrink-0 ${
                                        les.completed
                                          ? 'text-status-ready'
                                          : les.viewedAt
                                            ? 'text-accent'
                                            : 'text-text-muted'
                                      }`}
                                    >
                                      {les.completed
                                        ? 'Done'
                                        : les.viewedAt
                                          ? 'Viewed'
                                          : `${les.estimatedMinutes}m`}
                                    </span>
                                  </div>
                                  <div className="text-[11px] text-text-muted mt-0.5">
                                    Check: {les.knowledgeCheckPassed ? 'passed' : 'pending'} ·
                                    Practical:{' '}
                                    {les.hasPracticalRequirement
                                      ? les.practicalVerified
                                        ? 'verified'
                                        : 'pending'
                                      : 'none'}
                                  </div>
                                </button>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    </Panel>
                  </div>

                  <div className="lg:col-span-8 space-y-6">
                    {selectedLesson ? (
                      <Panel
                        title={selectedLesson.title}
                        description={`${selectedLesson.courseTitle} · ${selectedLesson.estimatedMinutes} min · ${selectedLesson.progress.completed ? 'Lesson Completed' : 'Knowledge check + practical verification required'}`}
                      >
                        <div className="space-y-6 text-xs">
                          <p className="text-text-secondary leading-relaxed">
                            {selectedLesson.summary}
                          </p>

                          <div className="space-y-4">
                            {selectedLesson.blocks.map((block, idx) => {
                              if (block.kind === 'explanation') {
                                return (
                                  <div key={idx} className="space-y-2 border-t border-border-subtle pt-4">
                                    <h3 className="text-sm font-semibold text-text-primary">
                                      {block.heading}
                                    </h3>
                                    {block.paragraphs.map((para, pIdx) => (
                                      <p
                                        key={pIdx}
                                        className="text-text-secondary leading-relaxed max-w-3xl"
                                      >
                                        {para}
                                      </p>
                                    ))}
                                  </div>
                                );
                              }
                              if (block.kind === 'diagram') {
                                return (
                                  <div
                                    key={idx}
                                    className="rounded-md border border-border-subtle bg-canvas p-4 space-y-2"
                                  >
                                    <div className="font-medium text-text-primary">{block.title}</div>
                                    <pre className="overflow-x-auto font-mono text-[11px] leading-relaxed text-text-secondary">
                                      {block.asciiDiagram}
                                    </pre>
                                    <div className="text-[11px] text-text-muted">{block.caption}</div>
                                  </div>
                                );
                              }
                              if (block.kind === 'command-example') {
                                return (
                                  <div
                                    key={idx}
                                    className="rounded-md border border-border-subtle bg-canvas p-4 space-y-2"
                                  >
                                    <div className="flex items-center justify-between text-text-primary font-medium">
                                      <span>{block.title}</span>
                                      <span className="font-mono text-[11px] text-text-muted">
                                        {block.language}
                                      </span>
                                    </div>
                                    <pre className="overflow-x-auto font-mono text-[11px] text-text-primary bg-surface p-2.5 rounded border border-border-subtle">
                                      {block.command}
                                    </pre>
                                    <div className="text-text-secondary">{block.annotation}</div>
                                  </div>
                                );
                              }
                              if (block.kind === 'terminal-output') {
                                return (
                                  <div
                                    key={idx}
                                    className="rounded-md border border-border-subtle bg-canvas p-4 space-y-2"
                                  >
                                    <div className="font-medium text-text-primary">{block.title}</div>
                                    <pre className="overflow-x-auto font-mono text-[11px] text-text-secondary">
                                      {block.output}
                                    </pre>
                                    <div className="text-text-muted">Takeaway: {block.takeaway}</div>
                                  </div>
                                );
                              }
                              if (block.kind === 'reference-table') {
                                return (
                                  <div
                                    key={idx}
                                    className="rounded-md border border-border-subtle bg-canvas overflow-x-auto"
                                  >
                                    <div className="px-4 py-2.5 border-b border-border-subtle font-medium text-text-primary">
                                      {block.title}
                                    </div>
                                    <table className="w-full text-left border-collapse">
                                      <thead>
                                        <tr className="border-b border-border-subtle text-text-muted">
                                          {block.columns.map((col) => (
                                            <th key={col} className="px-4 py-2 font-medium">
                                              {col}
                                            </th>
                                          ))}
                                        </tr>
                                      </thead>
                                      <tbody className="divide-y divide-border-subtle text-text-secondary">
                                        {block.rows.map((row, rIdx) => (
                                          <tr key={rIdx}>
                                            {row.map((cell, cIdx) => (
                                              <td key={cIdx} className="px-4 py-2">
                                                {cell}
                                              </td>
                                            ))}
                                          </tr>
                                        ))}
                                      </tbody>
                                    </table>
                                  </div>
                                );
                              }
                              return (
                                <div
                                  key={idx}
                                  className="rounded-md border border-border-subtle bg-canvas p-4 space-y-2"
                                >
                                  <div className="font-medium text-text-primary">{block.title}</div>
                                  <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                                    {block.terms.map((t) => (
                                      <div key={t.term} className="space-y-0.5">
                                        <dt className="font-medium text-text-primary">{t.term}</dt>
                                        <dd className="text-text-secondary">{t.definition}</dd>
                                      </div>
                                    ))}
                                  </dl>
                                </div>
                              );
                            })}
                          </div>

                          <div className="border-t border-border-subtle pt-5 space-y-3">
                            <div className="flex items-center justify-between gap-2">
                              <h3 className="text-sm font-semibold text-text-primary">
                                Inline Knowledge Check
                              </h3>
                              <span
                                className={`font-mono ${selectedLesson.progress.knowledgeCheckPassed ? 'text-status-ready' : 'text-text-muted'}`}
                              >
                                {selectedLesson.progress.knowledgeCheckPassed ? 'Passed' : 'Required'}
                              </span>
                            </div>
                            <p className="text-text-secondary">
                              {selectedLesson.knowledgeCheck.question}
                            </p>
                            <div className="space-y-2">
                              {selectedLesson.knowledgeCheck.options.map((opt) => (
                                <label
                                  key={opt.id}
                                  className="flex items-start gap-2.5 rounded-md border border-border-subtle bg-canvas px-3 py-2 cursor-pointer"
                                >
                                  <input
                                    type="radio"
                                    name={`kc-${selectedLesson.id}`}
                                    value={opt.id}
                                    checked={kcChoice === opt.id}
                                    onChange={() => setKcChoice(opt.id)}
                                    className="mt-0.5"
                                  />
                                  <span className="text-text-secondary">{opt.label}</span>
                                </label>
                              ))}
                            </div>
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={!kcChoice || state.busyAction !== null}
                              onClick={async () => {
                                const res = await state.submitAcademyKnowledgeCheck({
                                  courseId: selectedLesson.courseId,
                                  lessonId: selectedLesson.id,
                                  selectedOptionId: kcChoice,
                                });
                                if (res) {
                                  setSelectedLesson(res.lesson);
                                }
                              }}
                            >
                              Check Answer
                            </Button>
                          </div>

                          {selectedLesson.practicalRequirement && (
                            <div className="border-t border-border-subtle pt-5 space-y-3">
                              <div className="flex items-center justify-between gap-2">
                                <h3 className="text-sm font-semibold text-text-primary">
                                  Practical Exercise: {selectedLesson.practicalRequirement.title}
                                </h3>
                                <span
                                  className={`font-mono ${selectedLesson.progress.practicalVerified ? 'text-status-ready' : 'text-text-muted'}`}
                                >
                                  {selectedLesson.progress.practicalVerified ? 'Verified' : 'Required'}
                                </span>
                              </div>
                              <p className="text-text-secondary leading-relaxed">
                                {selectedLesson.practicalRequirement.instructions}
                              </p>

                              {selectedLesson.practicalRequirement.kind ===
                                'structured-verification' &&
                              selectedLesson.practicalRequirement.expectedKey ? (
                                <div className="flex flex-wrap items-end gap-3">
                                  <label className="space-y-1 flex-1 min-w-[220px]">
                                    <span className="text-text-muted">
                                      Verification input ({selectedLesson.practicalRequirement.expectedKey})
                                    </span>
                                    <input
                                      type="text"
                                      value={practicalInput}
                                      onChange={(e) => setPracticalInput(e.target.value)}
                                      placeholder="Enter verified value from the exercise..."
                                      className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-text-primary"
                                    />
                                  </label>
                                  <Button
                                    size="sm"
                                    disabled={!practicalInput.trim() || state.busyAction !== null}
                                    onClick={async () => {
                                      const key =
                                        selectedLesson.practicalRequirement?.expectedKey ?? 'answer';
                                      const updated = await state.verifyAcademyLessonPractical({
                                        courseId: selectedLesson.courseId,
                                        lessonId: selectedLesson.id,
                                        values: { [key]: practicalInput.trim() },
                                      });
                                      if (updated) setSelectedLesson(updated);
                                    }}
                                  >
                                    Verify Practical
                                  </Button>
                                </div>
                              ) : (
                                <div className="flex flex-wrap items-center gap-2">
                                  {selectedLesson.practicalRequirement.linkedMissionId && (
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      onClick={() =>
                                        handleJumpToMission(
                                          selectedLesson.practicalRequirement!.linkedMissionId!,
                                        )
                                      }
                                    >
                                      Open Linked Mission (
                                      {selectedLesson.practicalRequirement.linkedMissionId})
                                    </Button>
                                  )}
                                  <Button
                                    size="sm"
                                    disabled={state.busyAction !== null}
                                    onClick={async () => {
                                      const updated = await state.verifyAcademyLessonPractical({
                                        courseId: selectedLesson.courseId,
                                        lessonId: selectedLesson.id,
                                      });
                                      if (updated) setSelectedLesson(updated);
                                    }}
                                  >
                                    Verify Mission Completion
                                  </Button>
                                </div>
                              )}
                            </div>
                          )}

                          {selectedLesson.relatedMissionIds.length > 0 && (
                            <div className="border-t border-border-subtle pt-4 flex flex-wrap items-center gap-2">
                              <span className="text-text-muted">Related missions:</span>
                              {selectedLesson.relatedMissionIds.map((mId) => (
                                <Button
                                  key={mId}
                                  variant="ghost"
                                  size="sm"
                                  onClick={() => handleJumpToMission(mId)}
                                >
                                  {mId}
                                </Button>
                              ))}
                            </div>
                          )}
                        </div>
                      </Panel>
                    ) : (
                      <Panel
                        title="Select a Lesson"
                        description="Choose any lesson on the left to read its content blocks, run inline knowledge checks, and verify practical steps."
                      >
                        <div className="space-y-3 text-xs text-text-secondary">
                          <div className="font-medium text-text-primary">Course Learning Objectives</div>
                          <ul className="list-disc pl-4 space-y-1">
                            {selectedCourseDetail.summary.learningObjectives.map((obj) => (
                              <li key={obj}>{obj}</li>
                            ))}
                          </ul>
                        </div>
                      </Panel>
                    )}

                    <Panel
                      title="Course Assessment"
                      description={`Requires at least ${selectedCourseDetail.summary.passingScorePercent}% score plus completion of all lessons in this course.`}
                    >
                      <div className="space-y-4 text-xs">
                        {selectedCourseDetail.assessmentQuestions.map((q, qIdx) => {
                          const feedbackItem = lastAssessmentOutcome?.feedback.find(
                            (f) => f.questionId === q.id,
                          );
                          return (
                            <div
                              key={q.id}
                              className="rounded-md border border-border-subtle bg-canvas p-4 space-y-2.5"
                            >
                              <div className="font-medium text-text-primary">
                                {qIdx + 1}. {q.prompt}
                              </div>
                              <div className="space-y-1.5">
                                {q.options.map((opt) => (
                                  <label
                                    key={opt.id}
                                    className="flex items-start gap-2 rounded border border-border-subtle bg-surface px-3 py-2 cursor-pointer"
                                  >
                                    <input
                                      type="radio"
                                      name={`assess-${selectedCourseDetail.summary.id}-${q.id}`}
                                      value={opt.id}
                                      checked={assessmentAnswers[q.id] === opt.id}
                                      onChange={() =>
                                        setAssessmentAnswers((prev) => ({
                                          ...prev,
                                          [q.id]: opt.id,
                                        }))
                                      }
                                      className="mt-0.5"
                                    />
                                    <span className="text-text-secondary">{opt.label}</span>
                                  </label>
                                ))}
                              </div>
                              {feedbackItem && (
                                <div
                                  className={
                                    feedbackItem.correct
                                      ? 'text-status-ready'
                                      : 'text-status-unavailable'
                                  }
                                >
                                  {feedbackItem.correct ? 'Correct: ' : 'Incorrect: '}
                                  {feedbackItem.rationale}
                                </div>
                              )}
                            </div>
                          );
                        })}

                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <Button
                            variant="primary"
                            size="sm"
                            disabled={
                              state.busyAction !== null ||
                              selectedCourseDetail.summary.enrolmentStatus === 'not-enrolled' ||
                              selectedCourseDetail.assessmentQuestions.some(
                                (q) => !assessmentAnswers[q.id],
                              )
                            }
                            onClick={async () => {
                              const outcome = await state.submitAcademyAssessment({
                                courseId: selectedCourseDetail.summary.id,
                                answers: assessmentAnswers,
                              });
                              if (outcome) {
                                setLastAssessmentOutcome(outcome);
                                const fresh = await state.getAcademyCourseDetail(
                                  selectedCourseDetail.summary.id,
                                );
                                if (fresh) setSelectedCourseDetail(fresh);
                              }
                            }}
                          >
                            Submit Course Assessment
                          </Button>
                          {selectedCourseDetail.assessmentAttempts[0] && (
                            <span className="text-text-muted font-mono tabular-nums">
                              Attempts: {selectedCourseDetail.assessmentAttempts.length} · Latest:{' '}
                              {selectedCourseDetail.assessmentAttempts[0].scorePercent}%
                            </span>
                          )}
                        </div>
                      </div>
                    </Panel>
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === 'campaigns-missions' && (
            <div className="space-y-6">
              <Panel
                title={`Connected Adversary–Defender Campaigns (${state.campaigns.length})`}
                description="Two-stage campaigns linking adversary operations against isolated labs with defender detection, incident response, and digital forensics. Persisted lab/event provenance is verified from SQLite when live labs are executed; standalone stages declare controlled-dataset mode explicitly."
              >
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  {state.campaigns.map((camp) => (
                    <div
                      key={camp.id}
                      className="rounded-lg border border-border-subtle bg-canvas p-4 space-y-3"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <h3 className="text-sm font-semibold text-text-primary">
                            {camp.codename}
                          </h3>
                          <div className="text-xs text-text-muted">
                            {camp.organisation} · {camp.completedStages}/{camp.totalStages} stages
                            completed
                          </div>
                        </div>
                        <span
                          className={`text-xs font-mono ${
                            camp.realPersistedEvidenceAvailable
                              ? 'text-status-ready'
                              : 'text-text-muted'
                          }`}
                        >
                          {camp.realPersistedEvidenceAvailable
                            ? `Persisted telemetry (${camp.persistedEventCount} events)`
                            : 'Controlled dataset / pending lab run'}
                        </span>
                      </div>

                      <p className="text-xs text-text-secondary leading-relaxed">{camp.summary}</p>

                      <div className="space-y-2 border-t border-border-subtle pt-3">
                        {camp.stages.map((st) => (
                          <div
                            key={st.missionId}
                            className="flex flex-wrap items-center justify-between gap-2 rounded border border-border-subtle bg-surface px-3 py-2 text-xs"
                          >
                            <div className="min-w-0">
                              <div className="font-medium text-text-primary">
                                Stage {st.stageOrder} ({st.perspective}): {st.missionTitle}
                              </div>
                              <div className="text-[11px] text-text-muted font-mono">
                                {st.environmentMode} · {st.evidenceSourceMode}
                                {st.completed && st.bestScore !== null
                                  ? ` · Completed (${st.bestScore} pts)`
                                  : ' · Pending'}
                              </div>
                            </div>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => handleJumpToMission(st.missionId)}
                            >
                              Open Briefing
                            </Button>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </Panel>

              <MissionsView
                state={state}
                onNavigate={onNavigate}
                embedded
                focusedMissionId={focusedMissionId}
                focusNonce={focusNonce}
              />
            </div>
          )}

          {tab === 'authoring' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="text-xs text-text-secondary">
                  Authoring workflow enforces{' '}
                  <span className="font-mono text-text-primary">
                    draft → ready-for-review → approved → published
                  </span>{' '}
                  with immutable SQLite version snapshots and strict zero-script security policy.
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setShowAiPanel((prev) => !prev)}
                  >
                    {showAiPanel ? 'Hide AI Draft Generator' : 'AI Scenario Draft Generator'}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={handleResetEditorToStarter}>
                    New Blank Draft
                  </Button>
                </div>
              </div>

              {showAiPanel && (
                <Panel
                  title="AI-Assisted Scenario Draft Generator"
                  description="Generates a candidate mission JSON draft via Phase 8 AI providers and stores it strictly as ai-generated-unreviewed. AI drafts are never auto-approved or auto-published."
                >
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
                    <label className="space-y-1 sm:col-span-2">
                      <span className="text-text-muted">Scenario Topic &amp; Learning Goal</span>
                      <input
                        type="text"
                        value={aiTopic}
                        onChange={(e) => setAiTopic(e.target.value)}
                        placeholder="e.g. Investigate anomalous SSH lateral movement into finance database tier"
                        className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 text-text-primary"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-text-muted">AI Provider</span>
                      <select
                        value={aiProvider}
                        onChange={(e) => setAiProvider(e.target.value as AiProviderId)}
                        className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 text-text-primary"
                      >
                        <option value="gemini">Google Gemini (Cloud)</option>
                        <option value="ollama">Ollama (Local)</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="text-text-muted">Category</span>
                      <select
                        value={aiCategory}
                        onChange={(e) => setAiCategory(e.target.value as MissionCategory)}
                        className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 text-text-primary"
                      >
                        {Object.entries(MISSION_CATEGORY_LABELS).map(([k, label]) => (
                          <option key={k} value={k}>
                            {label}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="text-text-muted">Difficulty &amp; Perspective</span>
                      <div className="grid grid-cols-2 gap-2">
                        <select
                          value={aiDifficulty}
                          onChange={(e) => setAiDifficulty(e.target.value as MissionDifficulty)}
                          className="rounded-md border border-border-subtle bg-canvas px-2 py-1.5 text-text-primary"
                        >
                          <option value="introductory">Beginner</option>
                          <option value="intermediate">Intermediate</option>
                          <option value="advanced">Advanced</option>
                          <option value="expert">Expert</option>
                        </select>
                        <select
                          value={aiPerspective}
                          onChange={(e) => setAiPerspective(e.target.value as MissionPerspective)}
                          className="rounded-md border border-border-subtle bg-canvas px-2 py-1.5 text-text-primary"
                        >
                          <option value="defender">Defender</option>
                          <option value="adversary">Adversary</option>
                          <option value="purple">Purple Team</option>
                          <option value="architect">Architect</option>
                        </select>
                      </div>
                    </label>
                    <label className="space-y-1">
                      <span className="text-text-muted">Organisation &amp; Environment</span>
                      <div className="grid grid-cols-2 gap-2">
                        <input
                          type="text"
                          value={aiOrg}
                          onChange={(e) => setAiOrg(e.target.value)}
                          className="rounded-md border border-border-subtle bg-canvas px-2 py-1.5 text-text-primary"
                        />
                        <select
                          value={aiEnvMode}
                          onChange={(e) => setAiEnvMode(e.target.value as MissionEnvironmentMode)}
                          className="rounded-md border border-border-subtle bg-canvas px-2 py-1.5 text-text-primary"
                        >
                          <option value="fixture-only">Fixture-only</option>
                          <option value="docker-lab">Docker Lab</option>
                        </select>
                      </div>
                    </label>
                  </div>
                  <div className="mt-4 flex items-center justify-end">
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={state.busyAction !== null || aiTopic.trim().length < 5}
                      onClick={() => void handleGenerateAiScenario()}
                    >
                      {state.busyAction === 'authoring:ai-generate'
                        ? 'Generating Draft...'
                        : 'Generate Unreviewed AI Draft'}
                    </Button>
                  </div>
                </Panel>
              )}

              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                <div className="lg:col-span-4 space-y-6">
                  <Panel title={`Draft Queue (${state.authoringDrafts.length})`} padded={false}>
                    {state.authoringDrafts.length === 0 ? (
                      <div className="p-4 text-xs text-text-muted">
                        No authored drafts yet. Save the starter template or generate an unreviewed
                        AI candidate draft.
                      </div>
                    ) : (
                      <div className="divide-y divide-border-subtle text-xs">
                        {state.authoringDrafts.map((d) => (
                          <button
                            key={d.id}
                            type="button"
                            onClick={() => void loadDraftIntoEditor(d)}
                            className={`w-full text-left px-4 py-3 transition-colors ${
                              activeDraftId === d.id
                                ? 'bg-surface-elevated'
                                : 'hover:bg-surface-elevated/50'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium text-text-primary truncate">
                                {d.title}
                              </span>
                              <span className={`font-mono text-[11px] shrink-0 ${draftStatusTone(d.status)}`}>
                                {d.status}
                              </span>
                            </div>
                            <div className="text-[11px] text-text-muted font-mono mt-0.5">
                              {d.missionId}@{d.version} ·{' '}
                              {d.aiGenerated ? 'ai-generated-unreviewed' : 'user-authored'}
                            </div>
                          </button>
                        ))}
                      </div>
                    )}
                  </Panel>

                  <Panel
                    title={`Published Authored Versions (${state.authoringPublishedVersions.length})`}
                    description="Immutable once published. Archiving retires future starts while preserving historical records."
                    padded={false}
                  >
                    {state.authoringPublishedVersions.length === 0 ? (
                      <div className="p-4 text-xs text-text-muted">
                        No authored missions published yet.
                      </div>
                    ) : (
                      <div className="divide-y divide-border-subtle text-xs">
                        {state.authoringPublishedVersions.map((v) => (
                          <div
                            key={`${v.missionId}@${v.version}`}
                            className="p-4 flex items-center justify-between gap-2"
                          >
                            <div className="min-w-0">
                              <div className="font-mono font-medium text-text-primary truncate">
                                {v.missionId}@{v.version}
                              </div>
                              <div className="text-[11px] text-text-muted">
                                {v.sourceClass} · SHA {v.contentSha256.slice(0, 12)}… ·{' '}
                                {v.retired ? 'Retired' : 'Active'}
                              </div>
                            </div>
                            {!v.retired && (
                              <Button
                                variant="ghost"
                                size="sm"
                                disabled={state.busyAction !== null}
                                onClick={() =>
                                  void state.archivePublishedAuthoredVersion({
                                    missionId: v.missionId,
                                    version: v.version,
                                  })
                                }
                              >
                                Archive
                              </Button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </Panel>
                </div>

                <div className="lg:col-span-8 space-y-6">
                  <Panel
                    title={
                      activeDraftRecord
                        ? `Draft Editor: ${activeDraftRecord.title} (${activeDraftRecord.status})`
                        : 'Draft Editor (New Mission Draft)'
                    }
                    description={
                      activeDraftRecord
                        ? `Draft ID ${activeDraftRecord.id} · Origin: ${activeDraftRecord.aiGenerated ? 'AI-generated candidate (unreviewed until approved)' : 'User-authored'}`
                        : 'Data-only mission schema. Executable shell code, unpinned :latest images, and host-network modes are rejected.'
                    }
                  >
                    <div className="space-y-4 text-xs">
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                        <label className="space-y-1">
                          <span className="text-text-muted">Mission ID (slug)</span>
                          <input
                            type="text"
                            value={draftMissionId}
                            onChange={(e) => setDraftMissionId(e.target.value)}
                            className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-text-primary"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="text-text-muted">Semantic Version</span>
                          <input
                            type="text"
                            value={draftVersion}
                            onChange={(e) => setDraftVersion(e.target.value)}
                            className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-text-primary"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="text-text-muted">Mission Title</span>
                          <input
                            type="text"
                            value={draftTitle}
                            onChange={(e) => setDraftTitle(e.target.value)}
                            className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 text-text-primary"
                          />
                        </label>
                      </div>

                      <label className="space-y-1 block">
                        <span className="text-text-muted">Author Notes</span>
                        <input
                          type="text"
                          value={draftAuthorNotes}
                          onChange={(e) => setDraftAuthorNotes(e.target.value)}
                          placeholder="Design rationale, lab assumptions, or validation notes..."
                          className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 text-text-primary"
                        />
                      </label>

                      <label className="space-y-1 block">
                        <span className="text-text-muted">Mission Definition JSON</span>
                        <textarea
                          rows={14}
                          value={draftJson}
                          onChange={(e) => setDraftJson(e.target.value)}
                          className="w-full rounded-md border border-border-subtle bg-canvas p-3 font-mono text-[11px] leading-relaxed text-text-primary"
                        />
                      </label>

                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="primary"
                          size="sm"
                          disabled={
                            state.busyAction !== null ||
                            activeDraftRecord?.status === 'published' ||
                            activeDraftRecord?.status === 'archived'
                          }
                          onClick={() => void handleSaveDraft()}
                        >
                          Save Draft
                        </Button>
                        {activeDraftRecord && (
                          <>
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={state.busyAction !== null}
                              onClick={() => void handleValidateDraft()}
                            >
                              Run Validator
                            </Button>
                            {(activeDraftRecord.status === 'draft' ||
                              activeDraftRecord.status === 'validation-failed') && (
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={state.busyAction !== null}
                                onClick={() => void handleReviewDecision('submit-for-review')}
                              >
                                Submit for Review
                              </Button>
                            )}
                            {activeDraftRecord.status === 'ready-for-review' && (
                              <>
                                <Button
                                  variant="primary"
                                  size="sm"
                                  disabled={state.busyAction !== null}
                                  onClick={() => void handleReviewDecision('approve')}
                                >
                                  Approve Draft
                                </Button>
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  disabled={state.busyAction !== null}
                                  onClick={() => void handleReviewDecision('request-changes')}
                                >
                                  Request Changes
                                </Button>
                                <Button
                                  variant="danger"
                                  size="sm"
                                  disabled={state.busyAction !== null}
                                  onClick={() => void handleReviewDecision('reject')}
                                >
                                  Reject
                                </Button>
                              </>
                            )}
                            {activeDraftRecord.status === 'approved' && (
                              <Button
                                variant="primary"
                                size="sm"
                                disabled={state.busyAction !== null}
                                onClick={() => void handleReviewDecision('publish')}
                              >
                                Publish to Catalogue
                              </Button>
                            )}
                          </>
                        )}
                      </div>

                      {activeDraftRecord && (
                        <div className="border-t border-border-subtle pt-4 space-y-3">
                          <label className="space-y-1 block max-w-xl">
                            <span className="text-text-muted">Reviewer Notes (optional)</span>
                            <input
                              type="text"
                              value={reviewNotes}
                              onChange={(e) => setReviewNotes(e.target.value)}
                              placeholder="Notes recorded in the immutable review audit history..."
                              className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-1.5 text-text-primary"
                            />
                          </label>

                          <div className="space-y-2">
                            <div className="font-medium text-text-primary">
                              Validation Diagnostics ({activeDraftRecord.validationErrors.length})
                            </div>
                            {activeDraftRecord.validationErrors.length === 0 ? (
                              <div className="text-status-ready">
                                {activeDraftRecord.status === 'draft'
                                  ? 'No recorded validation errors yet — run validator before submitting for review.'
                                  : 'Validation checks passed with zero field-level errors.'}
                              </div>
                            ) : (
                              <ul className="space-y-1.5">
                                {activeDraftRecord.validationErrors.map((err, i) => (
                                  <li
                                    key={`${err.path}-${i}`}
                                    className="rounded border border-red-900/40 bg-canvas px-3 py-2 text-status-unavailable"
                                  >
                                    <span className="font-mono font-medium">{err.path}</span>:{' '}
                                    {err.message}
                                  </li>
                                ))}
                              </ul>
                            )}
                          </div>

                          {activeDraftReviews.length > 0 && (
                            <div className="space-y-2">
                              <div className="font-medium text-text-primary">
                                Review Audit Trail ({activeDraftReviews.length})
                              </div>
                              <div className="divide-y divide-border-subtle rounded border border-border-subtle bg-canvas">
                                {activeDraftReviews.map((rev) => (
                                  <div
                                    key={rev.id}
                                    className="px-3 py-2 flex flex-wrap items-center justify-between gap-2"
                                  >
                                    <div>
                                      <span className="font-mono font-medium text-text-primary">
                                        {rev.action}
                                      </span>{' '}
                                      by <span className="text-text-secondary">{rev.reviewer}</span>
                                      {rev.notes ? ` — ${rev.notes}` : ''}
                                    </div>
                                    <span className="text-text-muted">
                                      {formatTimestamp(rev.createdAt)}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </Panel>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
