import { useEffect, useMemo, useState } from 'react';
import {
  MISSION_CATEGORY_LABELS,
  MISSION_DIFFICULTY_LABELS,
  type MissionCatalogueItem,
  type MissionCategory,
  type MissionDetail,
  type MissionDifficulty,
  type MissionInstanceDetail,
  type MissionPerspective,
  type ObjectiveProgressView,
} from '@shared/contracts/mission';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { KeyValueRow } from '@/components/ui/StatusText';
import type { NavDestination } from '@/components/layout/Sidebar';

type MissionsTab = 'catalogue' | 'active' | 'history' | 'recovery';

export interface MissionsViewProps {
  readonly state: DesktopState;
  readonly onNavigate: (destination: NavDestination) => void;
  readonly embedded?: boolean;
  readonly focusedMissionId?: string | null;
  readonly focusNonce?: number;
}

function availabilityTone(av: MissionCatalogueItem['availability']): string {
  switch (av) {
    case 'available':
    case 'completed':
      return 'text-status-ready';
    case 'in-progress':
      return 'text-accent';
    case 'prerequisites-incomplete':
    case 'provider-unavailable':
    case 'unsupported-environment':
      return 'text-status-scheduled';
    case 'failed':
      return 'text-status-unavailable';
    default:
      return 'text-text-muted';
  }
}

function stateTone(s: string): string {
  if (s === 'completed' || s === 'verified' || s === 'running') return 'text-status-ready';
  if (s === 'recovery-required' || s === 'failed' || s === 'rejected' || s === 'invalid-evidence') {
    return 'text-status-unavailable';
  }
  if (s === 'paused' || s === 'ready' || s === 'inconclusive' || s === 'unavailable') {
    return 'text-status-scheduled';
  }
  return 'text-text-secondary';
}

export function MissionsView({
  state,
  onNavigate,
  embedded = false,
  focusedMissionId = null,
  focusNonce = 0,
}: MissionsViewProps) {
  const [tab, setTab] = useState<MissionsTab>('catalogue');
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<MissionCategory | ''>('');
  const [difficultyFilter, setDifficultyFilter] = useState<MissionDifficulty | ''>('');
  const [perspectiveFilter, setPerspectiveFilter] = useState<MissionPerspective | ''>('');
  const [selectedDetail, setSelectedDetail] = useState<MissionDetail | null>(null);
  const [selectedLabId, setSelectedLabId] = useState('');
  const [confirmResetId, setConfirmResetId] = useState<string | null>(null);

  const recoveryInstances = useMemo(
    () => state.missionHistory.filter((h) => h.state === 'recovery-required'),
    [state.missionHistory],
  );

  const filteredCatalogue = useMemo(() => {
    const q = search.trim().toLowerCase();
    return state.missionCatalogue.filter((item) => {
      if (categoryFilter && item.category !== categoryFilter) return false;
      if (difficultyFilter && item.difficulty !== difficultyFilter) return false;
      if (perspectiveFilter && item.perspective !== perspectiveFilter) return false;
      if (q) {
        const hay = `${item.title} ${item.shortDescription} ${item.id} ${item.category} ${item.organisationName ?? ''} ${item.campaignId ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [state.missionCatalogue, search, categoryFilter, difficultyFilter, perspectiveFilter]);

  useEffect(() => {
    if (!focusedMissionId || !state.bridge.available) return;
    let active = true;
    void state.getMissionDetails(focusedMissionId).then((detail) => {
      if (active && detail) {
        setSelectedDetail(detail);
        setSelectedLabId('');
        setTab('catalogue');
      }
    });
    return () => {
      active = false;
    };
  }, [focusedMissionId, focusNonce, state.bridge.available, state.getMissionDetails]);

  const handleInspectMission = async (missionId: string) => {
    const detail = await state.getMissionDetails(missionId);
    if (detail) {
      setSelectedDetail(detail);
      setSelectedLabId('');
    }
  };

  const handleStartMission = async (missionId: string, existingLabId?: string) => {
    const started = await state.startMission(missionId, existingLabId || undefined);
    if (started) {
      setSelectedDetail(null);
      setTab('active');
    }
  };

  const handleOpenInstance = async (instanceId: string) => {
    const inst = await state.loadMissionInstance(instanceId);
    if (inst) {
      setTab('active');
    }
  };

  const handleConfirmReset = async (instanceId: string) => {
    const next = await state.resetMission(instanceId);
    setConfirmResetId(null);
    if (next) {
      setTab('active');
    }
  };

  return (
    <div className="space-y-6">
      {!embedded && (
        <header className="space-y-2 border-b border-border-subtle pb-5">
          <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
            <span>Phase 9 — Mission Catalogue</span>
            <span aria-hidden="true">·</span>
            <span>Deterministic main-process validation</span>
            {recoveryInstances.length > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-status-unavailable font-medium">
                  {recoveryInstances.length} recovery item(s)
                </span>
              </>
            )}
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
            Missions &amp; Academy
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
            Structured, data-only cybersecurity missions with objective dependencies, bounded
            challenge interactions, SHA-256 evidence provenance, and transparent scoring.
          </p>
        </header>
      )}

      {!embedded && state.actionFeedback && (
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
          title="Mission Engine unavailable — browser preview"
          description={state.bridge.reason}
          detail="Mission persistence, validation, evidence provenance, and scoring run strictly in the Electron main process against SQLite. Launch the desktop app to run missions."
        />
      ) : (
        <>
          <nav
            aria-label="Missions workspace views"
            className="flex flex-wrap items-center gap-1 border-b border-border-subtle pb-3"
          >
            {(
              [
                { id: 'catalogue', label: `Catalogue (${state.missionCatalogue.length})` },
                {
                  id: 'active',
                  label: state.activeMission
                    ? `Active: ${state.activeMission.completedObjectives}/${state.activeMission.totalObjectives}`
                    : 'Active Mission',
                },
                { id: 'history', label: `History & Results (${state.missionHistory.length})` },
                {
                  id: 'recovery',
                  label: `Recovery (${recoveryInstances.length})`,
                },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  tab === item.id
                    ? 'bg-surface-elevated text-text-primary border border-border-subtle'
                    : 'text-text-secondary hover:text-text-primary'
                }`}
              >
                {item.label}
              </button>
            ))}
            <div className="ml-auto flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  void state.refreshMissionCatalogue();
                  void state.refreshMissionHistory();
                }}
              >
                Refresh
              </Button>
            </div>
          </nav>

          {tab === 'catalogue' && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center gap-3">
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter missions by title, ID, or category..."
                  aria-label="Search missions"
                  className="min-w-[240px] flex-1 rounded-md border border-border-subtle bg-surface px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
                />
                <select
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value as MissionCategory | '')}
                  aria-label="Filter by category"
                  className="rounded-md border border-border-subtle bg-surface px-3 py-2 text-xs text-text-primary focus:border-accent focus:outline-none"
                >
                  <option value="">All categories</option>
                  {Object.entries(MISSION_CATEGORY_LABELS).map(([k, label]) => (
                    <option key={k} value={k}>
                      {label}
                    </option>
                  ))}
                </select>
                <select
                  value={difficultyFilter}
                  onChange={(e) => setDifficultyFilter(e.target.value as MissionDifficulty | '')}
                  aria-label="Filter by difficulty"
                  className="rounded-md border border-border-subtle bg-surface px-3 py-2 text-xs text-text-primary focus:border-accent focus:outline-none"
                >
                  <option value="">All difficulties</option>
                  <option value="introductory">Beginner</option>
                  <option value="intermediate">Intermediate</option>
                  <option value="advanced">Advanced</option>
                  <option value="expert">Expert</option>
                </select>
                <select
                  value={perspectiveFilter}
                  onChange={(e) => setPerspectiveFilter(e.target.value as MissionPerspective | '')}
                  aria-label="Filter by perspective"
                  className="rounded-md border border-border-subtle bg-surface px-3 py-2 text-xs text-text-primary focus:border-accent focus:outline-none"
                >
                  <option value="">All perspectives</option>
                  <option value="adversary">Adversary</option>
                  <option value="defender">Defender</option>
                  <option value="purple">Purple Team</option>
                  <option value="architect">Architect</option>
                </select>
              </div>

              {selectedDetail && (
                <Panel
                  title={`Briefing: ${selectedDetail.title}`}
                  description={`${MISSION_CATEGORY_LABELS[selectedDetail.category]} · ${MISSION_DIFFICULTY_LABELS[selectedDetail.difficulty]} · v${selectedDetail.version} · ${selectedDetail.environmentMode === 'fixture-only' ? 'Controlled fixture (no Docker required)' : 'Live Docker lab (approval-gated)'}`}
                  actions={
                    <Button variant="ghost" size="sm" onClick={() => setSelectedDetail(null)}>
                      Close briefing
                    </Button>
                  }
                >
                  <div className="space-y-4 text-xs">
                    <p className="text-text-secondary leading-relaxed">
                      {selectedDetail.scenarioNarrative}
                    </p>

                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                      <div className="space-y-3">
                        <div>
                          <h3 className="font-medium text-text-primary mb-2">Learning objectives</h3>
                          <ul className="list-disc pl-4 space-y-1 text-text-secondary">
                            {selectedDetail.learningObjectives.map((lo) => (
                              <li key={lo}>{lo}</li>
                            ))}
                          </ul>
                        </div>
                        {selectedDetail.intelligencePackage && (
                          <div className="rounded-md border border-border-subtle bg-canvas p-3 space-y-1.5">
                            <div className="font-medium text-text-primary">
                              Intelligence Package · {selectedDetail.intelligencePackage.briefRef}
                            </div>
                            <div className="text-text-secondary">
                              {selectedDetail.intelligencePackage.organisation} ·{' '}
                              {selectedDetail.intelligencePackage.department}
                            </div>
                            <div className="text-text-muted">
                              Target systems:{' '}
                              {selectedDetail.intelligencePackage.targetSystems.join(', ')}
                            </div>
                            <div className="text-text-muted">
                              Segments:{' '}
                              {selectedDetail.intelligencePackage.networkSegments.join(', ')}
                            </div>
                            <div className="text-text-muted">
                              Constraints:{' '}
                              {selectedDetail.intelligencePackage.operationalConstraints.join(' · ')}
                            </div>
                          </div>
                        )}
                      </div>
                      <dl>
                        <KeyValueRow
                          label="Environment mode"
                          value={
                            selectedDetail.environmentMode === 'fixture-only'
                              ? 'Controlled training fixture'
                              : 'Managed Docker lab'
                          }
                        />
                        <KeyValueRow
                          label="Origin & Perspective"
                          value={`${selectedDetail.source} · ${selectedDetail.perspective ?? 'general'}`}
                          mono
                        />
                        {selectedDetail.organisationName && (
                          <KeyValueRow label="Organisation" value={selectedDetail.organisationName} />
                        )}
                        {selectedDetail.campaignId && (
                          <KeyValueRow
                            label="Campaign stage"
                            value={`${selectedDetail.campaignId} · Stage ${selectedDetail.campaignStage ?? 1}`}
                            mono
                          />
                        )}
                        <KeyValueRow
                          label="Availability"
                          value={selectedDetail.availability}
                          mono
                          tone={
                            selectedDetail.availability === 'available' ||
                            selectedDetail.availability === 'completed'
                              ? 'ready'
                              : 'warn'
                          }
                        />
                        <KeyValueRow
                          label="Scoring"
                          value={`${selectedDetail.scoringRules.maxScore} max · ${selectedDetail.scoringRules.passingScore} to pass · +${selectedDetail.scoringRules.evidenceQualityBonus} evidence bonus`}
                          mono
                        />
                        <KeyValueRow
                          label="Content SHA-256"
                          value={`${selectedDetail.contentSha256.slice(0, 16)}...`}
                          mono
                        />
                        <KeyValueRow
                          label="Reset policy"
                          value={selectedDetail.resetPolicy}
                          mono
                        />
                      </dl>
                    </div>

                    {selectedDetail.environmentMode === 'docker-lab' && (
                      <div className="rounded-md border border-border-subtle bg-surface-elevated p-3 space-y-2">
                        <p className="text-text-secondary">
                          <span className="font-medium text-text-primary">No auto-provisioning:</span>{' '}
                          Starting prepares a draft lab config via Lab Manager or attaches an
                          existing isolated lab. Images are never auto-pulled.
                        </p>
                        {state.managedLabs.length > 0 && (
                          <div className="flex flex-wrap items-center gap-2">
                            <label htmlFor="attach-lab-select" className="text-text-muted">
                              Attach existing lab (optional):
                            </label>
                            <select
                              id="attach-lab-select"
                              value={selectedLabId}
                              onChange={(e) => setSelectedLabId(e.target.value)}
                              className="rounded-md border border-border-subtle bg-surface px-2 py-1 text-xs text-text-primary"
                            >
                              <option value="">Prepare new draft lab</option>
                              {state.managedLabs
                                .filter((l) => l.lifecycleState !== 'destroyed')
                                .map((l) => (
                                  <option key={l.id} value={l.id}>
                                    {l.name} ({l.lifecycleState})
                                  </option>
                                ))}
                            </select>
                          </div>
                        )}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border-subtle pt-3">
                      <span className="text-text-muted">{selectedDetail.availabilityReason}</span>
                      <div className="flex items-center gap-2">
                        {selectedDetail.environmentMode === 'docker-lab' && (
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => onNavigate('lab-manager')}
                          >
                            Open Lab Manager
                          </Button>
                        )}
                        {selectedDetail.activeInstanceId ? (
                          <Button
                            size="sm"
                            onClick={() => void handleOpenInstance(selectedDetail.activeInstanceId!)}
                          >
                            Resume active attempt
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            disabled={
                              state.busyAction !== null ||
                              selectedDetail.availability === 'prerequisites-incomplete' ||
                              (selectedDetail.availability === 'provider-unavailable' &&
                                !selectedLabId) ||
                              selectedDetail.availability === 'unsupported-environment' ||
                              selectedDetail.availability === 'retired'
                            }
                            onClick={() =>
                              void handleStartMission(selectedDetail.id, selectedLabId || undefined)
                            }
                          >
                            {state.busyAction === `mission:start:${selectedDetail.id}`
                              ? 'Starting...'
                              : selectedDetail.completedCount > 0
                                ? 'Start new attempt'
                                : 'Start mission'}
                          </Button>
                        )}
                      </div>
                    </div>
                  </div>
                </Panel>
              )}

              <Panel
                title="Mission Catalogue"
                description="Validated data-only starter missions stored with SHA-256 content hashes. Prerequisites and Docker provider status are enforced in the main process."
                padded={false}
              >
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                        <th className="px-5 py-3">Mission</th>
                        <th className="px-5 py-3">Mode</th>
                        <th className="px-5 py-3">Difficulty</th>
                        <th className="px-5 py-3">Availability</th>
                        <th className="px-5 py-3">Progress</th>
                        <th className="px-5 py-3 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border-subtle text-xs">
                      {filteredCatalogue.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="px-5 py-6 text-center text-text-muted">
                            No missions match the selected filters.
                          </td>
                        </tr>
                      ) : (
                        filteredCatalogue.map((m) => (
                          <tr
                            key={m.id}
                            className="hover:bg-surface-elevated/60 transition-colors"
                          >
                            <td className="px-5 py-3 max-w-sm">
                              <div className="font-medium text-text-primary">{m.title}</div>
                              <div className="text-text-muted mt-0.5 leading-relaxed">
                                {MISSION_CATEGORY_LABELS[m.category]}
                                {m.perspective ? ` · ${m.perspective}` : ''}
                                {m.organisationName ? ` · ${m.organisationName}` : ''} ·{' '}
                                {m.estimatedMinutes} min · {m.objectiveCount} objectives ·{' '}
                                {m.maxScore} pts
                              </div>
                            </td>
                            <td className="px-5 py-3 whitespace-nowrap font-mono text-text-secondary">
                              {m.environmentMode}
                            </td>
                            <td className="px-5 py-3 whitespace-nowrap text-text-secondary">
                              {MISSION_DIFFICULTY_LABELS[m.difficulty]}
                            </td>
                            <td className="px-5 py-3 whitespace-nowrap">
                              <div className={`font-medium ${availabilityTone(m.availability)}`}>
                                {m.availability}
                              </div>
                              <div className="text-text-muted max-w-[240px] truncate" title={m.availabilityReason}>
                                {m.availabilityReason}
                              </div>
                            </td>
                            <td className="px-5 py-3 whitespace-nowrap font-mono tabular-nums text-text-secondary">
                              {m.bestScore !== null
                                ? `Best ${m.bestScore}/${m.maxScore} (${m.completedCount}x)`
                                : 'Not completed'}
                            </td>
                            <td className="px-5 py-3 text-right whitespace-nowrap space-x-2">
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => void handleInspectMission(m.id)}
                              >
                                Briefing
                              </Button>
                              {m.activeInstanceId ? (
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  onClick={() => void handleOpenInstance(m.activeInstanceId!)}
                                >
                                  Resume
                                </Button>
                              ) : (
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  disabled={
                                    m.availability === 'prerequisites-incomplete' ||
                                    m.availability === 'provider-unavailable' ||
                                    m.availability === 'unsupported-environment' ||
                                    m.availability === 'retired'
                                  }
                                  onClick={() => void handleStartMission(m.id)}
                                >
                                  Start
                                </Button>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </Panel>
            </div>
          )}

          {tab === 'active' && (
            <ActiveMissionPanel
              instance={state.activeMission}
              busyAction={state.busyAction}
              confirmResetId={confirmResetId}
              onRequestReset={(id) => setConfirmResetId(id)}
              onCancelReset={() => setConfirmResetId(null)}
              onConfirmReset={(id) => void handleConfirmReset(id)}
              onSubmit={async (objId, submission) => {
                if (!state.activeMission) return;
                await state.submitMissionChallenge(state.activeMission.id, objId, submission);
              }}
              onRevealHint={async (hintId) => {
                if (!state.activeMission) return;
                await state.revealMissionHint(state.activeMission.id, hintId);
              }}
              onSkipObjective={async (objId) => {
                if (!state.activeMission) return;
                await state.skipMissionObjective(state.activeMission.id, objId);
              }}
              onPause={async () => {
                if (!state.activeMission) return;
                await state.pauseMission(state.activeMission.id);
              }}
              onResume={async () => {
                if (!state.activeMission) return;
                await state.resumeMission(state.activeMission.id);
              }}
              onCancel={async () => {
                if (!state.activeMission) return;
                await state.cancelMission(state.activeMission.id);
              }}
              onOpenLabManager={() => onNavigate('lab-manager')}
              onBrowseCatalogue={() => setTab('catalogue')}
            />
          )}

          {tab === 'history' && (
            <Panel
              title="Mission Attempt History"
              description="Every attempt is preserved in local SQLite. Resetting a mission never deletes or overwrites completed history."
              padded={false}
            >
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                      <th className="px-5 py-3">Mission</th>
                      <th className="px-5 py-3">State</th>
                      <th className="px-5 py-3">Objectives</th>
                      <th className="px-5 py-3">Score</th>
                      <th className="px-5 py-3">Hints</th>
                      <th className="px-5 py-3">Started</th>
                      <th className="px-5 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle text-xs">
                    {state.missionHistory.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="px-5 py-6 text-center text-text-muted">
                          No mission attempts recorded yet. Start a mission from the Catalogue.
                        </td>
                      </tr>
                    ) : (
                      state.missionHistory.map((h) => (
                        <tr key={h.id} className="hover:bg-surface-elevated/60">
                          <td className="px-5 py-3">
                            <div className="font-medium text-text-primary">{h.missionTitle}</div>
                            <div className="font-mono text-text-muted">{h.id}</div>
                          </td>
                          <td className={`px-5 py-3 font-mono whitespace-nowrap ${stateTone(h.state)}`}>
                            {h.state}
                          </td>
                          <td className="px-5 py-3 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                            {h.completedObjectives}/{h.totalObjectives}
                          </td>
                          <td className="px-5 py-3 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                            {h.score
                              ? `${h.score.finalScore}/${h.score.pointsAvailable}${h.score.passed ? ' (pass)' : ''}`
                              : '—'}
                          </td>
                          <td className="px-5 py-3 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                            {h.hintsUsed}
                          </td>
                          <td className="px-5 py-3 text-text-muted whitespace-nowrap">
                            {formatTimestamp(h.startedAt)}
                          </td>
                          <td className="px-5 py-3 text-right whitespace-nowrap">
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => void handleOpenInstance(h.id)}
                            >
                              Inspect
                            </Button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}

          {tab === 'recovery' && (
            <Panel
              title="Mission Recovery Queue"
              description="Interrupted attempts or docker-lab missions whose linked lab is missing, destroyed, or errored are surfaced here rather than silently dropped."
            >
              {recoveryInstances.length === 0 ? (
                <p className="text-xs text-text-muted">
                  No mission instances currently require recovery.
                </p>
              ) : (
                <div className="space-y-3">
                  {recoveryInstances.map((rec) => (
                    <div
                      key={rec.id}
                      className="rounded-md border border-red-900/40 bg-surface-elevated p-4 text-xs space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-medium text-text-primary">{rec.missionTitle}</span>
                        <span className="font-mono text-status-unavailable">{rec.state}</span>
                      </div>
                      <p className="text-text-secondary">
                        {rec.recoveryDetail ?? 'Requires manual inspection or safe reset.'}
                      </p>
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => void handleOpenInstance(rec.id)}
                        >
                          Inspect attempt
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => void handleConfirmReset(rec.id)}
                        >
                          Reset safely (preserve history)
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          )}
        </>
      )}
    </div>
  );
}

interface ActiveMissionPanelProps {
  readonly instance: MissionInstanceDetail | null;
  readonly busyAction: string | null;
  readonly confirmResetId: string | null;
  onRequestReset(id: string): void;
  onCancelReset(): void;
  onConfirmReset(id: string): void;
  onSubmit(
    objectiveId: string,
    submission: Parameters<DesktopState['submitMissionChallenge']>[2],
  ): Promise<void>;
  onRevealHint(hintId: string): Promise<void>;
  onSkipObjective(objectiveId: string): Promise<void>;
  onPause(): Promise<void>;
  onResume(): Promise<void>;
  onCancel(): Promise<void>;
  onOpenLabManager(): void;
  onBrowseCatalogue(): void;
}

function ActiveMissionPanel(props: ActiveMissionPanelProps) {
  const { instance } = props;
  if (!instance) {
    return (
      <Panel
        title="No active mission selected"
        description="Start a mission from the Catalogue or open a previous attempt from History & Results."
      >
        <Button size="sm" onClick={props.onBrowseCatalogue}>
          Browse catalogue
        </Button>
      </Panel>
    );
  }

  const isTerminal =
    instance.state === 'completed' ||
    instance.state === 'failed' ||
    instance.state === 'cancelled';

  return (
    <div className="space-y-6">
      <Panel
        title={instance.missionTitle}
        description={`Instance ${instance.id} · ${instance.environmentMode === 'fixture-only' ? 'Controlled training fixture' : 'Managed Docker lab'} · Owner: ${instance.owner}`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {instance.state === 'running' && (
              <Button
                variant="secondary"
                size="sm"
                disabled={props.busyAction !== null}
                onClick={() => void props.onPause()}
              >
                Pause
              </Button>
            )}
            {instance.state === 'paused' && (
              <Button
                variant="secondary"
                size="sm"
                disabled={props.busyAction !== null}
                onClick={() => void props.onResume()}
              >
                Resume
              </Button>
            )}
            {!isTerminal && (
              <Button
                variant="ghost"
                size="sm"
                disabled={props.busyAction !== null}
                onClick={() => void props.onCancel()}
              >
                Cancel
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              disabled={props.busyAction !== null}
              onClick={() => props.onRequestReset(instance.id)}
            >
              Reset
            </Button>
          </div>
        }
      >
        <div className="space-y-4 text-xs">
          {props.confirmResetId === instance.id && (
            <div className="rounded-md border border-amber-900/50 bg-surface-elevated p-3 flex flex-wrap items-center justify-between gap-3">
              <span className="text-text-secondary">
                Confirm safe reset? Completed/historical records are preserved; linked labs are
                ownership-checked and never forcibly deleted.
              </span>
              <div className="flex items-center gap-2">
                <Button variant="ghost" size="sm" onClick={props.onCancelReset}>
                  Cancel
                </Button>
                <Button size="sm" onClick={() => props.onConfirmReset(instance.id)}>
                  Confirm reset
                </Button>
              </div>
            </div>
          )}

          {instance.recoveryDetail && (
            <div className="rounded-md border border-red-900/50 bg-surface-elevated p-3 text-status-unavailable">
              Recovery required: {instance.recoveryDetail}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <dl>
              <KeyValueRow label="Mission state" value={instance.state} mono />
              <KeyValueRow
                label="Objectives completed"
                value={`${instance.completedObjectives}/${instance.totalObjectives}`}
                mono
              />
              <KeyValueRow
                label="Hints revealed"
                value={String(instance.hintsUsed)}
                mono
              />
              <KeyValueRow
                label="Started"
                value={formatTimestamp(instance.startedAt)}
              />
            </dl>
            <dl>
              {instance.score ? (
                <>
                  <KeyValueRow
                    label="Score"
                    value={`${instance.score.finalScore}/${instance.score.pointsAvailable} (${instance.score.passed ? 'passing' : 'below passing'})`}
                    mono
                    tone={instance.score.passed ? 'ready' : 'warn'}
                  />
                  <KeyValueRow
                    label="Breakdown"
                    value={`+${instance.score.pointsEarned} earned · +${instance.score.evidenceBonus} evidence · −${instance.score.hintDeductions} hints`}
                    mono
                  />
                </>
              ) : (
                <KeyValueRow label="Score" value="Pending first validation" tone="muted" />
              )}
              {instance.labStatusSummary ? (
                <KeyValueRow
                  label="Associated lab"
                  value={`${instance.labStatusSummary.lifecycleState} · ${instance.labStatusSummary.subnetCidr ?? 'no subnet'}`}
                  mono
                />
              ) : (
                <KeyValueRow
                  label="Environment"
                  value="Controlled fixture (no container)"
                  tone="muted"
                />
              )}
            </dl>
          </div>

          {instance.environmentMode === 'docker-lab' && instance.labStatusSummary && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border-subtle bg-surface-elevated px-3 py-2">
              <span className="text-text-secondary">
                Manage provisioning and startup for lab{' '}
                <span className="font-mono text-text-primary">
                  {instance.labStatusSummary.labId}
                </span>{' '}
                through the approval-gated Lab Manager workflow.
              </span>
              <Button variant="secondary" size="sm" onClick={props.onOpenLabManager}>
                Open Lab Manager
              </Button>
            </div>
          )}
        </div>
      </Panel>

      <div className="space-y-4">
        {instance.objectives.map((obj) => (
          <ObjectiveCard
            key={obj.objectiveId}
            objective={obj}
            disabled={
              props.busyAction !== null ||
              isTerminal ||
              instance.state === 'paused' ||
              obj.state === 'locked' ||
              obj.state === 'completed' ||
              obj.state === 'failed' ||
              obj.state === 'skipped'
            }
            onSubmit={(sub) => props.onSubmit(obj.objectiveId, sub)}
            onRevealHint={props.onRevealHint}
            onSkip={() => props.onSkipObjective(obj.objectiveId)}
          />
        ))}
      </div>

      <Panel
        title={`Evidence Provenance (${instance.evidence.length})`}
        description="Bounded SHA-256-hashed local SQLite records. Honestly noted: local storage is not tamper-proof against a local host administrator."
        padded={false}
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                <th className="px-5 py-2.5">Type</th>
                <th className="px-5 py-2.5">Trust Class</th>
                <th className="px-5 py-2.5">Verdict</th>
                <th className="px-5 py-2.5">SHA-256</th>
                <th className="px-5 py-2.5">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle text-xs">
              {instance.evidence.map((ev) => (
                <tr key={ev.id}>
                  <td className="px-5 py-2.5 font-mono text-text-secondary whitespace-nowrap">
                    {ev.evidenceType}
                  </td>
                  <td className="px-5 py-2.5 font-mono text-text-muted whitespace-nowrap">
                    {ev.trustClass}
                  </td>
                  <td className={`px-5 py-2.5 font-mono whitespace-nowrap ${stateTone(ev.validationStatus)}`}>
                    {ev.validationStatus}
                  </td>
                  <td className="px-5 py-2.5 font-mono text-text-muted whitespace-nowrap">
                    {ev.contentHash.slice(0, 12)}...
                  </td>
                  <td className="px-5 py-2.5 text-text-secondary">{ev.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

interface ObjectiveCardProps {
  readonly objective: ObjectiveProgressView;
  readonly disabled: boolean;
  onSubmit(submission: Parameters<DesktopState['submitMissionChallenge']>[2]): Promise<void>;
  onRevealHint(hintId: string): Promise<void>;
  onSkip(): Promise<void>;
}

function ObjectiveCard({
  objective,
  disabled,
  onSubmit,
  onRevealHint,
  onSkip,
}: ObjectiveCardProps) {
  const [selectedSingle, setSelectedSingle] = useState('');
  const [selectedMulti, setSelectedMulti] = useState<string[]>([]);
  const [fieldValues, setFieldValues] = useState<Record<string, string>>({});
  const [textAnswer, setTextAnswer] = useState('');
  const [referenceId, setReferenceId] = useState('');

  const { interaction } = objective;

  const toggleMulti = (id: string) => {
    setSelectedMulti((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const handleSubmit = async () => {
    if (
      interaction.interactionType === 'single-choice' ||
      interaction.interactionType === 'config-inspection'
    ) {
      if (!selectedSingle) return;
      await onSubmit({
        interactionType: interaction.interactionType,
        selectedOptionId: selectedSingle,
      });
    } else if (interaction.interactionType === 'topology-inspection') {
      if (interaction.options && !selectedSingle) return;
      await onSubmit({
        interactionType: 'topology-inspection',
        selectedOptionId: selectedSingle || undefined,
      });
    } else if (interaction.interactionType === 'multi-choice') {
      if (selectedMulti.length === 0) return;
      await onSubmit({
        interactionType: 'multi-choice',
        selectedOptionIds: selectedMulti,
      });
    } else if (interaction.interactionType === 'structured-fields') {
      const values: Record<string, string | number> = {};
      for (const f of interaction.fields ?? []) {
        const raw = fieldValues[f.key] ?? '';
        values[f.key] = f.inputKind === 'number' ? Number(raw) : raw;
      }
      await onSubmit({ interactionType: 'structured-fields', values });
    } else if (interaction.interactionType === 'text-answer') {
      if (!textAnswer.trim()) return;
      await onSubmit({ interactionType: 'text-answer', answer: textAnswer.trim() });
    } else if (interaction.interactionType === 'lab-state-check') {
      await onSubmit({ interactionType: 'lab-state-check' });
    } else if (interaction.interactionType === 'target-metadata-inspection') {
      await onSubmit({ interactionType: 'target-metadata-inspection' });
    } else if (interaction.interactionType === 'tool-operation-check') {
      await onSubmit({ interactionType: 'tool-operation-check' });
    } else if (interaction.interactionType === 'defensive-triage-check') {
      await onSubmit({ interactionType: 'defensive-triage-check' });
    } else if (interaction.interactionType === 'forensic-case-check') {
      await onSubmit({
        interactionType: 'forensic-case-check',
        caseId: referenceId.trim() || undefined,
      });
    } else if (interaction.interactionType === 'environment-topology-check') {
      await onSubmit({
        interactionType: 'environment-topology-check',
        environmentId: referenceId.trim() || undefined,
      });
    }
  };

  return (
    <Panel
      title={`${objective.order}. ${objective.title}`}
      description={`${objective.kind} · ${objective.points} pts · state: ${objective.state}${objective.attempts > 0 ? ` · attempts: ${objective.attempts}` : ''}`}
      actions={
        objective.allowSkip && !disabled ? (
          <Button variant="ghost" size="sm" onClick={() => void onSkip()}>
            Skip optional
          </Button>
        ) : undefined
      }
    >
      <div className="space-y-4 text-xs">
        <p className="text-text-secondary leading-relaxed">{objective.description}</p>

        {objective.state === 'locked' && (
          <div className="rounded-md border border-border-subtle bg-surface-elevated px-3 py-2 text-text-muted">
            Locked until prerequisite objective(s) complete: {objective.dependsOn.join(', ')}.
          </div>
        )}

        {interaction.fixture && (
          <div className="rounded-md border border-border-subtle bg-canvas p-3 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <span className="font-medium text-text-primary">{interaction.fixture.label}</span>
              <span className="text-status-warn">{interaction.fixture.disclaimer}</span>
            </div>
            <pre className="overflow-x-auto font-mono text-[11px] leading-relaxed text-text-secondary whitespace-pre">
              {interaction.fixture.content}
            </pre>
          </div>
        )}

        <div className="font-medium text-text-primary">{interaction.prompt}</div>

        {(interaction.interactionType === 'single-choice' ||
          interaction.interactionType === 'config-inspection' ||
          interaction.interactionType === 'topology-inspection') &&
          interaction.options && (
            <div className="space-y-2">
              {interaction.options.map((opt) => (
                <label
                  key={opt.id}
                  className="flex items-start gap-2.5 rounded-md border border-border-subtle bg-surface-elevated/50 px-3 py-2 cursor-pointer"
                >
                  <input
                    type="radio"
                    name={`obj-${objective.objectiveId}`}
                    value={opt.id}
                    checked={selectedSingle === opt.id}
                    disabled={disabled}
                    onChange={() => setSelectedSingle(opt.id)}
                    className="mt-0.5"
                  />
                  <span className="text-text-secondary">{opt.label}</span>
                </label>
              ))}
            </div>
          )}

        {interaction.interactionType === 'multi-choice' && interaction.options && (
          <div className="space-y-2">
            {interaction.options.map((opt) => (
              <label
                key={opt.id}
                className="flex items-start gap-2.5 rounded-md border border-border-subtle bg-surface-elevated/50 px-3 py-2 cursor-pointer"
              >
                <input
                  type="checkbox"
                  checked={selectedMulti.includes(opt.id)}
                  disabled={disabled}
                  onChange={() => toggleMulti(opt.id)}
                  className="mt-0.5"
                />
                <span className="text-text-secondary">{opt.label}</span>
              </label>
            ))}
          </div>
        )}

        {interaction.interactionType === 'structured-fields' && interaction.fields && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {interaction.fields.map((f) => (
              <label key={f.key} className="space-y-1 block">
                <span className="text-text-muted">{f.label}</span>
                <input
                  type={f.inputKind === 'number' ? 'number' : 'text'}
                  value={fieldValues[f.key] ?? ''}
                  disabled={disabled}
                  maxLength={f.maxLength ?? 128}
                  placeholder={f.placeholder}
                  onChange={(e) =>
                    setFieldValues((prev) => ({ ...prev, [f.key]: e.target.value }))
                  }
                  className="w-full rounded-md border border-border-subtle bg-surface px-3 py-1.5 text-xs text-text-primary focus:border-accent focus:outline-none"
                />
              </label>
            ))}
          </div>
        )}

        {interaction.interactionType === 'text-answer' && (
          <textarea
            value={textAnswer}
            disabled={disabled}
            maxLength={interaction.maxTextLength ?? 512}
            rows={3}
            onChange={(e) => setTextAnswer(e.target.value)}
            placeholder="Enter your bounded technical response..."
            className="w-full rounded-md border border-border-subtle bg-surface px-3 py-2 text-xs text-text-primary focus:border-accent focus:outline-none"
          />
        )}

        {(interaction.interactionType === 'forensic-case-check' ||
          interaction.interactionType === 'environment-topology-check') && (
          <label className="space-y-1 block max-w-md">
            <span className="text-text-muted">
              {interaction.interactionType === 'forensic-case-check'
                ? 'Forensic Case ID (optional — defaults to active case in Digital Forensics)'
                : 'Environment ID (optional — defaults to latest multi-host environment)'}
            </span>
            <input
              type="text"
              value={referenceId}
              disabled={disabled}
              maxLength={128}
              onChange={(e) => setReferenceId(e.target.value)}
              placeholder={
                interaction.interactionType === 'forensic-case-check'
                  ? 'Leave blank to check active case or paste case UUID'
                  : 'Leave blank to check active environment or paste environment UUID'
              }
              className="w-full rounded-md border border-border-subtle bg-surface px-3 py-1.5 font-mono text-xs text-text-primary focus:border-accent focus:outline-none"
            />
          </label>
        )}

        {objective.lastValidation && (
          <div className="rounded-md border border-border-subtle bg-surface-elevated px-3 py-2">
            <span className={`font-mono font-medium ${stateTone(objective.lastValidation.verdict)}`}>
              {objective.lastValidation.verdict}
            </span>{' '}
            <span className="text-text-secondary">{objective.lastValidation.reason}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            {objective.hints.map((h) =>
              h.revealed ? (
                <div
                  key={h.id}
                  className="rounded-md border border-border-subtle bg-surface-elevated px-3 py-2 text-text-secondary max-w-xl"
                >
                  <span className="font-medium text-text-primary">
                    Hint L{h.level}: {h.title}
                  </span>{' '}
                  — {h.content}
                </div>
              ) : (
                <Button
                  key={h.id}
                  variant="ghost"
                  size="sm"
                  onClick={() => void onRevealHint(h.id)}
                >
                  Reveal hint L{h.level} (
                  {h.scorePenalty > 0 ? `−${h.scorePenalty} pts` : 'no penalty'})
                </Button>
              ),
            )}
          </div>

          {!disabled && (
            <Button size="sm" onClick={() => void handleSubmit()}>
              {interaction.interactionType === 'lab-state-check' ||
              interaction.interactionType === 'target-metadata-inspection'
                ? 'Validate Lab State'
                : interaction.interactionType === 'tool-operation-check'
                  ? 'Validate Operational Evidence'
                  : interaction.interactionType === 'defensive-triage-check'
                    ? 'Validate Defensive State'
                    : interaction.interactionType === 'forensic-case-check'
                      ? 'Validate Forensic Case'
                      : interaction.interactionType === 'environment-topology-check'
                        ? 'Validate Environment Topology'
                        : 'Submit for validation'}
            </Button>
          )}
        </div>
      </div>
    </Panel>
  );
}
