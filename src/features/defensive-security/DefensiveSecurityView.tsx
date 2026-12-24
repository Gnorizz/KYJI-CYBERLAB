import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { ManagedLabDetail } from '@shared/contracts/range';
import type { DesktopState } from '@/hooks/useDesktopState';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { SecurityOverviewTab } from './SecurityOverviewTab';
import { EventExplorerTab } from './EventExplorerTab';
import { AlertsTriageTab, DetectionRulesTab } from './DetectionAndAlertsTabs';
import { IncidentTimelineTab, InvestigationsTab } from './InvestigationAndTimelineTabs';
import { ResponseActionsTab } from './ResponseActionsTab';

type DefensiveTab =
  | 'overview'
  | 'events'
  | 'rules'
  | 'alerts'
  | 'investigations'
  | 'timeline'
  | 'response';

export interface DefensiveSecurityViewProps {
  readonly state: DesktopState;
}

export function DefensiveSecurityView({ state }: DefensiveSecurityViewProps) {
  const { bridge, managedLabs, actionFeedback, busyAction } = state;

  const [tab, setTab] = useState<DefensiveTab>('overview');
  const [selectedLabId, setSelectedLabId] = useState<string>('');
  const [labDetail, setLabDetail] = useState<ManagedLabDetail | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState<string>('');

  useEffect(() => {
    if (!bridge.available || !selectedLabId) {
      setLabDetail(null);
      setSelectedTargetId('');
      return;
    }
    let cancelled = false;
    void state.getManagedLabDetails(selectedLabId).then((detail) => {
      if (cancelled || !detail) return;
      setLabDetail(detail);
      setSelectedTargetId((prev) =>
        detail.targets.some((t) => t.id === prev) ? prev : (detail.targets[0]?.id ?? ''),
      );
    });
    return () => {
      cancelled = true;
    };
  }, [bridge.available, selectedLabId, state.getManagedLabDetails]);

  useEffect(() => {
    if (!bridge.available) return;
    void state.refreshDefensiveWorkspace(
      selectedLabId
        ? selectedTargetId
          ? { labId: selectedLabId, targetId: selectedTargetId }
          : { labId: selectedLabId }
        : undefined,
    );
  }, [bridge.available, selectedLabId, selectedTargetId, state.refreshDefensiveWorkspace]);

  const openAlertsCount = state.defensiveOverview?.openAlertsCount ?? 0;

  return (
    <div className="space-y-6">
      <header className="space-y-2 border-b border-border-subtle pb-5">
        <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
          <span>Phase 6 — Defensive Security</span>
          <span aria-hidden="true">·</span>
          <span>Local telemetry normalization, deterministic detection &amp; brokered response</span>
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
          Defensive Security
        </h1>
        <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
          Lab-scoped defensive telemetry collection, normalized event search with secret redaction,
          schema-validated detection rules, alert lifecycle triage, same-lab incident
          investigations, and approval-gated response actions. No host log collection and zero
          autonomous remediation.
        </p>
      </header>

      {actionFeedback && (
        <div
          role={actionFeedback.kind === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-xs ${
            actionFeedback.kind === 'error'
              ? 'border-red-900/50 bg-surface text-status-unavailable'
              : 'border-emerald-900/50 bg-surface text-status-ready'
          }`}
        >
          <span>{actionFeedback.message}</span>
          <Button variant="ghost" size="sm" onClick={state.clearFeedback}>
            Dismiss
          </Button>
        </div>
      )}

      {!bridge.available ? (
        <UnavailableState
          title="Defensive Security unavailable — browser preview"
          description={bridge.reason}
          detail="Telemetry normalization, SQLite persistence, deterministic detection evaluation, and approval-gated response require the Electron desktop runtime. No telemetry is simulated in browser preview."
        />
      ) : (
        <>
          {/* Scope Context */}
          <Panel
            title="Defensive Scope Context"
            description="Scope telemetry, detections, and investigations to all / controlled fixture data or an explicit managed Docker lab and target."
            actions={
              <Button
                variant="secondary"
                size="sm"
                disabled={busyAction !== null}
                onClick={() =>
                  void state.refreshDefensiveWorkspace(
                    selectedLabId
                      ? selectedTargetId
                        ? { labId: selectedLabId, targetId: selectedTargetId }
                        : { labId: selectedLabId }
                      : undefined,
                  )
                }
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Refresh telemetry</span>
              </Button>
            }
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
              <label className="space-y-1">
                <span className="text-text-secondary">Lab Scope</span>
                <select
                  value={selectedLabId}
                  onChange={(e) => setSelectedLabId(e.target.value)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                >
                  <option value="">All / Fixture &amp; Workspace Scope</option>
                  {managedLabs.map((l) => (
                    <option key={l.id} value={l.id}>
                      {l.name} ({l.lifecycleState})
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1">
                <span className="text-text-secondary">Target Container</span>
                <select
                  value={selectedTargetId}
                  disabled={!selectedLabId}
                  onChange={(e) => setSelectedTargetId(e.target.value)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary disabled:opacity-50"
                >
                  {!selectedLabId ? (
                    <option value="">Select a lab for container collection</option>
                  ) : !labDetail || labDetail.targets.length === 0 ? (
                    <option value="">No targets configured</option>
                  ) : (
                    labDetail.targets.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name} ({t.ipAddress ?? t.targetType})
                      </option>
                    ))
                  )}
                </select>
              </label>

              <div className="space-y-1 rounded-md border border-border-subtle bg-surface-elevated/40 px-3 py-2">
                <div className="text-text-muted">Active Trust &amp; Isolation Boundary</div>
                <div className="font-mono text-text-primary">
                  {selectedLabId
                    ? labDetail?.network?.subnetCidr ?? 'Isolated lab selected'
                    : 'Global / Controlled Fixtures'}
                </div>
                <div className="text-text-secondary">
                  {selectedLabId
                    ? `Mode: ${labDetail?.network?.isolationMode ?? 'unverified'} · Rev ${labDetail?.topologyRevision ?? '-'}`
                    : 'Windows Event Log: unsupported (host OS protected)'}
                </div>
              </div>
            </div>
          </Panel>

          {/* 7 Sub-Navigation Tabs */}
          <nav
            aria-label="Defensive security views"
            className="flex flex-wrap items-center gap-1 border-b border-border-subtle pb-3"
          >
            {(
              [
                { id: 'overview', label: 'Security Overview' },
                {
                  id: 'events',
                  label: `Event Explorer (${state.defensiveOverview?.totalEvents ?? 0})`,
                },
                {
                  id: 'rules',
                  label: `Detection Rules (${state.detectionRules.length})`,
                },
                {
                  id: 'alerts',
                  label: `Alerts (${openAlertsCount} open)`,
                },
                {
                  id: 'investigations',
                  label: `Investigations (${state.investigations.length})`,
                },
                {
                  id: 'timeline',
                  label: state.activeInvestigation
                    ? `Incident Timeline (${state.activeInvestigation.timeline.length})`
                    : 'Incident Timeline',
                },
                {
                  id: 'response',
                  label: `Response Actions (${state.responseActions.length})`,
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
            <SecurityOverviewTab
              state={state}
              selectedLabId={selectedLabId}
              selectedTargetId={selectedTargetId}
            />
          )}
          {tab === 'events' && (
            <EventExplorerTab state={state} selectedLabId={selectedLabId} />
          )}
          {tab === 'rules' && (
            <DetectionRulesTab state={state} selectedLabId={selectedLabId} />
          )}
          {tab === 'alerts' && (
            <AlertsTriageTab
              state={state}
              onOpenInvestigationTab={() => setTab('investigations')}
            />
          )}
          {tab === 'investigations' && (
            <InvestigationsTab
              state={state}
              selectedLabId={selectedLabId}
              onOpenTimelineTab={() => setTab('timeline')}
            />
          )}
          {tab === 'timeline' && <IncidentTimelineTab state={state} />}
          {tab === 'response' && (
            <ResponseActionsTab
              state={state}
              selectedLabId={selectedLabId}
              selectedTargetId={selectedTargetId}
            />
          )}
        </>
      )}
    </div>
  );
}
