import { Database, Download, Play, RefreshCw, ShieldAlert } from 'lucide-react';
import type { DefensiveSourceStatus, DefensiveSourceType } from '@shared/contracts/defensive';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';

export interface SecurityOverviewTabProps {
  readonly state: DesktopState;
  readonly selectedLabId: string;
  readonly selectedTargetId: string;
}

const SOURCE_AVAILABILITY_TONE: Record<DefensiveSourceStatus['availability'], string> = {
  available: 'text-status-ready',
  'lab-stopped': 'text-status-scheduled',
  'target-stopped': 'text-status-scheduled',
  'policy-blocked': 'text-status-unavailable',
  'isolation-unverified': 'text-status-unavailable',
  unavailable: 'text-status-unavailable',
  unsupported: 'text-status-unimplemented',
  unknown: 'text-text-secondary',
};

export function SecurityOverviewTab({
  state,
  selectedLabId,
  selectedTargetId,
}: SecurityOverviewTabProps) {
  const {
    defensiveOverview,
    defensiveSourceStatuses,
    fixturePacks,
    collectionRuns,
    busyAction,
  } = state;

  const canCollectFromTarget = Boolean(selectedLabId && selectedTargetId);

  const handleCollectTarget = async (sourceType: DefensiveSourceType) => {
    if (!selectedLabId || !selectedTargetId) return;
    await state.collectFromTarget({
      labId: selectedLabId,
      targetId: selectedTargetId,
      sourceType,
      maxLines: 100,
    });
  };

  return (
    <div className="space-y-6">
      {/* Honest Defensive KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-border-subtle bg-surface px-4 py-3.5">
          <div className="text-xs text-text-muted">Normalized Events</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-text-primary">
            {defensiveOverview?.totalEvents ?? 0}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-text-secondary">
            Real {defensiveOverview?.realLabEventsCount ?? 0} · KYJI{' '}
            {defensiveOverview?.kyjiTelemetryEventsCount ?? 0} · Fixture{' '}
            {defensiveOverview?.fixtureEventsCount ?? 0}
          </div>
        </div>

        <div className="rounded-lg border border-border-subtle bg-surface px-4 py-3.5">
          <div className="text-xs text-text-muted">Open Alerts</div>
          <div
            className={`mt-1 font-mono text-xl font-semibold tabular-nums ${
              (defensiveOverview?.highCriticalAlertsCount ?? 0) > 0
                ? 'text-status-unavailable'
                : 'text-text-primary'
            }`}
          >
            {defensiveOverview?.openAlertsCount ?? 0}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-text-secondary">
            {defensiveOverview?.highCriticalAlertsCount ?? 0} high/critical ·{' '}
            {defensiveOverview?.totalAlertsCount ?? 0} total
          </div>
        </div>

        <div className="rounded-lg border border-border-subtle bg-surface px-4 py-3.5">
          <div className="text-xs text-text-muted">Active Investigations</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-text-primary">
            {defensiveOverview?.openInvestigationsCount ?? 0}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-text-secondary">
            {defensiveOverview?.closedInvestigationsCount ?? 0} closed ·{' '}
            {defensiveOverview?.pinnedEvents ?? 0} pinned events
          </div>
        </div>

        <div className="rounded-lg border border-border-subtle bg-surface px-4 py-3.5">
          <div className="text-xs text-text-muted">Detection Rules &amp; Retention</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-text-primary">
            {defensiveOverview?.enabledRulesCount ?? 0}/{defensiveOverview?.totalRulesCount ?? 0}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-text-secondary">
            Ceiling {defensiveOverview?.eventRetentionCeiling ?? 5000} events ·{' '}
            {defensiveOverview?.responseActionsCount ?? 0} responses
          </div>
        </div>
      </div>

      {/* Controlled Fixtures & KYJI Local Telemetry */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel
          title="Controlled Training Fixture Packs"
          description="Explicitly labelled controlled Phase 6 training scenarios. Marked as controlled-fixture in SQLite and never presented as real container or host telemetry."
        >
          <div className="space-y-3 text-xs">
            {fixturePacks.length === 0 ? (
              <p className="text-text-muted">No fixture packs loaded from main process.</p>
            ) : (
              fixturePacks.map((pack) => (
                <div
                  key={pack.packId}
                  className="rounded-md border border-border-subtle bg-surface-elevated/40 p-3.5 space-y-2"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="font-medium text-text-primary">{pack.title}</div>
                    <span className="font-mono tabular-nums text-[11px] text-status-scheduled">
                      {pack.lineCount} lines · controlled-fixture
                    </span>
                  </div>
                  <p className="text-text-secondary leading-relaxed">{pack.description}</p>
                  <p className="text-[11px] text-text-muted">{pack.disclaimer}</p>
                  <div className="pt-1">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={busyAction !== null}
                      onClick={() =>
                        void state.loadFixturePack({
                          packId: pack.packId,
                          ...(selectedLabId ? { labId: selectedLabId } : {}),
                        })
                      }
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>
                        {busyAction === `defensive:fixture:${pack.packId}`
                          ? 'Ingesting...'
                          : 'Ingest fixture pack'}
                      </span>
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        </Panel>

        <Panel
          title="KYJI Operational & Audit Telemetry"
          description="Normalizes persisted Phase 2–5 SQLite operational runs, discoveries, lab sessions, and security audit rows into the defensive event store."
          actions={
            <Button
              variant="primary"
              size="sm"
              disabled={busyAction !== null}
              onClick={() =>
                void state.collectKyjiTelemetry(
                  selectedLabId ? { labId: selectedLabId } : undefined,
                )
              }
            >
              <Database className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {busyAction === 'defensive:collect-kyji'
                  ? 'Normalizing...'
                  : 'Collect KYJI telemetry'}
              </span>
            </Button>
          }
        >
          <div className="space-y-3 text-xs text-text-secondary leading-relaxed">
            <p>
              Events produced here carry explicit{' '}
              <span className="font-mono text-text-primary">kyji-tool-observation</span> and{' '}
              <span className="font-mono text-text-primary">kyji-audit-record</span> trust
              classifications. No host OS logs are touched.
            </p>
            <div className="rounded-md border border-border-subtle bg-surface-elevated/40 p-3 space-y-1">
              <div className="flex items-center gap-1.5 font-medium text-text-primary">
                <ShieldAlert className="h-3.5 w-3.5 text-status-scheduled" aria-hidden="true" />
                <span>Scope Policy &amp; Host Isolation Guarantees</span>
              </div>
              <p className="text-text-muted">
                Live container telemetry requires an owned, running, internally isolated Docker
                target with <span className="font-mono">defensive-query</span> authorized in lab
                scope policy. Windows Event Log collection is permanently unsupported in Phase 6.
              </p>
            </div>
          </div>
        </Panel>
      </div>

      {/* Telemetry Source Capabilities & Live Target Collection */}
      <Panel
        title="Telemetry Source Capabilities &amp; Container Collection"
        description="Live readiness checked by the main-process DefensiveSourceRegistryService. Every unsupported or blocked source states its exact cause."
        padded={false}
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={busyAction !== null}
            onClick={() =>
              void state.checkDefensiveSources(
                selectedLabId
                  ? selectedTargetId
                    ? { labId: selectedLabId, targetId: selectedTargetId }
                    : { labId: selectedLabId }
                  : undefined,
              )
            }
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Check sources</span>
          </Button>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                <th className="px-5 py-3">Source</th>
                <th className="px-5 py-3">Availability</th>
                <th className="px-5 py-3">Events</th>
                <th className="px-5 py-3">Status Detail</th>
                <th className="px-5 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle text-xs">
              {defensiveSourceStatuses.map((src) => {
                const isKyji = src.sourceType === 'kyji-operational-telemetry';
                const isWin = src.sourceType === 'windows-event-log';
                return (
                  <tr key={src.sourceType} className="hover:bg-surface-elevated/40">
                    <td className="px-5 py-3 whitespace-nowrap">
                      <div className="font-medium text-text-primary">{src.displayName}</div>
                      <div className="font-mono text-[11px] text-text-muted">{src.sourceType}</div>
                    </td>
                    <td
                      className={`px-5 py-3 font-mono whitespace-nowrap ${
                        SOURCE_AVAILABILITY_TONE[src.availability] ?? 'text-text-muted'
                      }`}
                    >
                      {src.availability}
                    </td>
                    <td className="px-5 py-3 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                      {src.collectedEventCount}
                    </td>
                    <td className="px-5 py-3 text-text-secondary max-w-md">
                      <div>{src.reason}</div>
                      {src.manualGuidance && (
                        <div className="text-[11px] text-text-muted mt-0.5">
                          {src.manualGuidance}
                        </div>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      {isWin ? (
                        <span className="font-mono text-[11px] text-text-muted">
                          unsupported
                        </span>
                      ) : isKyji ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={busyAction !== null}
                          onClick={() =>
                            void state.collectKyjiTelemetry(
                              selectedLabId ? { labId: selectedLabId } : undefined,
                            )
                          }
                        >
                          Collect
                        </Button>
                      ) : (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={
                            !canCollectFromTarget ||
                            busyAction !== null ||
                            src.availability === 'unsupported'
                          }
                          onClick={() => void handleCollectTarget(src.sourceType)}
                        >
                          <Play className="h-3 w-3" aria-hidden="true" />
                          <span>Collect</span>
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Collection Run Audit Trail */}
      <Panel
        title={`Recent Collection Runs (${collectionRuns.length})`}
        description="Bounded collection runs persisted in SQLite with explicit execution truth, deduplication, and secret redaction counts."
        padded={false}
      >
        {collectionRuns.length === 0 ? (
          <p className="px-5 py-4 text-xs text-text-muted">
            No telemetry collection runs recorded yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-2.5">Source</th>
                  <th className="px-5 py-2.5">Status</th>
                  <th className="px-5 py-2.5">Truth</th>
                  <th className="px-5 py-2.5">Raw / Norm / Dedup / Redact</th>
                  <th className="px-5 py-2.5">Started</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {collectionRuns.map((run) => (
                  <tr key={run.id}>
                    <td className="px-5 py-2.5 font-mono text-text-primary whitespace-nowrap">
                      {run.sourceType}
                    </td>
                    <td className="px-5 py-2.5 font-mono text-text-secondary whitespace-nowrap">
                      {run.status}
                    </td>
                    <td className="px-5 py-2.5 font-mono text-text-muted whitespace-nowrap">
                      {run.executionTruth}
                    </td>
                    <td className="px-5 py-2.5 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                      {run.rawCount} / {run.normalizedCount} / {run.deduplicatedCount} /{' '}
                      {run.redactedCount}
                      {run.truncated ? ' (truncated)' : ''}
                    </td>
                    <td className="px-5 py-2.5 text-text-muted whitespace-nowrap">
                      {formatTimestamp(run.startedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
