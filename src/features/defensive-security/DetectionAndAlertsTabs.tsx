import { useState } from 'react';
import { Play } from 'lucide-react';
import {
  ALLOWED_ALERT_TRANSITIONS,
  type AlertStatus,
  type DefensiveAlert,
} from '@shared/contracts/defensive';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';

export interface DetectionRulesTabProps {
  readonly state: DesktopState;
  readonly selectedLabId: string;
}

export function DetectionRulesTab({ state, selectedLabId }: DetectionRulesTabProps) {
  const { detectionRules, lastDetectionRun, busyAction } = state;

  return (
    <div className="space-y-6">
      <Panel
        title="Deterministic Detection Engine"
        description="Schema-validated, data-only bundled rules evaluated against SQLite events. Rules lacking required telemetry report skipped-missing-telemetry rather than silent zero hits."
        actions={
          <Button
            variant="primary"
            size="sm"
            disabled={busyAction !== null}
            onClick={() =>
              void state.runDetections(selectedLabId ? { labId: selectedLabId } : undefined)
            }
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              {busyAction === 'defensive:run-detections' ? 'Running rules...' : 'Run detection rules'}
            </span>
          </Button>
        }
      >
        {lastDetectionRun ? (
          <div className="space-y-3 text-xs">
            <div className="font-mono tabular-nums text-text-primary">
              Run {lastDetectionRun.runId} · Evaluated {lastDetectionRun.rulesEvaluated} · Matched{' '}
              {lastDetectionRun.rulesMatched} · Skipped missing telemetry{' '}
              {lastDetectionRun.rulesSkippedMissingTelemetry} · Alerts created{' '}
              {lastDetectionRun.alertsCreated} · Updated {lastDetectionRun.alertsUpdated}
            </div>
            <p className="text-text-muted">{lastDetectionRun.honestyNote}</p>
            <div className="divide-y divide-border-subtle rounded-md border border-border-subtle">
              {lastDetectionRun.outcomes.map((out) => (
                <div
                  key={out.ruleId}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                >
                  <span className="font-medium text-text-primary">{out.ruleName}</span>
                  <span className="font-mono text-[11px] text-text-secondary">
                    {out.status} · {out.reason}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <p className="text-xs text-text-muted">
            Click &quot;Run detection rules&quot; to evaluate enabled rules against the active
            scope&apos;s normalized events.
          </p>
        )}
      </Panel>

      <Panel
        title={`Bundled Detection Rules (${detectionRules.length})`}
        description="Structured predicate rules (field-match, threshold-window, sequence). Executable scripts and shell hooks are prohibited."
        padded={false}
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                <th className="px-5 py-3">Rule</th>
                <th className="px-5 py-3">Kind</th>
                <th className="px-5 py-3">Severity</th>
                <th className="px-5 py-3">Threshold / Window</th>
                <th className="px-5 py-3">Required Sources</th>
                <th className="px-5 py-3 text-right">Enabled</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle text-xs">
              {detectionRules.map((rule) => (
                <tr key={rule.id} className="hover:bg-surface-elevated/40">
                  <td className="px-5 py-3 max-w-md">
                    <div className="font-medium text-text-primary">
                      {rule.name}{' '}
                      <span className="font-mono text-[11px] text-text-muted">v{rule.version}</span>
                    </div>
                    <div className="text-text-secondary mt-0.5 leading-relaxed">
                      {rule.description}
                    </div>
                    <div className="text-[11px] text-text-muted mt-1">
                      FP note: {rule.falsePositiveNotes}
                    </div>
                  </td>
                  <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                    {rule.kind}
                  </td>
                  <td className="px-5 py-3 font-mono text-text-primary whitespace-nowrap">
                    {rule.severity}
                  </td>
                  <td className="px-5 py-3 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                    {rule.thresholdCount} hit(s) / {rule.windowSeconds}s
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-text-muted">
                    {rule.requiredSources.join(', ')}
                  </td>
                  <td className="px-5 py-3 text-right whitespace-nowrap">
                    <Button
                      variant={rule.enabled ? 'secondary' : 'ghost'}
                      size="sm"
                      disabled={busyAction === `defensive:rule:${rule.id}`}
                      onClick={() =>
                        void state.setDetectionRuleEnabled({
                          ruleId: rule.id,
                          enabled: !rule.enabled,
                        })
                      }
                    >
                      {rule.enabled ? 'Enabled' : 'Disabled'}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export interface AlertsTriageTabProps {
  readonly state: DesktopState;
  readonly onOpenInvestigationTab: () => void;
}

export function AlertsTriageTab({ state, onOpenInvestigationTab }: AlertsTriageTabProps) {
  const [statusFilter, setStatusFilter] = useState<AlertStatus | ''>('');
  const [selectedAlert, setSelectedAlert] = useState<DefensiveAlert | null>(null);
  const [noteInput, setNoteInput] = useState('');

  const filteredAlerts = statusFilter
    ? state.defensiveAlerts.filter((a) => a.status === statusFilter)
    : state.defensiveAlerts;

  const activeAlert =
    selectedAlert ? state.defensiveAlerts.find((a) => a.id === selectedAlert.id) ?? selectedAlert : null;

  const handleTransition = async (alert: DefensiveAlert, targetStatus: AlertStatus) => {
    const updated = await state.transitionAlert({
      alertId: alert.id,
      targetStatus,
      ...(noteInput.trim() ? { analystNote: noteInput.trim() } : {}),
      ...(targetStatus === 'resolved' || targetStatus === 'false-positive'
        ? { resolutionSummary: noteInput.trim() || `Marked ${targetStatus} by analyst.` }
        : {}),
    });
    if (updated) {
      setSelectedAlert(updated);
      setNoteInput('');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        {(
          ['', 'new', 'acknowledged', 'investigating', 'resolved', 'false-positive', 'reopened'] as const
        ).map((s) => (
          <button
            key={s || 'all'}
            type="button"
            onClick={() => setStatusFilter(s)}
            className={`rounded-md px-3 py-1.5 font-medium transition-colors whitespace-nowrap ${
              statusFilter === s
                ? 'bg-surface-elevated text-text-primary border border-border-subtle'
                : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            {s || `All alerts (${state.defensiveAlerts.length})`}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Panel title={`Deduplicated Alerts (${filteredAlerts.length})`} className="xl:col-span-2" padded={false}>
          {filteredAlerts.length === 0 ? (
            <p className="px-5 py-6 text-xs text-text-muted">
              No alerts match the selected status filter.
            </p>
          ) : (
            <div className="divide-y divide-border-subtle text-xs">
              {filteredAlerts.map((alert) => (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => setSelectedAlert(alert)}
                  className={`w-full text-left px-5 py-3.5 transition-colors ${
                    activeAlert?.id === alert.id
                      ? 'bg-surface-elevated'
                      : 'hover:bg-surface-elevated/40'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-text-primary">{alert.title}</span>
                    <span className="font-mono text-text-secondary">
                      {alert.severity} · {alert.status} · {alert.hitCount} hit(s)
                    </span>
                  </div>
                  <p className="mt-1 text-text-secondary">{alert.explanation}</p>
                  <div className="mt-1 font-mono text-[11px] text-text-muted">
                    rule: {alert.ruleId} v{alert.ruleVersion} · {alert.trustClassification} · last
                    seen {formatTimestamp(alert.lastSeenAt)}
                  </div>
                </button>
              ))}
            </div>
          )}
        </Panel>

        <Panel
          title="Alert Triage &amp; Lifecycle"
          description="Only validated state transitions are permitted."
        >
          {!activeAlert ? (
            <p className="text-xs text-text-muted">
              Select an alert to transition its triage state or open a linked investigation.
            </p>
          ) : (
            <div className="space-y-4 text-xs">
              <div>
                <div className="font-medium text-text-primary">{activeAlert.title}</div>
                <div className="font-mono text-[11px] text-text-muted mt-0.5">
                  {activeAlert.id} · status: {activeAlert.status} · {activeAlert.eventIds.length}{' '}
                  event(s)
                </div>
              </div>
              <p className="text-text-secondary leading-relaxed">{activeAlert.evidenceSummary}</p>
              {activeAlert.analystNotes && (
                <div className="rounded-md border border-border-subtle bg-surface-elevated/50 p-2.5 text-text-secondary whitespace-pre-wrap">
                  {activeAlert.analystNotes}
                </div>
              )}

              <label className="block space-y-1">
                <span className="text-text-muted">Analyst note / resolution summary</span>
                <textarea
                  rows={2}
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  placeholder="Optional triage rationale or note..."
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                />
              </label>

              <div className="flex flex-wrap gap-2">
                {ALLOWED_ALERT_TRANSITIONS[activeAlert.status].map((nextStatus) => (
                  <Button
                    key={nextStatus}
                    variant={nextStatus === 'investigating' ? 'primary' : 'secondary'}
                    size="sm"
                    disabled={state.busyAction !== null}
                    onClick={() => void handleTransition(activeAlert, nextStatus)}
                  >
                    Move to {nextStatus}
                  </Button>
                ))}
              </div>

              <div className="border-t border-border-subtle pt-3 flex flex-wrap gap-2">
                {activeAlert.investigationId ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      void state
                        .getInvestigation(activeAlert.investigationId!)
                        .then(() => onOpenInvestigationTab())
                    }
                  >
                    Open linked investigation
                  </Button>
                ) : (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={state.busyAction !== null}
                    onClick={() =>
                      void state
                        .createInvestigation({
                          labId: activeAlert.labId,
                          title: activeAlert.title,
                          summary: activeAlert.explanation,
                          severity: activeAlert.severity,
                          initialAlertId: activeAlert.id,
                        })
                        .then((created) => {
                          if (created) onOpenInvestigationTab();
                        })
                    }
                  >
                    Create investigation from alert
                  </Button>
                )}
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
