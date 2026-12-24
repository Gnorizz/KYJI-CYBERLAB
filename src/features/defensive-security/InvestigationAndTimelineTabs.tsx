import { useState } from 'react';
import type {
  EventSeverity,
  FindingKind,
  InvestigationStatus,
} from '@shared/contracts/defensive';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';

export interface InvestigationsTabProps {
  readonly state: DesktopState;
  readonly selectedLabId: string;
  readonly onOpenTimelineTab: () => void;
}

export function InvestigationsTab({
  state,
  selectedLabId,
  onOpenTimelineTab,
}: InvestigationsTabProps) {
  const [title, setTitle] = useState('');
  const [summary, setSummary] = useState('');
  const [severity, setSeverity] = useState<EventSeverity>('medium');

  const [findingKind, setFindingKind] = useState<FindingKind>('observed-fact');
  const [findingTitle, setFindingTitle] = useState('');
  const [findingSummary, setFindingSummary] = useState('');
  const [resolutionText, setResolutionText] = useState('');

  const inv = state.activeInvestigation;

  const handleCreate = async () => {
    if (title.trim().length < 3) return;
    const created = await state.createInvestigation({
      ...(selectedLabId ? { labId: selectedLabId } : {}),
      title: title.trim(),
      ...(summary.trim() ? { summary: summary.trim() } : {}),
      severity,
    });
    if (created) {
      setTitle('');
      setSummary('');
    }
  };

  const handleAddFinding = async () => {
    if (!inv || findingTitle.trim().length < 2 || findingSummary.trim().length < 3) return;
    const updated = await state.addInvestigationFinding({
      investigationId: inv.id,
      kind: findingKind,
      title: findingTitle.trim(),
      summary: findingSummary.trim(),
    });
    if (updated) {
      setFindingTitle('');
      setFindingSummary('');
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel
          title="Open New Investigation"
          description="Same-lab containment is strictly enforced: alerts and events from different labs cannot be mixed."
        >
          <div className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="text-text-secondary">Investigation title</span>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Bastion SSH brute-force triage"
                className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
              />
            </label>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <label className="space-y-1">
                <span className="text-text-secondary">Severity</span>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as EventSeverity)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                >
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </select>
              </label>
              <label className="space-y-1 sm:col-span-2">
                <span className="text-text-secondary">Scope summary</span>
                <input
                  type="text"
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder="Initial scope and hypothesis..."
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                />
              </label>
            </div>
            <Button
              variant="primary"
              size="sm"
              disabled={title.trim().length < 3 || state.busyAction !== null}
              onClick={() => void handleCreate()}
            >
              Create investigation
            </Button>
          </div>
        </Panel>

        <Panel
          title={`Investigations (${state.investigations.length})`}
          description="Select an investigation to view linked alerts, entity correlations, findings, and timeline."
          padded={false}
        >
          {state.investigations.length === 0 ? (
            <p className="px-5 py-5 text-xs text-text-muted">
              No investigations opened yet in the active scope.
            </p>
          ) : (
            <div className="divide-y divide-border-subtle text-xs">
              {state.investigations.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => void state.getInvestigation(item.id)}
                  className={`w-full text-left px-5 py-3 transition-colors ${
                    inv?.id === item.id ? 'bg-surface-elevated' : 'hover:bg-surface-elevated/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-text-primary">{item.title}</span>
                    <span className="font-mono text-text-secondary">
                      {item.status} · {item.severity}
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-text-muted tabular-nums">
                    alerts: {item.linkedAlertCount} · events: {item.linkedEventCount} · findings:{' '}
                    {item.findingCount} · updated {formatTimestamp(item.updatedAt)}
                  </div>
                </button>
              ))}
            </div>
          )}
        </Panel>
      </div>

      {inv && (
        <Panel
          title={`Active Investigation: ${inv.title}`}
          description={`${inv.id} · status: ${inv.status} · severity: ${inv.severity} · lab: ${inv.labId ?? 'fixture / global'}`}
          actions={
            <Button variant="secondary" size="sm" onClick={onOpenTimelineTab}>
              View incident timeline ({inv.timeline.length})
            </Button>
          }
        >
          <div className="space-y-6 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              {(['open', 'active', 'contained', 'closed'] as InvestigationStatus[]).map((st) => (
                <Button
                  key={st}
                  variant={inv.status === st ? 'primary' : 'secondary'}
                  size="sm"
                  disabled={inv.status === st || state.busyAction !== null}
                  onClick={() =>
                    void state.updateInvestigationStatus({
                      investigationId: inv.id,
                      status: st,
                      ...(resolutionText.trim() ? { resolutionSummary: resolutionText.trim() } : {}),
                    })
                  }
                >
                  Set {st}
                </Button>
              ))}
              <input
                type="text"
                value={resolutionText}
                onChange={(e) => setResolutionText(e.target.value)}
                placeholder="Optional resolution summary..."
                className="min-w-[200px] flex-1 rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
              />
            </div>

            {/* Record Finding */}
            <div className="rounded-md border border-border-subtle bg-surface-elevated/40 p-4 space-y-3">
              <div className="font-medium text-text-primary">
                Record Epistemic Finding (Observed Fact / Inferred Correlation / Analyst Conclusion)
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="space-y-1">
                  <span className="text-text-muted">Finding classification</span>
                  <select
                    value={findingKind}
                    onChange={(e) => setFindingKind(e.target.value as FindingKind)}
                    className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                  >
                    <option value="observed-fact">observed-fact</option>
                    <option value="inferred-correlation">inferred-correlation</option>
                    <option value="analyst-conclusion">analyst-conclusion</option>
                  </select>
                </label>
                <label className="space-y-1 sm:col-span-2">
                  <span className="text-text-muted">Finding title</span>
                  <input
                    type="text"
                    value={findingTitle}
                    onChange={(e) => setFindingTitle(e.target.value)}
                    placeholder="Concise finding title..."
                    className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                  />
                </label>
              </div>
              <textarea
                rows={2}
                value={findingSummary}
                onChange={(e) => setFindingSummary(e.target.value)}
                placeholder="Document specific observations, linked indicators, or conclusion..."
                className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
              />
              <Button
                variant="primary"
                size="sm"
                disabled={
                  findingTitle.trim().length < 2 ||
                  findingSummary.trim().length < 3 ||
                  state.busyAction !== null
                }
                onClick={() => void handleAddFinding()}
              >
                Persist finding
              </Button>
            </div>

            {/* Findings & Entity Correlations */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="space-y-2">
                <h3 className="font-medium text-text-primary">
                  Analyst Findings ({inv.findings.length})
                </h3>
                {inv.findings.length === 0 ? (
                  <p className="text-text-muted">No analyst findings recorded yet.</p>
                ) : (
                  <div className="divide-y divide-border-subtle rounded-md border border-border-subtle">
                    {inv.findings.map((f) => (
                      <div key={f.id} className="p-3 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-text-primary">{f.title}</span>
                          <span className="font-mono text-[11px] text-accent">{f.kind}</span>
                        </div>
                        <p className="text-text-secondary">{f.summary}</p>
                        <div className="font-mono text-[11px] text-text-muted">
                          {f.author} · {formatTimestamp(f.createdAt)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <h3 className="font-medium text-text-primary">
                  Structural Entity Correlations ({inv.correlations.length})
                </h3>
                {inv.correlations.length === 0 ? (
                  <p className="text-text-muted">
                    No cross-event entity correlations detected among linked events yet.
                  </p>
                ) : (
                  <div className="divide-y divide-border-subtle rounded-md border border-border-subtle">
                    {inv.correlations.slice(0, 20).map((c) => (
                      <div key={c.id} className="p-3 space-y-1">
                        <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="text-status-scheduled">{c.basis}</span>
                          <span className="text-text-primary">{c.sharedValue}</span>
                        </div>
                        <p className="text-text-secondary">{c.explanation}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}

export interface IncidentTimelineTabProps {
  readonly state: DesktopState;
}

export function IncidentTimelineTab({ state }: IncidentTimelineTabProps) {
  const [epistemicFilter, setEpistemicFilter] = useState<FindingKind | ''>('');
  const inv = state.activeInvestigation;

  if (!inv) {
    return (
      <Panel
        title="Incident Timeline"
        description="Select or create an investigation in the Investigations tab to inspect its chronological timeline."
      >
        <p className="text-xs text-text-muted">No active investigation selected.</p>
      </Panel>
    );
  }

  const entries = epistemicFilter
    ? inv.timeline.filter((entry) => entry.epistemicKind === epistemicFilter)
    : inv.timeline;

  return (
    <div className="space-y-6">
      <Panel
        title={`Incident Timeline — ${inv.title}`}
        description="Chronological reconstruction separating observed-fact telemetry, inferred-correlation links, and analyst-conclusion entries."
        actions={
          <div className="flex flex-wrap items-center gap-1 text-xs">
            {(
              ['', 'observed-fact', 'inferred-correlation', 'analyst-conclusion'] as const
            ).map((kind) => (
              <button
                key={kind || 'all'}
                type="button"
                onClick={() => setEpistemicFilter(kind)}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                  epistemicFilter === kind
                    ? 'bg-surface-elevated text-text-primary border border-border-subtle'
                    : 'text-text-secondary hover:text-text-primary'
                }`}
              >
                {kind || `All (${inv.timeline.length})`}
              </button>
            ))}
          </div>
        }
        padded={false}
      >
        {entries.length === 0 ? (
          <p className="px-5 py-6 text-xs text-text-muted">
            No timeline entries match the selected epistemic filter.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-3">Timestamp</th>
                  <th className="px-5 py-3">Epistemic Basis</th>
                  <th className="px-5 py-3">Kind / Trust</th>
                  <th className="px-5 py-3">Timeline Event</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {entries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-surface-elevated/40">
                    <td className="px-5 py-3 font-mono tabular-nums text-text-muted whitespace-nowrap">
                      {formatTimestamp(entry.timestamp)}
                    </td>
                    <td className="px-5 py-3 font-mono text-accent whitespace-nowrap">
                      {entry.epistemicKind}
                    </td>
                    <td className="px-5 py-3 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                      {entry.entryKind}
                      {entry.trustClassification ? ` · ${entry.trustClassification}` : ''}
                    </td>
                    <td className="px-5 py-3">
                      <div className="font-medium text-text-primary">{entry.title}</div>
                      <div className="text-text-secondary mt-0.5 leading-relaxed">
                        {entry.detail}
                      </div>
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
