import { useEffect, useState } from 'react';
import { RefreshCw, RotateCcw, Save } from 'lucide-react';
import type { AuditEventType, JobState } from '@shared/contracts/execution';
import {
  SETTING_DESCRIPTIONS,
  type AppSettings,
  type DensityMode,
  type LogLevel,
} from '@shared/contracts/settings';
import {
  WORKSPACE_DEFINITIONS,
  type WorkspaceId,
} from '@shared/contracts/workspaces';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatBytes, formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { EmptyState, UnavailableState } from '@/components/ui/StatePanel';

export interface SettingsViewProps {
  readonly state: DesktopState;
}

const LOG_LEVEL_OPTIONS: readonly LogLevel[] = ['debug', 'info', 'warn', 'error'];
const DENSITY_OPTIONS: readonly DensityMode[] = ['comfortable', 'compact'];
const CANCELLABLE_JOB_STATES: ReadonlySet<JobState> = new Set([
  'awaiting_approval',
  'authorised',
  'queued',
  'running',
  'cancelling',
]);
const AUDIT_FILTER_OPTIONS: ReadonlyArray<{ value: AuditEventType | 'all'; label: string }> = [
  { value: 'all', label: 'All events' },
  { value: 'scope.denied', label: 'Scope denied' },
  { value: 'scope.allowed', label: 'Scope allowed' },
  { value: 'approval.requested', label: 'Approval requested' },
  { value: 'approval.granted', label: 'Approval granted' },
  { value: 'approval.denied', label: 'Approval denied' },
  { value: 'approval.consumed', label: 'Approval consumed' },
  { value: 'approval.revoked', label: 'Approval revoked' },
  { value: 'provider.readiness_failed', label: 'Provider unavailable' },
  { value: 'isolation.verification_failed', label: 'Isolation failed' },
  { value: 'supervision.cleanup_failed', label: 'Cleanup failed' },
  { value: 'recovery.reconciled', label: 'Recovery reconciled' },
];

export function SettingsView({ state }: SettingsViewProps) {
  const {
    bridge,
    settings,
    backups,
    logs,
    approvals,
    jobs,
    auditEvents,
    busyAction,
    actionFeedback,
  } = state;
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [logFilter, setLogFilter] = useState<LogLevel | 'all'>('all');
  const [auditFilter, setAuditFilter] = useState<AuditEventType | 'all'>('all');

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const isDirty = JSON.stringify(draft) !== JSON.stringify(settings);
  const canEdit = bridge.available && state.readiness?.database.status === 'ready';

  const handleSave = async () => {
    await state.updateSettings(draft);
  };

  const handleReset = async () => {
    await state.resetSettings();
  };

  const handleLogFilter = async (next: LogLevel | 'all') => {
    setLogFilter(next);
    await state.refreshLogs(
      next === 'all' ? { limit: 100 } : { minLevel: next, limit: 100 },
    );
  };

  const handleAuditFilter = async (next: AuditEventType | 'all') => {
    setAuditFilter(next);
    await state.refreshAuditEvents(
      next === 'all' ? { limit: 100 } : { eventType: next, limit: 100 },
    );
  };

  return (
    <div className="space-y-8">
      <header className="space-y-2 border-b border-border-subtle pb-6">
        <div className="text-xs text-text-muted">
          Secret-free preferences · Execution authorisations · Local security audit · Diagnostic logs
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
          Settings, Authorisation &amp; Audit
        </h1>
        <p className="text-sm text-text-secondary max-w-2xl leading-relaxed">
          Manage validated application preferences, verified SQLite backups, single-use execution
          approvals, supervised job state, append-oriented local security audit events, and
          diagnostic logs.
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

      {!bridge.available && (
        <UnavailableState
          title="Persistence unavailable in browser preview"
          description={bridge.reason}
          detail="Preference updates, SQLite backups, and diagnostic logs require the Electron desktop process and are intentionally disabled here rather than mocked with localStorage."
        />
      )}

      <Panel
        title="Application Preferences"
        description="Stored in local SQLite (app_settings). API keys, passwords, and tokens are explicitly prohibited from this storage layer; OS-protected credential storage is scheduled for Phase 8."
        actions={
          <>
            <Button
              variant="ghost"
              size="sm"
              disabled={!canEdit || busyAction !== null}
              onClick={() => void handleReset()}
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Reset defaults</span>
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={!canEdit || !isDirty || busyAction !== null}
              onClick={() => void handleSave()}
            >
              <Save className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{busyAction === 'settings' ? 'Saving...' : 'Save changes'}</span>
            </Button>
          </>
        }
      >
        <div className="divide-y divide-border-subtle">
          <div className="flex flex-col gap-2 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <label htmlFor="setting-defaultWorkspace" className="text-xs font-medium text-text-primary">
                {SETTING_DESCRIPTIONS.defaultWorkspace.label}
              </label>
              <p className="text-xs text-text-secondary mt-0.5">
                {SETTING_DESCRIPTIONS.defaultWorkspace.description}
              </p>
            </div>
            <select
              id="setting-defaultWorkspace"
              disabled={!canEdit}
              value={draft.defaultWorkspace}
              onChange={(e) =>
                setDraft((prev) => ({
                  ...prev,
                  defaultWorkspace: e.target.value as WorkspaceId,
                }))
              }
              className="rounded-md border border-border-strong bg-canvas px-3 py-1.5 text-xs text-text-primary disabled:opacity-50"
            >
              {WORKSPACE_DEFINITIONS.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.label} {ws.availability === 'available' ? '' : `(Phase ${ws.targetPhase})`}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-col gap-2 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <label htmlFor="setting-density" className="text-xs font-medium text-text-primary">
                {SETTING_DESCRIPTIONS.density.label}
              </label>
              <p className="text-xs text-text-secondary mt-0.5">
                {SETTING_DESCRIPTIONS.density.description}
              </p>
            </div>
            <select
              id="setting-density"
              disabled={!canEdit}
              value={draft.density}
              onChange={(e) =>
                setDraft((prev) => ({ ...prev, density: e.target.value as DensityMode }))
              }
              className="rounded-md border border-border-strong bg-canvas px-3 py-1.5 text-xs text-text-primary disabled:opacity-50"
            >
              {DENSITY_OPTIONS.map((mode) => (
                <option key={mode} value={mode}>
                  {mode === 'comfortable' ? 'Comfortable' : 'Compact'}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-col gap-2 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <label htmlFor="setting-logLevel" className="text-xs font-medium text-text-primary">
                {SETTING_DESCRIPTIONS.logLevel.label}
              </label>
              <p className="text-xs text-text-secondary mt-0.5">
                {SETTING_DESCRIPTIONS.logLevel.description}
              </p>
            </div>
            <select
              id="setting-logLevel"
              disabled={!canEdit}
              value={draft.logLevel}
              onChange={(e) =>
                setDraft((prev) => ({ ...prev, logLevel: e.target.value as LogLevel }))
              }
              className="rounded-md border border-border-strong bg-canvas px-3 py-1.5 text-xs text-text-primary disabled:opacity-50"
            >
              {LOG_LEVEL_OPTIONS.map((lvl) => (
                <option key={lvl} value={lvl}>
                  {lvl.charAt(0).toUpperCase() + lvl.slice(1)}
                </option>
              ))}
            </select>
          </div>

          {(
            [
              'reduceMotion',
              'sidebarCollapsed',
              'confirmBeforeExit',
              'autoBackupBeforeMigration',
            ] as const
          ).map((key) => (
            <div key={key} className="flex items-center justify-between gap-4 py-4">
              <div>
                <label htmlFor={`setting-${key}`} className="text-xs font-medium text-text-primary">
                  {SETTING_DESCRIPTIONS[key].label}
                </label>
                <p className="text-xs text-text-secondary mt-0.5">
                  {SETTING_DESCRIPTIONS[key].description}
                </p>
              </div>
              <input
                id={`setting-${key}`}
                type="checkbox"
                disabled={!canEdit}
                checked={draft[key]}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, [key]: e.target.checked }))
                }
                className="h-4 w-4 rounded border-border-strong bg-canvas accent-accent-strong disabled:opacity-50"
              />
            </div>
          ))}
        </div>
      </Panel>

      <Panel
        title="Database Backups"
        description="Verified online SQLite backups stored strictly inside the application's controlled backup directory."
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={!canEdit || busyAction === 'backup'}
            onClick={() => void state.createBackup()}
          >
            {busyAction === 'backup' ? 'Creating...' : 'Create backup'}
          </Button>
        }
        padded={backups.length === 0}
      >
        {!bridge.available ? (
          <EmptyState
            title="Backup records unavailable"
            description="Open KYJI CYBERLAB in the Electron desktop runtime to inspect or create SQLite backups."
          />
        ) : backups.length === 0 ? (
          <EmptyState
            title="No backups recorded yet"
            description="Create a manual backup to verify online SQLite snapshotting and SHA-256 integrity tracking."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-3">File</th>
                  <th className="px-5 py-3">Reason</th>
                  <th className="px-5 py-3">Schema</th>
                  <th className="px-5 py-3 text-right">Size</th>
                  <th className="px-5 py-3">SHA-256</th>
                  <th className="px-5 py-3">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {backups.map((b) => (
                  <tr key={b.id} className="hover:bg-surface-elevated/50">
                    <td className="px-5 py-3 font-mono text-text-primary whitespace-nowrap">
                      {b.fileName}
                    </td>
                    <td className="px-5 py-3 text-text-secondary whitespace-nowrap">
                      {b.reason}
                    </td>
                    <td className="px-5 py-3 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                      v{b.schemaVersion}
                    </td>
                    <td className="px-5 py-3 font-mono tabular-nums text-text-secondary text-right whitespace-nowrap">
                      {formatBytes(b.sizeBytes)}
                    </td>
                    <td
                      className="px-5 py-3 font-mono text-text-muted whitespace-nowrap"
                      title={b.sha256}
                    >
                      {b.sha256.slice(0, 12)}…
                    </td>
                    <td className="px-5 py-3 text-text-secondary whitespace-nowrap">
                      {formatTimestamp(b.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Execution Approvals"
        description="Single-use, operation-bound approvals persisted in SQLite (token hashes only). AI components are barred from granting approvals."
        padded={approvals.length === 0}
      >
        {!bridge.available ? (
          <EmptyState
            title="Approvals unavailable"
            description="Launch KYJI CYBERLAB in Electron to inspect or decide execution approvals."
          />
        ) : approvals.length === 0 ? (
          <EmptyState
            title="No approval requests recorded"
            description="Pending and historical single-use approvals will appear here when an isolated provider submits requests through the Execution Broker."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-3">Operation &amp; Target</th>
                  <th className="px-5 py-3">Risk</th>
                  <th className="px-5 py-3">Status</th>
                  <th className="px-5 py-3">Summary</th>
                  <th className="px-5 py-3">Expires</th>
                  <th className="px-5 py-3 text-right">Decision</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {approvals.map((apr) => {
                  const isBusy = busyAction === `approval:${apr.id}`;
                  return (
                    <tr key={apr.id} className="hover:bg-surface-elevated/40">
                      <td className="px-5 py-3 whitespace-nowrap">
                        <div className="font-mono text-text-primary">{apr.summary.operation}</div>
                        <div className="text-text-muted">
                          {apr.summary.labName} / {apr.summary.targetName}
                        </div>
                      </td>
                      <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                        {apr.summary.riskLevel}
                      </td>
                      <td
                        className={`px-5 py-3 font-mono whitespace-nowrap ${
                          apr.status === 'pending'
                            ? 'text-status-scheduled'
                            : apr.status === 'granted' || apr.status === 'consumed'
                              ? 'text-status-ready'
                              : 'text-status-unavailable'
                        }`}
                      >
                        {apr.status}
                      </td>
                      <td className="px-5 py-3 text-text-secondary max-w-sm break-words">
                        <div>{apr.summary.expectedEffect}</div>
                        <div className="text-text-muted mt-0.5 font-mono">
                          {apr.summary.resourceSummary}
                        </div>
                      </td>
                      <td className="px-5 py-3 font-mono tabular-nums text-text-muted whitespace-nowrap">
                        {formatTimestamp(apr.expiresAt)}
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        {apr.status === 'pending' ? (
                          <div className="inline-flex items-center gap-2">
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={isBusy}
                              onClick={() =>
                                void state.decideApproval({
                                  approvalId: apr.id,
                                  decision: 'grant',
                                })
                              }
                            >
                              Grant
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={isBusy}
                              onClick={() =>
                                void state.decideApproval({
                                  approvalId: apr.id,
                                  decision: 'deny',
                                  reason: 'Denied by user from Settings.',
                                })
                              }
                            >
                              Deny
                            </Button>
                          </div>
                        ) : (
                          <span className="text-text-muted font-mono">
                            {apr.invalidationReason ?? 'Recorded'}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Supervised Execution Jobs"
        description="Real broker-managed job records showing truthful execution state and cleanup verification status."
        padded={jobs.length === 0}
      >
        {!bridge.available ? (
          <EmptyState
            title="Execution jobs unavailable"
            description="Launch KYJI CYBERLAB in Electron to inspect supervised execution jobs."
          />
        ) : jobs.length === 0 ? (
          <EmptyState
            title="No execution jobs recorded"
            description="No execution provider is configured in Phase 2, and host execution fallback is disabled."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-3">Job &amp; Operation</th>
                  <th className="px-5 py-3">State</th>
                  <th className="px-5 py-3">Execution truth</th>
                  <th className="px-5 py-3">Cleanup</th>
                  <th className="px-5 py-3">Updated</th>
                  <th className="px-5 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {jobs.map((job) => {
                  const canCancel = CANCELLABLE_JOB_STATES.has(job.state);
                  const isBusy = busyAction === `job:${job.id}`;
                  return (
                    <tr key={job.id} className="hover:bg-surface-elevated/40">
                      <td className="px-5 py-3 whitespace-nowrap">
                        <div className="font-mono text-text-primary">{job.operation}</div>
                        <div className="font-mono text-text-muted">{job.id.slice(0, 14)}…</div>
                      </td>
                      <td
                        className={`px-5 py-3 font-mono whitespace-nowrap ${
                          job.state === 'cleanup_required' || job.state === 'failed'
                            ? 'text-status-unavailable'
                            : job.state === 'completed'
                              ? 'text-status-ready'
                              : 'text-text-secondary'
                        }`}
                      >
                        {job.state}
                      </td>
                      <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                        {job.executionTruth}
                      </td>
                      <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                        {job.cleanupStatus}
                      </td>
                      <td className="px-5 py-3 font-mono tabular-nums text-text-muted whitespace-nowrap">
                        {formatTimestamp(job.updatedAt)}
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        {canCancel ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={isBusy}
                            onClick={() =>
                              void state.cancelJob(job.id, 'Cancelled by user from Settings.')
                            }
                          >
                            Cancel
                          </Button>
                        ) : (
                          <span className="text-text-muted font-mono">Final</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Security Audit Trail"
        description="Append-oriented local SQLite security audit records with secret redaction and update/delete guard triggers. Local SQLite is NOT tamper-proof against administrators with direct disk access."
        actions={
          <div className="flex items-center gap-2">
            <select
              aria-label="Filter security audit events"
              disabled={!bridge.available}
              value={auditFilter}
              onChange={(e) => void handleAuditFilter(e.target.value as AuditEventType | 'all')}
              className="rounded-md border border-border-strong bg-canvas px-2.5 py-1 text-xs text-text-primary disabled:opacity-40"
            >
              {AUDIT_FILTER_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <Button
              variant="ghost"
              size="sm"
              disabled={!bridge.available}
              onClick={() =>
                void state.refreshAuditEvents(
                  auditFilter === 'all' ? { limit: 100 } : { eventType: auditFilter, limit: 100 },
                )
              }
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Reload</span>
            </Button>
          </div>
        }
        padded={auditEvents.length === 0}
      >
        {!bridge.available ? (
          <EmptyState
            title="Security audit unavailable"
            description="Persistent local security audit events are recorded inside the Electron main process."
          />
        ) : auditEvents.length === 0 ? (
          <EmptyState
            title="No security audit events recorded"
            description="Authorisation evaluations, denials, approvals, job transitions, and recovery events will appear here."
          />
        ) : (
          <div className="overflow-x-auto max-h-96 overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 bg-surface">
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-2.5">Timestamp</th>
                  <th className="px-5 py-2.5">Event</th>
                  <th className="px-5 py-2.5">Decision</th>
                  <th className="px-5 py-2.5">Actor</th>
                  <th className="px-5 py-2.5">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {auditEvents.map((ev) => (
                  <tr key={ev.id} className="hover:bg-surface-elevated/40">
                    <td className="px-5 py-2.5 font-mono tabular-nums text-text-muted whitespace-nowrap">
                      {formatTimestamp(ev.timestamp)}
                    </td>
                    <td className="px-5 py-2.5 font-mono text-text-primary whitespace-nowrap">
                      {ev.eventType}
                    </td>
                    <td
                      className={`px-5 py-2.5 font-mono whitespace-nowrap ${
                        ev.decision === 'deny' || ev.decision === 'error'
                          ? 'text-status-unavailable'
                          : ev.decision === 'allow'
                            ? 'text-status-ready'
                            : 'text-text-secondary'
                      }`}
                    >
                      {ev.decision ?? 'info'}
                    </td>
                    <td className="px-5 py-2.5 font-mono text-text-secondary whitespace-nowrap">
                      {ev.actor}
                    </td>
                    <td className="px-5 py-2.5 text-text-primary break-words max-w-md">
                      {ev.message}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Diagnostic Application Logs"
        description="Bounded non-sensitive operational logs with automatic secret redaction. These are debugging logs, not a tamper-proof forensic audit system."
        actions={
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1 rounded-md bg-canvas p-0.5 border border-border-subtle">
              {(['all', 'info', 'warn', 'error'] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  disabled={!bridge.available}
                  onClick={() => void handleLogFilter(level)}
                  className={`px-2.5 py-1 text-xs rounded font-medium transition-colors whitespace-nowrap disabled:opacity-40 ${
                    logFilter === level
                      ? 'bg-surface-elevated text-text-primary'
                      : 'text-text-muted hover:text-text-secondary'
                  }`}
                >
                  {level.charAt(0).toUpperCase() + level.slice(1)}
                </button>
              ))}
            </div>
            <Button
              variant="ghost"
              size="sm"
              disabled={!bridge.available}
              onClick={() =>
                void state.refreshLogs(
                  logFilter === 'all' ? { limit: 100 } : { minLevel: logFilter, limit: 100 },
                )
              }
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Reload</span>
            </Button>
          </div>
        }
        padded={logs.length === 0}
      >
        {!bridge.available ? (
          <EmptyState
            title="Diagnostic logs unavailable"
            description="Structured application logs are written and redacted inside the Electron main process."
          />
        ) : logs.length === 0 ? (
          <EmptyState
            title="No matching log entries"
            description="No diagnostic events match the selected severity filter."
          />
        ) : (
          <div className="overflow-x-auto max-h-96 overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 bg-surface">
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-2.5">Timestamp</th>
                  <th className="px-5 py-2.5">Level</th>
                  <th className="px-5 py-2.5">Source</th>
                  <th className="px-5 py-2.5">Event</th>
                  <th className="px-5 py-2.5">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {logs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-surface-elevated/40">
                    <td className="px-5 py-2.5 font-mono tabular-nums text-text-muted whitespace-nowrap">
                      {formatTimestamp(entry.timestamp)}
                    </td>
                    <td
                      className={`px-5 py-2.5 font-mono whitespace-nowrap ${
                        entry.level === 'error'
                          ? 'text-status-unavailable'
                          : entry.level === 'warn'
                            ? 'text-status-scheduled'
                            : 'text-text-secondary'
                      }`}
                    >
                      {entry.level}
                    </td>
                    <td className="px-5 py-2.5 font-mono text-text-secondary whitespace-nowrap">
                      {entry.source}
                    </td>
                    <td className="px-5 py-2.5 font-mono text-text-secondary whitespace-nowrap">
                      {entry.event}
                    </td>
                    <td className="px-5 py-2.5 text-text-primary break-words max-w-md">
                      {entry.message}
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
