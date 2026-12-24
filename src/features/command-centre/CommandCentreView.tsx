import { ArrowRight } from 'lucide-react';
import {
  WORKSPACE_DEFINITIONS,
  type WorkspaceId,
} from '@shared/contracts/workspaces';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatBytes, formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { ErrorState, LoadingState, UnavailableState } from '@/components/ui/StatePanel';
import { KeyValueRow, StatusText } from '@/components/ui/StatusText';
import type { NavDestination } from '@/components/layout/Sidebar';

export interface CommandCentreViewProps {
  readonly state: DesktopState;
  readonly onNavigate: (destination: NavDestination) => void;
}

export function CommandCentreView({ state, onNavigate }: CommandCentreViewProps) {
  const {
    bridge,
    loading,
    error,
    appInfo,
    readiness,
    executionStatus,
    busyAction,
    actionFeedback,
  } = state;

  const isElectronReady = bridge.available && readiness !== null;
  const db = readiness?.database;

  return (
    <div className="space-y-8">
      <header className="space-y-2 border-b border-border-subtle pb-6">
        <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
          <span>Pronounced KAIJI</span>
          <span aria-hidden="true">·</span>
          <span>Phase 6 — Defensive Security</span>
          {appInfo && (
            <>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">v{appInfo.version}</span>
            </>
          )}
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
          Command Centre
        </h1>
        <p className="text-sm text-text-secondary max-w-2xl leading-relaxed">
          Desktop, execution-control, cyber-range, mission-engine, operations, and defensive
          security platform for KYJI CYBERLAB. This release adds Phase 6 lab-scoped telemetry
          collection, event normalization, deterministic detection rules, alert triage, incident
          investigations, and approval-gated response workflows. Digital Forensics, AI Security
          Assistant, and Reports remain deferred to Phase 8+.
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
          title="Desktop IPC unavailable — browser preview"
          description={bridge.reason}
          detail="No desktop API responses are simulated in browser preview. Launch the Electron application (npm run dev:electron or the packaged Windows build) to inspect live SQLite persistence, backups, preferences, and diagnostic logs."
        />
      )}

      {bridge.available && loading && !readiness && (
        <LoadingState
          title="Inspecting desktop foundation"
          description="Verifying Electron IPC readiness, SQLite schema state, and local configuration."
        />
      )}

      {bridge.available && error && (
        <ErrorState
          title="Unable to read desktop state"
          description="The renderer could not complete initialization against the Electron main process."
          detail={error}
          action={
            <Button variant="secondary" size="sm" onClick={() => void state.refreshAll()}>
              Retry
            </Button>
          }
        />
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel
          title="Application Readiness"
          description="Reported directly by the Electron main process. Values remain unavailable outside the desktop runtime."
          actions={
            <Button
              variant="secondary"
              size="sm"
              disabled={!isElectronReady || db?.status !== 'ready' || busyAction === 'backup'}
              onClick={() => void state.createBackup()}
            >
              {busyAction === 'backup' ? 'Creating backup...' : 'Create backup'}
            </Button>
          }
        >
          <dl>
            <KeyValueRow
              label="Runtime environment"
              value={
                bridge.available
                  ? appInfo
                    ? `${appInfo.environment} (${appInfo.isPackaged ? 'packaged' : 'unpacked'})`
                    : 'Loading...'
                  : 'Browser preview (no IPC)'
              }
              tone={bridge.available ? 'ready' : 'warn'}
            />
            <KeyValueRow
              label="SQLite status"
              value={
                db
                  ? `${db.status} (${db.driver}${db.sqliteVersion ? ` · ${db.sqliteVersion}` : ''})`
                  : 'Unavailable'
              }
              mono={Boolean(db?.sqliteVersion)}
              tone={
                db?.status === 'ready'
                  ? 'ready'
                  : db?.status === 'degraded'
                    ? 'error'
                    : 'muted'
              }
            />
            <KeyValueRow
              label="Schema & migrations"
              value={
                db
                  ? `v${db.schemaVersion} · ${db.appliedMigrations} applied`
                  : 'Unavailable'
              }
              mono={Boolean(db)}
              tone={db ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Integrity check"
              value={db ? db.integrityCheck : 'Unavailable'}
              mono={Boolean(db)}
              tone={
                db?.integrityCheck === 'ok'
                  ? 'ready'
                  : db?.integrityCheck === 'failed'
                    ? 'error'
                    : 'muted'
              }
            />
            <KeyValueRow
              label="Database size & journal"
              value={
                db
                  ? `${formatBytes(db.sizeBytes)} · ${db.journalMode ?? 'unknown'}`
                  : 'Unavailable'
              }
              mono={Boolean(db)}
              tone={db ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Verified backups"
              value={
                db
                  ? `${db.backupCount} stored · last: ${formatTimestamp(db.lastBackupAt)}`
                  : 'Unavailable'
              }
              tone={db ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Configuration & logging"
              value={
                readiness
                  ? `Config ${readiness.configValid ? 'valid' : 'error'} · Logs ${
                      readiness.loggingActive ? 'active' : 'unavailable'
                    }`
                  : 'Unavailable'
              }
              tone={readiness?.configValid ? 'ready' : readiness ? 'error' : 'muted'}
            />
          </dl>
        </Panel>

        <Panel
          title="Electron Security & Platform"
          description="Runtime process isolation state and verified platform versions."
          actions={
            <Button variant="ghost" size="sm" onClick={() => onNavigate('settings')}>
              <span>Open settings</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Button>
          }
        >
          <dl>
            <KeyValueRow
              label="Context isolation"
              value={
                readiness
                  ? readiness.electronSecurityBaseline.contextIsolation
                    ? 'Enabled'
                    : 'Disabled'
                  : 'Not applicable (browser preview)'
              }
              tone={readiness?.electronSecurityBaseline.contextIsolation ? 'ready' : 'muted'}
            />
            <KeyValueRow
              label="Node integration (renderer)"
              value={
                readiness
                  ? readiness.electronSecurityBaseline.nodeIntegration
                    ? 'Enabled'
                    : 'Disabled'
                  : 'Not applicable (browser preview)'
              }
              tone={
                readiness && !readiness.electronSecurityBaseline.nodeIntegration ? 'ready' : 'muted'
              }
            />
            <KeyValueRow
              label="Renderer sandbox"
              value={
                readiness
                  ? readiness.electronSecurityBaseline.sandbox
                    ? 'Enabled'
                    : 'Disabled'
                  : 'Not applicable (browser preview)'
              }
              tone={readiness?.electronSecurityBaseline.sandbox ? 'ready' : 'muted'}
            />
            <KeyValueRow
              label="Content Security Policy"
              value={
                readiness
                  ? readiness.electronSecurityBaseline.cspActive
                    ? 'Enforced (HTTP header)'
                    : 'Inactive'
                  : 'Dev preview only'
              }
              tone={readiness?.electronSecurityBaseline.cspActive ? 'ready' : 'muted'}
            />
            <KeyValueRow
              label="IPC sender validation"
              value={
                readiness
                  ? readiness.electronSecurityBaseline.senderValidationEnabled
                    ? 'Active on all handlers'
                    : 'Inactive'
                  : 'Unavailable'
              }
              tone={
                readiness?.electronSecurityBaseline.senderValidationEnabled ? 'ready' : 'muted'
              }
            />
            <KeyValueRow
              label="Platform & architecture"
              value={appInfo ? `${appInfo.platform} · ${appInfo.arch}` : 'Unavailable'}
              mono={Boolean(appInfo)}
              tone={appInfo ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Electron / Node / Chromium"
              value={
                appInfo
                  ? `${appInfo.electronVersion} / ${appInfo.nodeVersion} / ${appInfo.chromiumVersion}`
                  : 'Unavailable'
              }
              mono={Boolean(appInfo)}
              tone={appInfo ? 'default' : 'muted'}
            />
          </dl>
        </Panel>
      </div>

      <Panel
        title="Execution & Isolation Foundation"
        description="Live authorisation-boundary status read directly from the Electron main-process Execution Broker. No host execution fallback is permitted."
        actions={
          <Button variant="ghost" size="sm" onClick={() => onNavigate('settings')}>
            <span>Approvals, jobs &amp; audit</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        }
      >
        <div className="grid grid-cols-1 gap-x-8 lg:grid-cols-2">
          <dl>
            <KeyValueRow
              label="Execution broker state"
              value={executionStatus ? executionStatus.brokerState : 'Unavailable'}
              mono={Boolean(executionStatus)}
              tone={
                executionStatus?.brokerState === 'ready'
                  ? 'ready'
                  : executionStatus?.brokerState === 'degraded'
                    ? 'warn'
                    : 'muted'
              }
            />
            <KeyValueRow
              label="Default scope policy"
              value={executionStatus ? executionStatus.defaultPolicy : 'Unavailable'}
              mono={Boolean(executionStatus)}
              tone={executionStatus ? 'ready' : 'muted'}
            />
            <KeyValueRow
              label="Host execution fallback"
              value={executionStatus ? 'Disabled (prohibited)' : 'Unavailable'}
              tone={executionStatus ? 'ready' : 'muted'}
            />
            <KeyValueRow
              label="Execution provider"
              value={executionStatus ? executionStatus.executionProviderLabel : 'Unavailable'}
              tone={executionStatus?.executionProviderState === 'available' ? 'ready' : 'muted'}
            />
            <KeyValueRow
              label="Docker provider / managed labs"
              value={
                bridge.available
                  ? `${state.providerStatus ? state.providerStatus.availability : 'Not checked'} · ${state.managedLabs.length} lab(s)`
                  : 'Unavailable'
              }
              mono={bridge.available}
              tone={
                state.providerStatus?.availability === 'available'
                  ? 'ready'
                  : 'muted'
              }
            />
            <KeyValueRow
              label="Security audit storage"
              value={
                executionStatus
                  ? `${executionStatus.auditPersistenceState} (local SQLite, non-tamper-proof)`
                  : 'Unavailable'
              }
              tone={executionStatus?.auditPersistenceState === 'ready' ? 'ready' : 'muted'}
            />
          </dl>
          <dl>
            <KeyValueRow
              label="Registered labs / targets"
              value={
                executionStatus
                  ? `${executionStatus.registeredLabsCount} / ${executionStatus.registeredTargetsCount}`
                  : 'Unavailable'
              }
              mono={Boolean(executionStatus)}
              tone={executionStatus ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Pending approvals"
              value={executionStatus ? String(executionStatus.pendingApprovalsCount) : 'Unavailable'}
              mono={Boolean(executionStatus)}
              tone={
                executionStatus && executionStatus.pendingApprovalsCount > 0 ? 'warn' : 'muted'
              }
            />
            <KeyValueRow
              label="Active supervised jobs"
              value={
                executionStatus
                  ? `${executionStatus.activeJobsCount} (limit ${executionStatus.maxConcurrentJobs})`
                  : 'Unavailable'
              }
              mono={Boolean(executionStatus)}
              tone={executionStatus ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Cleanup required"
              value={executionStatus ? String(executionStatus.cleanupRequiredCount) : 'Unavailable'}
              mono={Boolean(executionStatus)}
              tone={
                executionStatus && executionStatus.cleanupRequiredCount > 0 ? 'error' : 'muted'
              }
            />
            <KeyValueRow
              label="Recorded security audit events"
              value={executionStatus ? String(executionStatus.auditEventCount) : 'Unavailable'}
              mono={Boolean(executionStatus)}
              tone={executionStatus ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Missions (catalogue / completed)"
              value={
                bridge.available
                  ? `${state.missionCatalogue.length} loaded · ${state.missionHistory.filter((h) => h.state === 'completed').length} completed`
                  : 'Unavailable'
              }
              mono={bridge.available}
              tone={bridge.available ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Operational runs / hosts / sessions"
              value={
                bridge.available
                  ? `${state.operationalRuns.length} run(s) · ${state.discoveries?.hosts.length ?? 0} host(s) · ${state.labSessions.filter((s) => s.state === 'active').length} session(s)`
                  : 'Unavailable'
              }
              mono={bridge.available}
              tone={bridge.available ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Defensive events / alerts / cases"
              value={
                bridge.available && state.defensiveOverview
                  ? `${state.defensiveOverview.totalEvents} event(s) · ${state.defensiveOverview.openAlertsCount} open alert(s) · ${state.defensiveOverview.openInvestigationsCount} open case(s)`
                  : 'Unavailable'
              }
              mono={Boolean(bridge.available && state.defensiveOverview)}
              tone={
                state.defensiveOverview && state.defensiveOverview.highCriticalAlertsCount > 0
                  ? 'warn'
                  : bridge.available
                    ? 'default'
                    : 'muted'
              }
            />
          </dl>
        </div>
      </Panel>

      <Panel
        title="Workspace Directory"
        description="All nine approved KYJI CYBERLAB workspaces are represented below with honest Phase 6 availability. No operational metrics or live lab data are invented before their underlying engines exist."
        padded={false}
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                <th className="px-5 py-3">Workspace</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3">Phase</th>
                <th className="px-5 py-3">Scope summary</th>
                <th className="px-5 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle text-xs">
              {WORKSPACE_DEFINITIONS.map((ws) => (
                <tr
                  key={ws.id}
                  className="hover:bg-surface-elevated/60 transition-colors duration-100"
                >
                  <td className="px-5 py-3 font-medium text-text-primary whitespace-nowrap">
                    {ws.label}
                  </td>
                  <td className="px-5 py-3 whitespace-nowrap">
                    <StatusText availability={ws.availability} />
                  </td>
                  <td className="px-5 py-3 font-mono tabular-nums text-text-secondary whitespace-nowrap">
                    Phase {ws.targetPhase}
                  </td>
                  <td className="px-5 py-3 text-text-secondary max-w-md leading-relaxed">
                    {ws.summary}
                  </td>
                  <td className="px-5 py-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onNavigate(ws.id as WorkspaceId)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:text-blue-300 transition-colors"
                    >
                      <span>
                        {ws.id === 'command-centre'
                          ? 'Current'
                          : ws.availability === 'available'
                            ? 'Open'
                            : 'Inspect'}
                      </span>
                      <ArrowRight className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="rounded-lg border border-border-subtle bg-surface px-5 py-4 text-xs text-text-secondary leading-relaxed">
        <span className="font-medium text-text-primary">No fabricated telemetry:</span>{' '}
        Container metrics, provider states, lab counts, mission records, operational runs, discovered
        hosts, security events, detection alerts, and investigation records are shown only when read
        from local SQLite or the live Docker CLI. Fixture-only missions and defensive training packs
        are explicitly labelled as controlled training data. Packet capture, digital forensics, AI
        assistance, and exportable reports remain absent until Phase 8+.
      </div>
    </div>
  );
}
