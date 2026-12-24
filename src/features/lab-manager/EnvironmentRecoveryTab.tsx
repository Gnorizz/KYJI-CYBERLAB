import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { EnvironmentDetail } from '@shared/contracts/environments';
import type { DesktopBridgeStatus } from '@/services/desktop-client';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { EmptyState, UnavailableState } from '@/components/ui/StatePanel';

export interface EnvironmentRecoveryTabProps {
  readonly bridge: DesktopBridgeStatus;
  readonly selectedEnvId: string | null;
  readonly onFeedback: (kind: 'success' | 'error', message: string) => void;
  readonly onReconciled: () => void;
}

export function EnvironmentRecoveryTab({
  bridge,
  selectedEnvId,
  onFeedback,
  onReconciled,
}: EnvironmentRecoveryTabProps) {
  const [detail, setDetail] = useState<EnvironmentDetail | null>(null);
  const [busy, setBusy] = useState(false);

  const loadDetail = useCallback(async () => {
    if (!bridge.available || !selectedEnvId) {
      setDetail(null);
      return;
    }
    const res = await bridge.api.getEnvironmentDetail({ environmentId: selectedEnvId });
    if (res.ok) {
      setDetail(res.data);
    }
  }, [bridge, selectedEnvId]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  const reconcile = async () => {
    if (!bridge.available) return;
    setBusy(true);
    try {
      const res = await bridge.api.reconcileEnvironments();
      if (!res.ok) {
        onFeedback('error', res.error.message);
        return;
      }
      onFeedback(
        'success',
        `Reconciled ${res.data.checked} environment(s); flagged ${res.data.flaggedForRecovery} for recovery.`,
      );
      onReconciled();
      await loadDetail();
    } finally {
      setBusy(false);
    }
  };

  if (!bridge.available) {
    return (
      <UnavailableState
        title="Desktop IPC unavailable — browser preview"
        description={bridge.reason}
        detail="Environment reconciliation and run history require the Electron desktop runtime."
      />
    );
  }

  return (
    <div className="space-y-6">
      <Panel
        title="Environment Reconciliation & Recovery"
        description="Flags interrupted provisioning/stopping runs without ever deleting unowned resources or auto-restarting containers."
        actions={
          <Button variant="secondary" size="sm" disabled={busy} onClick={() => void reconcile()}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{busy ? 'Reconciling...' : 'Reconcile environments'}</span>
          </Button>
        }
      >
        {!detail ? (
          <EmptyState
            title="No environment selected"
            description="Select an environment on the Environments tab to review provisioning runs and revision history."
          />
        ) : (
          <div className="space-y-6">
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-muted">
                Provisioning & Lifecycle Runs
              </h3>
              {detail.provisioningRuns.length === 0 ? (
                <p className="text-xs text-text-muted">No lifecycle runs recorded yet.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-border-subtle text-text-muted">
                      <tr>
                        <th className="py-2 pr-4 font-medium">Action</th>
                        <th className="py-2 pr-4 font-medium">Status</th>
                        <th className="py-2 pr-4 font-medium">Steps</th>
                        <th className="py-2 pr-4 font-medium">Rollback</th>
                        <th className="py-2 font-medium">Started</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border-subtle">
                      {detail.provisioningRuns.map((run) => (
                        <tr key={run.id}>
                          <td className="py-2 pr-4 font-mono text-text-primary">{run.action}</td>
                          <td className="py-2 pr-4 font-mono text-text-secondary">{run.status}</td>
                          <td className="py-2 pr-4 font-mono text-text-secondary">
                            {run.completedSteps}/{run.totalSteps}
                          </td>
                          <td className="py-2 pr-4 font-mono text-text-secondary">{run.rollbackStatus}</td>
                          <td className="py-2 text-text-muted">{formatTimestamp(run.startedAt)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-muted">
                Topology & Config Revision History
              </h3>
              <ul className="divide-y divide-border-subtle text-xs">
                {detail.revisions.map((rev) => (
                  <li key={rev.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <div>
                      <span className="mr-2 font-mono text-text-muted">r{rev.revision}</span>
                      <span className="text-text-primary">{rev.summary}</span>
                    </div>
                    <span className="text-text-muted">{formatTimestamp(rev.createdAt)}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
