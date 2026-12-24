import { useCallback, useEffect, useState } from 'react';
import { Pause, Play, RefreshCw, ShieldAlert, Square, Trash2 } from 'lucide-react';
import type {
  EnvironmentActionTicket,
  EnvironmentDetail,
  EnvironmentLifecycleAction,
  EnvironmentSummary,
} from '@shared/contracts/environments';
import type { DesktopBridgeStatus } from '@/services/desktop-client';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { EmptyState, UnavailableState } from '@/components/ui/StatePanel';
import { KeyValueRow } from '@/components/ui/StatusText';

export interface EnvironmentsTabProps {
  readonly bridge: DesktopBridgeStatus;
  readonly selectedEnvId: string | null;
  readonly onSelectEnv: (id: string | null) => void;
  readonly onOpenTemplates: () => void;
  readonly onFeedback: (kind: 'success' | 'error', message: string) => void;
  readonly refreshTick: number;
}

function stateTone(state: EnvironmentSummary['state']): string {
  switch (state) {
    case 'ready':
      return 'text-status-ready';
    case 'provisioning':
    case 'stopping':
    case 'partially-provisioned':
    case 'degraded':
      return 'text-status-warn';
    case 'failed':
    case 'cleanup-required':
    case 'recovery-required':
      return 'text-status-unavailable';
    default:
      return 'text-text-secondary';
  }
}

export function EnvironmentsTab({
  bridge,
  selectedEnvId,
  onSelectEnv,
  onOpenTemplates,
  onFeedback,
  refreshTick,
}: EnvironmentsTabProps) {
  const [environments, setEnvironments] = useState<EnvironmentSummary[]>([]);
  const [detail, setDetail] = useState<EnvironmentDetail | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [pendingTicket, setPendingTicket] = useState<EnvironmentActionTicket | null>(null);

  const loadList = useCallback(async () => {
    if (!bridge.available) return;
    setBusy('list');
    try {
      const res = await bridge.api.listEnvironments();
      if (res.ok) {
        setEnvironments(res.data);
        if (!selectedEnvId && res.data.length > 0) {
          onSelectEnv(res.data[0]!.id);
        }
      } else {
        onFeedback('error', res.error.message);
      }
    } finally {
      setBusy(null);
    }
  }, [bridge, onFeedback, onSelectEnv, selectedEnvId]);

  const loadDetail = useCallback(
    async (envId: string) => {
      if (!bridge.available) return;
      const res = await bridge.api.getEnvironmentDetail({ environmentId: envId });
      if (res.ok) {
        setDetail(res.data);
      }
    },
    [bridge],
  );

  useEffect(() => {
    void loadList();
  }, [loadList, refreshTick]);

  useEffect(() => {
    if (selectedEnvId) {
      void loadDetail(selectedEnvId);
    } else {
      setDetail(null);
    }
  }, [selectedEnvId, loadDetail, refreshTick]);

  const requestAction = async (
    environmentId: string,
    action: EnvironmentLifecycleAction,
    targetId?: string,
  ) => {
    if (!bridge.available) return;
    setBusy(`req:${action}`);
    try {
      const res = await bridge.api.requestEnvironmentAction({
        environmentId,
        action,
        ...(targetId ? { targetId } : {}),
      });
      if (!res.ok) {
        onFeedback('error', res.error.message);
        return;
      }
      setPendingTicket(res.data);
    } finally {
      setBusy(null);
    }
  };

  const confirmAction = async (decision: 'grant' | 'deny') => {
    if (!bridge.available || !pendingTicket) return;
    setBusy('confirm');
    try {
      const res = await bridge.api.confirmEnvironmentAction({
        environmentId: pendingTicket.environmentId,
        jobId: pendingTicket.jobId,
        approvalId: pendingTicket.approvalId,
        decision,
        reason: decision === 'deny' ? 'User declined in Lab Manager.' : undefined,
      });
      setPendingTicket(null);
      if (!res.ok) {
        onFeedback('error', res.error.message);
        return;
      }
      onFeedback(res.data.decision === 'granted' ? 'success' : 'error', res.data.message);
      await loadList();
      await loadDetail(pendingTicket.environmentId);
    } finally {
      setBusy(null);
    }
  };

  if (!bridge.available) {
    return (
      <UnavailableState
        title="Desktop IPC unavailable — browser preview"
        description={bridge.reason}
        detail="Multi-host environment orchestration requires the Electron desktop runtime."
      />
    );
  }

  return (
    <div className="space-y-6">
      {pendingTicket && (
        <Panel
          title="Confirm Environment Lifecycle Action"
          description="Single-use Execution Broker authorization required before mutating containers or networks."
        >
          <div className="space-y-4">
            <dl className="divide-y divide-border-subtle">
              <KeyValueRow label="Environment" value={pendingTicket.environmentName} />
              <KeyValueRow label="Action" value={pendingTicket.action} />
              <KeyValueRow label="Risk Level" value={pendingTicket.riskLevel} />
              <KeyValueRow label="Topology Revision" value={`rev ${pendingTicket.topologyRevision}`} />
              <KeyValueRow label="Resources" value={pendingTicket.resourceSummary} />
              <KeyValueRow label="Expected Effect" value={pendingTicket.expectedEffect} />
              <KeyValueRow label="Expires" value={formatTimestamp(pendingTicket.expiresAt)} />
            </dl>
            <div className="flex flex-wrap items-center gap-3">
              <Button
                variant="primary"
                size="sm"
                disabled={busy === 'confirm'}
                onClick={() => void confirmAction('grant')}
              >
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Approve & Execute</span>
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={busy === 'confirm'}
                onClick={() => void confirmAction('deny')}
              >
                Deny
              </Button>
            </div>
          </div>
        </Panel>
      )}

      <Panel
        title="Multi-Host Environments"
        description="Coordinated Linux environments spanning multiple isolated internal Docker segments with explicit ownership tracking."
        actions={
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={onOpenTemplates}>
              New from template
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={busy === 'list'}
              onClick={() => void loadList()}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Refresh</span>
            </Button>
          </div>
        }
      >
        {environments.length === 0 ? (
          <EmptyState
            title="No multi-host environments yet"
            description="Instantiate one of the six validated starter templates to plan a segmented multi-host Linux lab."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-subtle text-text-muted">
                <tr>
                  <th className="py-2 pr-4 font-medium">Name</th>
                  <th className="py-2 pr-4 font-medium">State</th>
                  <th className="py-2 pr-4 font-medium">Topology</th>
                  <th className="py-2 pr-4 font-medium">Segments / Targets</th>
                  <th className="py-2 pr-4 font-medium">Est. RAM / CPU</th>
                  <th className="py-2 font-medium">Rev</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {environments.map((env) => (
                  <tr
                    key={env.id}
                    className={`cursor-pointer transition-colors hover:bg-surface-elevated ${
                      selectedEnvId === env.id ? 'bg-surface-elevated' : ''
                    }`}
                    onClick={() => onSelectEnv(env.id)}
                  >
                    <td className="py-2.5 pr-4 font-medium text-text-primary">{env.name}</td>
                    <td className={`py-2.5 pr-4 font-mono ${stateTone(env.state)}`}>{env.state}</td>
                    <td className="py-2.5 pr-4 text-text-secondary">{env.verificationStatus}</td>
                    <td className="py-2.5 pr-4 text-text-secondary">
                      {env.networkCount} net / {env.targetCount} host
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-text-secondary">
                      {env.resourceEstimate.totalMemoryMb} MB / {env.resourceEstimate.totalCpuCores} CPU
                    </td>
                    <td className="py-2.5 font-mono text-text-muted">r{env.topologyRevision}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {detail && (
        <Panel
          title={detail.name}
          description={detail.description || 'Isolated multi-host Linux environment.'}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={busy !== null}
                onClick={() => void requestAction(detail.id, 'provision')}
              >
                Provision
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={busy !== null}
                onClick={() => void requestAction(detail.id, 'start')}
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Start</span>
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={busy !== null}
                onClick={() => void requestAction(detail.id, 'pause')}
              >
                <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Pause</span>
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={busy !== null}
                onClick={() => void requestAction(detail.id, 'resume')}
              >
                Resume
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={busy !== null}
                onClick={() => void requestAction(detail.id, 'stop')}
              >
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Stop</span>
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={busy !== null}
                onClick={() => void requestAction(detail.id, 'remove')}
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Remove</span>
              </Button>
            </div>
          }
        >
          <div className="space-y-4">
            <dl className="grid grid-cols-1 gap-x-8 md:grid-cols-2">
              <KeyValueRow label="Lifecycle State" value={detail.state} />
              <KeyValueRow label="Topology Verification" value={detail.verificationStatus} />
              <KeyValueRow label="Template" value={detail.templateId ? `${detail.templateId} v${detail.templateVersion}` : 'Custom'} />
              <KeyValueRow label="Last Verified" value={detail.lastVerifiedAt ? formatTimestamp(detail.lastVerifiedAt) : 'Not verified'} />
            </dl>
            {detail.lastError && (
              <p className="rounded border border-red-900/50 bg-surface px-3 py-2 text-xs text-status-unavailable">
                {detail.lastError}
              </p>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border-subtle text-text-muted">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Target</th>
                    <th className="py-2 pr-4 font-medium">Role</th>
                    <th className="py-2 pr-4 font-medium">Image (no auto-pull)</th>
                    <th className="py-2 pr-4 font-medium">Multi-Homed</th>
                    <th className="py-2 pr-4 font-medium">Health</th>
                    <th className="py-2 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {detail.targets.map((target) => (
                    <tr key={target.targetId}>
                      <td className="py-2 pr-4 font-medium text-text-primary">{target.name}</td>
                      <td className="py-2 pr-4 text-text-secondary">{target.role}</td>
                      <td className="py-2 pr-4 font-mono text-text-secondary">{target.imageReference}</td>
                      <td className="py-2 pr-4 text-text-secondary">
                        {target.multiHomedAuthorized ? 'Authorized (max 2)' : 'Single segment'}
                      </td>
                      <td className="py-2 pr-4 font-mono text-text-secondary">{target.healthStatus}</td>
                      <td className="py-2">
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={!target.providerRef || busy !== null}
                          onClick={() => void requestAction(detail.id, 'restart-target', target.targetId)}
                        >
                          Restart
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}
