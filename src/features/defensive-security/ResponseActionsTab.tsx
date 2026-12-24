import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import type {
  DefensiveSourceType,
  ResponseActionTicket,
  ResponseActionType,
} from '@shared/contracts/defensive';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';

export interface ResponseActionsTabProps {
  readonly state: DesktopState;
  readonly selectedLabId: string;
  readonly selectedTargetId: string;
}

export function ResponseActionsTab({
  state,
  selectedLabId,
  selectedTargetId,
}: ResponseActionsTabProps) {
  const [selectedAction, setSelectedAction] = useState<ResponseActionType>('inspect-target-state');
  const [rationale, setRationale] = useState('');
  const [servicePort, setServicePort] = useState<number>(80);
  const [sourceType, setSourceType] = useState<DefensiveSourceType>('linux-auth-log');
  const [pendingTicket, setPendingTicket] = useState<ResponseActionTicket | null>(null);

  const selectedCapability = state.responseCapabilities.find((c) => c.action === selectedAction);
  const canRequest =
    Boolean(selectedLabId && selectedTargetId) &&
    rationale.trim().length >= 4 &&
    selectedCapability?.availability === 'available' &&
    state.busyAction === null;

  const handleRequest = async () => {
    if (!canRequest) return;
    const invId =
      state.activeInvestigation && state.activeInvestigation.labId === selectedLabId
        ? state.activeInvestigation.id
        : undefined;
    const ticket = await state.requestResponseAction({
      labId: selectedLabId,
      targetId: selectedTargetId,
      action: selectedAction,
      rationale: rationale.trim(),
      ...(invId ? { investigationId: invId } : {}),
      ...(selectedAction === 'recheck-service' ? { servicePort } : {}),
      ...(selectedAction === 'collect-targeted-logs' ? { sourceType } : {}),
    });
    if (ticket) {
      setPendingTicket(ticket);
    }
  };

  const handleConfirm = async (decision: 'grant' | 'deny') => {
    if (!pendingTicket) return;
    await state.confirmResponseAction({
      actionRecordId: pendingTicket.actionRecordId,
      jobId: pendingTicket.jobId,
      approvalId: pendingTicket.approvalId,
      decision,
    });
    setPendingTicket(null);
    if (decision === 'grant') {
      setRationale('');
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel
          title="Bounded Response Capabilities"
          description="Zero autonomous remediation. Every action runs strictly on an owned KYJI lab target with explicit single-use Execution Broker approval and post-execution verification."
          padded={false}
        >
          <div className="divide-y divide-border-subtle text-xs">
            {state.responseCapabilities.map((cap) => {
              const isSelected = selectedAction === cap.action;
              return (
                <button
                  key={cap.action}
                  type="button"
                  onClick={() => setSelectedAction(cap.action)}
                  className={`w-full text-left px-5 py-3.5 transition-colors ${
                    isSelected ? 'bg-surface-elevated' : 'hover:bg-surface-elevated/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-text-primary">{cap.displayName}</span>
                    <span
                      className={`font-mono ${
                        cap.availability === 'available'
                          ? 'text-status-ready'
                          : 'text-status-unavailable'
                      }`}
                    >
                      {cap.availability} · {cap.riskLevel}
                    </span>
                  </div>
                  <p className="mt-1 text-text-secondary leading-relaxed">{cap.description}</p>
                  <p className="mt-1 text-[11px] text-text-muted">{cap.reason}</p>
                </button>
              );
            })}
          </div>
        </Panel>

        <Panel
          title="Request &amp; Approve Response Action"
          description="Two-step execution boundary: request ticket, inspect expected effect & target identity revision, then approve once or deny."
        >
          <div className="space-y-4 text-xs">
            {!selectedLabId || !selectedTargetId ? (
              <p className="text-status-scheduled">
                Select a managed lab and target container in the Defensive Scope header above to
                request bounded response actions.
              </p>
            ) : (
              <>
                {selectedAction === 'recheck-service' && (
                  <label className="block space-y-1">
                    <span className="text-text-secondary">Allowlisted Service Port</span>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={servicePort}
                      onChange={(e) => setServicePort(Number(e.target.value))}
                      className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                    />
                  </label>
                )}

                {selectedAction === 'collect-targeted-logs' && (
                  <label className="block space-y-1">
                    <span className="text-text-secondary">Targeted Source</span>
                    <select
                      value={sourceType}
                      onChange={(e) => setSourceType(e.target.value as DefensiveSourceType)}
                      className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                    >
                      <option value="linux-auth-log">linux-auth-log</option>
                      <option value="linux-syslog">linux-syslog</option>
                      <option value="ssh-auth-events">ssh-auth-events</option>
                      <option value="process-snapshot">process-snapshot</option>
                      <option value="network-connections">network-connections</option>
                      <option value="dns-activity">dns-activity</option>
                      <option value="http-access-log">http-access-log</option>
                      <option value="webapp-security-log">webapp-security-log</option>
                      <option value="service-logs">service-logs</option>
                    </select>
                  </label>
                )}

                <label className="block space-y-1">
                  <span className="text-text-secondary">Response Rationale (min 4 characters)</span>
                  <textarea
                    rows={3}
                    value={rationale}
                    onChange={(e) => setRationale(e.target.value)}
                    placeholder="Document why this bounded response action is warranted..."
                    className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                  />
                </label>

                <Button
                  variant="primary"
                  size="sm"
                  disabled={!canRequest}
                  onClick={() => void handleRequest()}
                >
                  Request approval ticket
                </Button>
              </>
            )}

            {pendingTicket && (
              <div className="rounded-md border border-amber-700/60 bg-surface-elevated p-4 space-y-2">
                <div className="flex items-center gap-1.5 font-medium text-status-scheduled">
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  <span>Single-Use Response Approval Required</span>
                </div>
                <p className="text-text-primary">{pendingTicket.expectedEffect}</p>
                <p className="font-mono text-[11px] text-text-muted">
                  Lab: {pendingTicket.labName} · Target: {pendingTicket.targetName} · Rev{' '}
                  {pendingTicket.topologyRevision}/{pendingTicket.targetIdentityRevision} · Risk{' '}
                  {pendingTicket.riskLevel} · Expires {formatTimestamp(pendingTicket.expiresAt)}
                </p>
                <div className="flex items-center gap-2 pt-1">
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={state.busyAction !== null}
                    onClick={() => void handleConfirm('grant')}
                  >
                    Approve &amp; Execute Once
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={state.busyAction !== null}
                    onClick={() => void handleConfirm('deny')}
                  >
                    Deny
                  </Button>
                </div>
              </div>
            )}
          </div>
        </Panel>
      </div>

      <Panel
        title={`Response Action Log (${state.responseActions.length})`}
        description="Every requested, denied, completed, or failed response action with post-execution state verification."
        padded={false}
      >
        {state.responseActions.length === 0 ? (
          <p className="px-5 py-5 text-xs text-text-muted">No defensive response actions recorded.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-3">Action</th>
                  <th className="px-5 py-3">Status</th>
                  <th className="px-5 py-3">Verified</th>
                  <th className="px-5 py-3">Rationale &amp; Verification Detail</th>
                  <th className="px-5 py-3">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {state.responseActions.map((act) => (
                  <tr key={act.id}>
                    <td className="px-5 py-3 font-mono text-text-primary whitespace-nowrap">
                      {act.action}
                    </td>
                    <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                      {act.status} ({act.executionTruth})
                    </td>
                    <td className="px-5 py-3 font-mono whitespace-nowrap">
                      {act.resultingStateVerified ? 'verified' : 'unverified'}
                    </td>
                    <td className="px-5 py-3 text-text-secondary max-w-lg">
                      <div>{act.rationale}</div>
                      {(act.verificationDetail || act.errorMessage) && (
                        <div className="text-[11px] text-text-muted mt-0.5">
                          {act.verificationDetail ?? act.errorMessage}
                        </div>
                      )}
                    </td>
                    <td className="px-5 py-3 text-text-muted whitespace-nowrap">
                      {formatTimestamp(act.createdAt)}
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
