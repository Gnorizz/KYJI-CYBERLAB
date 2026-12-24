import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { EnvironmentDetail, TopologyReport } from '@shared/contracts/environments';
import type { DesktopBridgeStatus } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { EmptyState, UnavailableState } from '@/components/ui/StatePanel';

export interface TopologyTabProps {
  readonly bridge: DesktopBridgeStatus;
  readonly selectedEnvId: string | null;
  readonly onFeedback: (kind: 'success' | 'error', message: string) => void;
}

/**
 * Clean static SVG topology map driven strictly by persisted/verified state.
 * Never fabricates live connectivity or claims port-level rules are enforced firewalls.
 */
export function TopologyTab({ bridge, selectedEnvId, onFeedback }: TopologyTabProps) {
  const [detail, setDetail] = useState<EnvironmentDetail | null>(null);
  const [report, setReport] = useState<TopologyReport | null>(null);
  const [verifying, setVerifying] = useState(false);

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
    setReport(null);
  }, [loadDetail]);

  const verifyLive = async () => {
    if (!bridge.available || !selectedEnvId) return;
    setVerifying(true);
    try {
      const res = await bridge.api.verifyEnvironmentTopology({ environmentId: selectedEnvId });
      if (!res.ok) {
        onFeedback('error', res.error.message);
        return;
      }
      setReport(res.data);
      onFeedback(
        res.data.verificationStatus === 'verified' ? 'success' : 'error',
        `Topology verification result: ${res.data.verificationStatus}`,
      );
      await loadDetail();
    } finally {
      setVerifying(false);
    }
  };

  if (!bridge.available) {
    return (
      <UnavailableState
        title="Desktop IPC unavailable — browser preview"
        description={bridge.reason}
        detail="Topology inspection and live Docker attachment verification require the Electron desktop runtime."
      />
    );
  }

  if (!detail) {
    return (
      <EmptyState
        title="Select an environment first"
        description="Choose a multi-host environment from the Environments tab to view its isolated network segments and attachments."
      />
    );
  }

  const netCount = Math.max(detail.networks.length, 1);
  const laneWidth = 260;
  const svgWidth = Math.max(600, netCount * laneWidth + 60);
  const targetPositions = new Map<string, Array<{ x: number; y: number }>>();

  return (
    <div className="space-y-6">
      <Panel
        title={`Topology — ${detail.name}`}
        description={`Revision r${detail.topologyRevision} · Verification status: ${detail.verificationStatus}.`}
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={verifying}
            onClick={() => void verifyLive()}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{verifying ? 'Verifying...' : 'Verify live topology'}</span>
          </Button>
        }
      >
        <div className="space-y-4">
          <div className="overflow-x-auto rounded border border-border-subtle bg-canvas p-4">
            <svg
              width={svgWidth}
              height={320}
              viewBox={`0 0 ${svgWidth} 320`}
              role="img"
              aria-label={`Isolated network topology for ${detail.name}`}
              className="mx-auto block"
            >
              {detail.networks.map((net, idx) => {
                const x = 30 + idx * laneWidth;
                const netAttachments = detail.attachments.filter(
                  (a) => a.networkId === net.id && a.state !== 'detached',
                );
                return (
                  <g key={net.id}>
                    <rect
                      x={x}
                      y={16}
                      width={230}
                      height={284}
                      rx={6}
                      fill="#11161d"
                      stroke={net.ownershipVerified ? '#10b981' : '#334155'}
                      strokeWidth={1.5}
                      strokeDasharray={net.state === 'active' ? undefined : '5 4'}
                    />
                    <text x={x + 12} y={38} fill="#e2e8f0" fontSize={12} fontWeight={600}>
                      {net.name}
                    </text>
                    <text x={x + 12} y={54} fill="#94a3b8" fontSize={10} fontFamily="monospace">
                      {net.subnetCidr} · {net.state}
                    </text>
                    {netAttachments.map((att, aIdx) => {
                      const target = detail.targets.find((t) => t.targetId === att.targetId);
                      const ny = 76 + aIdx * 64;
                      const list = targetPositions.get(att.targetId) ?? [];
                      list.push({ x: x + 115, y: ny + 24 });
                      targetPositions.set(att.targetId, list);
                      return (
                        <g key={att.id}>
                          <rect
                            x={x + 14}
                            y={ny}
                            width={202}
                            height={48}
                            rx={4}
                            fill="#1a222c"
                            stroke={target?.multiHomedAuthorized ? '#f59e0b' : '#475569'}
                            strokeWidth={1}
                          />
                          <text x={x + 24} y={ny + 20} fill="#f8fafc" fontSize={11} fontWeight={500}>
                            {target?.name ?? att.targetId}
                          </text>
                          <text x={x + 24} y={ny + 36} fill="#94a3b8" fontSize={10} fontFamily="monospace">
                            {target?.role ?? 'host'} · {att.ipAddress}
                          </text>
                        </g>
                      );
                    })}
                  </g>
                );
              })}

              {/* Render dashed links connecting authorized multi-homed interfaces of the same target */}
              {[...targetPositions.entries()].map(([tid, pts]) => {
                if (pts.length < 2) return null;
                return (
                  <line
                    key={`mh-${tid}`}
                    x1={pts[0]!.x}
                    y1={pts[0]!.y}
                    x2={pts[1]!.x}
                    y2={pts[1]!.y}
                    stroke="#f59e0b"
                    strokeWidth={1.5}
                    strokeDasharray="4 3"
                  />
                );
              })}
            </svg>
          </div>

          <p className="text-xs text-text-muted">
            {report?.honestyNote ??
              'Solid green borders indicate live-verified internal KYJI-owned Docker segments; dashed borders reflect planned or unverified configuration. Amber dashed links mark explicitly authorized multi-homed targets (max 2 segments).'}
          </p>

          {report && report.findings.length > 0 && (
            <ul className="space-y-1 rounded border border-border-subtle bg-surface p-3 text-xs text-status-warn">
              {report.findings.map((finding, idx) => (
                <li key={idx}>• {finding}</li>
              ))}
            </ul>
          )}
        </div>
      </Panel>

      <Panel
        title="Communication Rules (Honest Enforcement)"
        description="Distinguishes enforced Docker internal segment separation from unverified L4 port design intent."
      >
        {detail.commRules.length === 0 ? (
          <p className="text-xs text-text-muted">No communication rules defined for this environment.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-subtle text-text-muted">
                <tr>
                  <th className="py-2 pr-4 font-medium">Direction</th>
                  <th className="py-2 pr-4 font-medium">Protocol / Ports</th>
                  <th className="py-2 pr-4 font-medium">Enforcement Mode</th>
                  <th className="py-2 font-medium">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {detail.commRules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="py-2 pr-4 font-mono text-text-primary">{rule.direction}</td>
                    <td className="py-2 pr-4 font-mono text-text-secondary">
                      {rule.protocol} {rule.ports.length > 0 ? `(${rule.ports.join(', ')})` : '(all)'}
                    </td>
                    <td
                      className={`py-2 pr-4 font-mono ${
                        rule.enforcementMode === 'docker-segment-isolation'
                          ? 'text-status-ready'
                          : 'text-status-warn'
                      }`}
                    >
                      {rule.enforcementMode}
                    </td>
                    <td className="py-2 text-text-secondary">{rule.description}</td>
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
