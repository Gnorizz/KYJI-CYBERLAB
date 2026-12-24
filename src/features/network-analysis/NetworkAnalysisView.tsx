import { RefreshCw } from 'lucide-react';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';

export interface NetworkAnalysisViewProps {
  readonly state: DesktopState;
}

export function NetworkAnalysisView({ state }: NetworkAnalysisViewProps) {
  const { bridge, managedLabs, discoveries, operationalRuns } = state;
  const hosts = discoveries?.hosts ?? [];
  const services = discoveries?.services ?? [];
  const netRuns = operationalRuns.filter(
    (r) => r.toolId === 'network-discovery' || r.toolId === 'service-enumeration',
  );

  return (
    <div className="space-y-6">
      <header className="space-y-2 border-b border-border-subtle pb-5">
        <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
          <span>Phase 5 — Topology &amp; Discovery View</span>
          <span aria-hidden="true">·</span>
          <span>Packet capture / PCAP deferred to Phase 8</span>
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
          Network Analysis
        </h1>
        <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
          Displays isolated lab topology records, discovered hosts, and observed services strictly
          from real persisted operations in SQLite. Zero fabricated network graphs or simulated
          traffic counters.
        </p>
      </header>

      {!bridge.available && (
        <UnavailableState
          title="Desktop IPC unavailable — browser preview"
          description={bridge.reason}
          detail="Persisted topology, discovered hosts, and observed services require the Electron desktop runtime."
        />
      )}

      {bridge.available && (
        <>
          <Panel
            title="Isolated Lab Topology Summary"
            description="Authoritative managed labs configured in local SQLite."
            actions={
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void state.refreshDiscoveries()}
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Refresh observations</span>
              </Button>
            }
            padded={false}
          >
            {managedLabs.length === 0 ? (
              <p className="px-5 py-4 text-xs text-text-muted">
                No managed labs registered yet. Create a lab in Lab Manager to view isolated subnet
                topology.
              </p>
            ) : (
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border-subtle text-text-muted">
                    <th className="px-5 py-2.5">Lab</th>
                    <th className="px-5 py-2.5">Subnet</th>
                    <th className="px-5 py-2.5">State</th>
                    <th className="px-5 py-2.5">Targets</th>
                    <th className="px-5 py-2.5">Verification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {managedLabs.map((lab) => (
                    <tr key={lab.id}>
                      <td className="px-5 py-2.5 font-medium text-text-primary">{lab.name}</td>
                      <td className="px-5 py-2.5 font-mono text-text-secondary">
                        {lab.network?.subnetCidr ?? 'unassigned'}
                      </td>
                      <td className="px-5 py-2.5 font-mono text-text-secondary">
                        {lab.lifecycleState}
                      </td>
                      <td className="px-5 py-2.5 font-mono text-text-secondary">
                        {lab.targetCount}
                      </td>
                      <td className="px-5 py-2.5 font-mono text-text-secondary">
                        {lab.verificationStatus}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel title={`Discovered Hosts (${hosts.length})`} padded={false}>
              {hosts.length === 0 ? (
                <p className="px-5 py-4 text-xs text-text-muted">
                  No discovered hosts recorded yet. Run Network Discovery in Offensive Security against
                  a running isolated lab.
                </p>
              ) : (
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-border-subtle text-text-muted">
                      <th className="px-4 py-2.5">IP Address</th>
                      <th className="px-4 py-2.5">ICMP Probe Outcome</th>
                      <th className="px-4 py-2.5">Method</th>
                      <th className="px-4 py-2.5">Observed</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle font-mono">
                    {hosts.map((h) => (
                      <tr key={h.id}>
                        <td className="px-4 py-2.5 text-text-primary">{h.ipAddress}</td>
                        <td
                          className={`px-4 py-2.5 ${
                            h.probeOutcome === 'icmp-response-received'
                              ? 'text-status-ready'
                              : h.probeOutcome === 'probe-dependency-missing' ||
                                  h.probeOutcome === 'probe-execution-failed'
                                ? 'text-status-unavailable'
                                : 'text-text-secondary'
                          }`}
                        >
                          {h.probeOutcome === 'no-icmp-response' ||
                          h.probeOutcome === 'probe-timed-out'
                            ? `${h.probeOutcome} (inconclusive)`
                            : h.probeOutcome}
                        </td>
                        <td className="px-4 py-2.5 text-text-secondary">{h.method}</td>
                        <td className="px-4 py-2.5 text-text-muted">
                          {formatTimestamp(h.observedAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Panel>

            <Panel title={`Observed Services (${services.length})`} padded={false}>
              {services.length === 0 ? (
                <p className="px-5 py-4 text-xs text-text-muted">
                  No observed services recorded yet. Run Service Enumeration in Offensive Security on
                  allowlisted ports.
                </p>
              ) : (
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-border-subtle text-text-muted">
                      <th className="px-4 py-2.5">Endpoint</th>
                      <th className="px-4 py-2.5">State</th>
                      <th className="px-4 py-2.5">Banner</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle font-mono">
                    {services.map((s) => (
                      <tr key={s.id}>
                        <td className="px-4 py-2.5 text-text-primary">
                          {s.ipAddress}:{s.port}/{s.protocol}
                        </td>
                        <td
                          className={`px-4 py-2.5 ${
                            s.state === 'open' ? 'text-status-ready' : 'text-text-muted'
                          }`}
                        >
                          {s.state}
                        </td>
                        <td className="px-4 py-2.5 text-text-secondary truncate max-w-[200px]">
                          {s.banner ?? s.serviceName ?? '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Panel>
          </div>

          <Panel
            title={`Discovery & Enumeration History (${netRuns.length})`}
            description={
              discoveries?.note ??
              'Packet capture and deep PCAP inspection remain deferred to Phase 8.'
            }
            padded={false}
          >
            {netRuns.length === 0 ? (
              <p className="px-5 py-4 text-xs text-text-muted">
                No discovery or enumeration runs recorded yet.
              </p>
            ) : (
              <div className="divide-y divide-border-subtle text-xs">
                {netRuns.map((r) => (
                  <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-3">
                    <div>
                      <span className="font-medium text-text-primary">{r.toolId}</span>
                      <span className="ml-2 text-text-secondary">{r.summary ?? r.errorMessage}</span>
                    </div>
                    <span className="font-mono text-text-muted">
                      {r.status} · {formatTimestamp(r.createdAt)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
}
