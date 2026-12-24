import { Network } from 'lucide-react';
import type { ForensicCaseDetail } from '@shared/contracts/forensics';
import { Panel } from '@/components/ui/Panel';
import { formatBytes } from '@/services/desktop-client';

export interface NetworkForensicsTabProps {
  readonly caseDetail: ForensicCaseDetail;
}

export function NetworkForensicsTab({ caseDetail }: NetworkForensicsTabProps) {
  const { captures, sessions } = caseDetail;

  if (captures.length === 0) {
    return (
      <Panel
        title="Network Forensics & Packet Captures"
        description="Zero-dependency PCAP and PCAPNG dissection with DNS, HTTP metadata, and TLS ClientHello SNI reconstruction."
      >
        <div className="flex items-center gap-2 text-xs text-text-muted">
          <Network className="w-4 h-4" />
          <span>No parsed packet captures in this case yet. Import a .pcap/.pcapng file or load a case pack containing packet captures.</span>
        </div>
      </Panel>
    );
  }

  // Deterministic circular SVG layout strictly from observed hosts & sessions
  const allHosts = Array.from(new Set(captures.flatMap((c) => c.observedHosts))).slice(0, 12);
  const cx = 240;
  const cy = 130;
  const radius = 92;
  const nodePos = new Map<string, { x: number; y: number }>();
  allHosts.forEach((ip, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(allHosts.length, 1) - Math.PI / 2;
    nodePos.set(ip, {
      x: Math.round(cx + radius * Math.cos(angle)),
      y: Math.round(cy + radius * Math.sin(angle)),
    });
  });

  const edges = sessions
    .filter((s) => nodePos.has(s.srcIp) && nodePos.has(s.dstIp) && s.srcIp !== s.dstIp)
    .slice(0, 30);

  return (
    <div className="space-y-6">
      {captures.map((cap) => {
        const totalProto = Math.max(
          Object.values(cap.protocolCounts).reduce((sum, n) => sum + n, 0),
          1,
        );
        return (
          <Panel
            key={cap.id}
            title={`Capture ${cap.id.slice(0, 12)} (${cap.format.toUpperCase()})`}
            description={`Link: ${cap.linkTypeLabel} · Parsed ${cap.parsedPackets}/${cap.totalPackets} packets · ${formatBytes(cap.totalBytes)} · Sessions: ${cap.sessionCount} · Unsupported: ${cap.unsupportedCount}${cap.truncated ? ' · Truncated at safety cap' : ''}`}
          >
            <div className="space-y-4 text-xs">
              <div className="space-y-2">
                {Object.entries(cap.protocolCounts).map(([proto, count]) => (
                  <div key={proto} className="flex items-center gap-3">
                    <span className="w-16 font-mono text-text-secondary">{proto}</span>
                    <div className="flex-1 h-2 rounded bg-canvas overflow-hidden">
                      <div
                        className="h-full bg-accent-strong"
                        style={{ width: `${Math.max(2, Math.round((count / totalProto) * 100))}%` }}
                      />
                    </div>
                    <span className="w-12 text-right font-mono text-text-muted">{count}</span>
                  </div>
                ))}
              </div>
              {cap.limitations && (
                <p className="text-[11px] text-text-muted border-t border-border-subtle pt-2">
                  Limitations: {cap.limitations}
                </p>
              )}
            </div>
          </Panel>
        );
      })}

      {allHosts.length > 0 && (
        <Panel
          title="Observed Communication Graph"
          description="Generated strictly from parsed capture endpoints. No inferred hosts or external geolocation."
        >
          <div className="overflow-x-auto">
            <svg viewBox="0 0 480 260" className="w-full max-w-2xl h-auto mx-auto" role="img" aria-label="Observed packet capture host communication graph">
              {edges.map((e) => {
                const a = nodePos.get(e.srcIp)!;
                const b = nodePos.get(e.dstIp)!;
                return (
                  <line
                    key={e.id}
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke="#3b82f6"
                    strokeOpacity={0.55}
                    strokeWidth={Math.min(4, 1 + Math.log2(Math.max(1, e.packetCount)))}
                  />
                );
              })}
              {allHosts.map((ip) => {
                const p = nodePos.get(ip)!;
                return (
                  <g key={ip}>
                    <circle cx={p.x} cy={p.y} r={14} fill="#161b22" stroke="#60a5fa" strokeWidth={1.5} />
                    <text
                      x={p.x}
                      y={p.y + 26}
                      textAnchor="middle"
                      fill="#e5e7eb"
                      fontSize={10}
                      fontFamily="monospace"
                    >
                      {ip}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </Panel>
      )}

      <Panel
        title={`Reconstructed Sessions (${sessions.length})`}
        description="Flow-level metadata extracted from packet headers. Encrypted TLS application payloads remain opaque."
        padded={false}
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-text-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">Proto</th>
                <th className="px-4 py-2.5 font-medium">Source</th>
                <th className="px-4 py-2.5 font-medium">Destination</th>
                <th className="px-4 py-2.5 font-medium">Pkts / Bytes</th>
                <th className="px-4 py-2.5 font-medium">Protocol Metadata &amp; Observations</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {sessions.map((s) => (
                <tr key={s.id} className="hover:bg-surface-hover/50">
                  <td className="px-4 py-2.5 font-mono text-text-primary">{s.protocol}</td>
                  <td className="px-4 py-2.5 font-mono text-text-secondary whitespace-nowrap">
                    {s.srcIp}
                    {s.srcPort !== null ? `:${s.srcPort}` : ''}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-text-secondary whitespace-nowrap">
                    {s.dstIp}
                    {s.dstPort !== null ? `:${s.dstPort}` : ''}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-text-muted whitespace-nowrap">
                    {s.packetCount} / {formatBytes(s.byteCount)}
                  </td>
                  <td className="px-4 py-2.5 space-y-1">
                    {s.dnsQueries.length > 0 && (
                      <div className="font-mono text-[11px] text-text-primary">
                        DNS Q: {s.dnsQueries.join(', ')}
                      </div>
                    )}
                    {s.dnsAnswers.length > 0 && (
                      <div className="font-mono text-[11px] text-text-secondary">
                        DNS A: {s.dnsAnswers.join(', ')}
                      </div>
                    )}
                    {s.httpSummaries.length > 0 && (
                      <div className="font-mono text-[11px] text-text-primary">
                        HTTP: {s.httpSummaries.join(' | ')}
                      </div>
                    )}
                    {s.tlsSni.length > 0 && (
                      <div className="font-mono text-[11px] text-text-primary">
                        TLS {s.tlsVersions.join('/')} SNI: {s.tlsSni.join(', ')}
                      </div>
                    )}
                    {s.tcpFlags.length > 0 && (
                      <div className="text-[11px] text-text-muted">Flags: {s.tcpFlags.join(', ')}</div>
                    )}
                    {s.observations.map((obs, idx) => (
                      <div key={idx} className="text-[11px] text-amber-400">
                        {obs}
                      </div>
                    ))}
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
