import { useState, type ChangeEvent } from 'react';
import { ShieldCheck, Upload, Database, Link2, Lock, AlertTriangle } from 'lucide-react';
import {
  FORENSIC_LIMITS,
  type AcquisitionTicket,
  type ForensicCaseDetail,
} from '@shared/contracts/forensics';
import type { ManagedLabSummary } from '@shared/contracts/range';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { formatBytes, formatTimestamp } from '@/services/desktop-client';

export type LiveAcquisitionKind =
  | 'system-logs'
  | 'auth-records'
  | 'process-observations'
  | 'network-connections'
  | 'dns-activity'
  | 'http-metadata'
  | 'selected-file'
  | 'bounded-pcap';

export interface EvidenceLockerTabProps {
  readonly caseDetail: ForensicCaseDetail;
  readonly labs: readonly ManagedLabSummary[];
  readonly busy: boolean;
  readonly onVerifyIntegrity: (evidenceId: string) => Promise<void>;
  readonly onAnalyze: (evidenceId: string) => Promise<void>;
  readonly onParseCapture: (evidenceId: string) => Promise<void>;
  readonly onImportFile: (payload: { filename: string; contentBase64: string; limitations?: string }) => Promise<void>;
  readonly onImportPlatformRefs: (sourceKind: 'phase5-operations' | 'phase6-defensive') => Promise<void>;
  readonly onRequestAcquisition: (input: {
    labId: string;
    targetId: string;
    kind: LiveAcquisitionKind;
    requestedPath?: string;
    captureDurationSec?: number;
    captureMaxPackets?: number;
  }) => Promise<AcquisitionTicket | null>;
  readonly onConfirmAcquisition: (ticket: AcquisitionTicket, decision: 'grant' | 'deny') => Promise<void>;
  readonly onReportError: (msg: string) => void;
}

const ACQUISITION_KINDS: ReadonlyArray<{ id: LiveAcquisitionKind; label: string }> = [
  { id: 'system-logs', label: 'System logs' },
  { id: 'auth-records', label: 'Authentication records' },
  { id: 'process-observations', label: 'Process observations' },
  { id: 'network-connections', label: 'Network connections' },
  { id: 'dns-activity', label: 'DNS configuration & cache notes' },
  { id: 'http-metadata', label: 'HTTP metadata logs' },
  { id: 'selected-file', label: 'Selected container file (allowlist)' },
  { id: 'bounded-pcap', label: 'Bounded packet capture (tcpdump)' },
];

export function EvidenceLockerTab({
  caseDetail,
  labs,
  busy,
  onVerifyIntegrity,
  onAnalyze,
  onParseCapture,
  onImportFile,
  onImportPlatformRefs,
  onRequestAcquisition,
  onConfirmAcquisition,
  onReportError,
}: EvidenceLockerTabProps) {
  const [acqLabId, setAcqLabId] = useState<string>(caseDetail.summary.labId ?? labs[0]?.id ?? '');
  const [acqTargetId, setAcqTargetId] = useState<string>('');
  const [acqKind, setAcqKind] = useState<LiveAcquisitionKind>('system-logs');
  const [acqPath, setAcqPath] = useState<string>('/var/log/syslog');
  const [acqDuration, setAcqDuration] = useState<number>(10);
  const [acqPackets, setAcqPackets] = useState<number>(100);
  const [pendingTicket, setPendingTicket] = useState<AcquisitionTicket | null>(null);

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    const isCapture = /\.(pcap|pcapng)$/i.test(file.name);
    const maxBytes = isCapture ? FORENSIC_LIMITS.maxPcapBytes : FORENSIC_LIMITS.maxEvidenceBytes;
    if (file.size > maxBytes) {
      onReportError(
        `File "${file.name}" (${formatBytes(file.size)}) exceeds the ${formatBytes(maxBytes)} intake limit.`,
      );
      return;
    }
    if (file.size === 0) {
      onReportError('Empty files cannot be ingested into the evidence locker.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const comma = result.indexOf(',');
      const base64 = comma >= 0 ? result.slice(comma + 1) : '';
      if (!base64) {
        onReportError('Failed to encode selected file for transfer.');
        return;
      }
      void onImportFile({ filename: file.name, contentBase64: base64 });
    };
    reader.onerror = () => onReportError('Failed to read selected file.');
    reader.readAsDataURL(file);
  };

  const handleRequestAcq = async () => {
    if (!acqLabId.trim() || !acqTargetId.trim()) {
      onReportError('Select a managed lab and enter an authorized target ID.');
      return;
    }
    const ticket = await onRequestAcquisition({
      labId: acqLabId.trim(),
      targetId: acqTargetId.trim(),
      kind: acqKind,
      requestedPath: acqKind === 'selected-file' ? acqPath.trim() : undefined,
      captureDurationSec: acqKind === 'bounded-pcap' ? acqDuration : undefined,
      captureMaxPackets: acqKind === 'bounded-pcap' ? acqPackets : undefined,
    });
    if (ticket) {
      setPendingTicket(ticket);
    }
  };

  const handleDecision = async (decision: 'grant' | 'deny') => {
    if (!pendingTicket) return;
    const current = pendingTicket;
    setPendingTicket(null);
    await onConfirmAcquisition(current, decision);
  };

  return (
    <div className="space-y-6">
      {pendingTicket && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Authorize Forensic Acquisition"
          className="rounded-lg border border-amber-700/60 bg-surface-elevated p-5 space-y-4"
        >
          <div className="flex items-start gap-3">
            <Lock className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1 min-w-0">
              <h3 className="text-sm font-semibold text-text-primary">
                Single-Use Approval Required — Execution Broker
              </h3>
              <p className="text-xs text-text-secondary leading-relaxed">
                {pendingTicket.expectedEffect}
              </p>
              <div className="flex flex-wrap gap-x-4 gap-y-1 pt-2 text-[11px] font-mono text-text-muted">
                <span>lab={pendingTicket.labId}</span>
                <span>target={pendingTicket.targetId}</span>
                <span>kind={pendingTicket.kind}</span>
                <span>risk={pendingTicket.riskLevel}</span>
                <span>expires={formatTimestamp(pendingTicket.expiresAt)}</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="primary" size="sm" disabled={busy} onClick={() => void handleDecision('grant')}>
              Grant &amp; Execute Acquisition
            </Button>
            <Button variant="danger" size="sm" disabled={busy} onClick={() => void handleDecision('deny')}>
              Deny Request
            </Button>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Panel
          title="Import Artefact or Reference Data"
          description="Ingest a local file or packet capture into immutable custody (max 2 MB artefact, 4 MB PCAP/PCAPNG). Raw bytes are hashed at intake and never executed."
        >
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-border-strong bg-surface-elevated px-3 py-1.5 text-xs font-medium text-text-primary hover:bg-surface-hover transition-colors">
              <Upload className="w-3.5 h-3.5" />
              <span>Select File or PCAP</span>
              <input
                type="file"
                className="sr-only"
                disabled={busy}
                onChange={handleFileChange}
              />
            </label>
            <Button
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => void onImportPlatformRefs('phase5-operations')}
            >
              <Database className="w-3.5 h-3.5" />
              Import Phase 5 Evidence
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => void onImportPlatformRefs('phase6-defensive')}
            >
              <Database className="w-3.5 h-3.5" />
              Import Phase 6 Events
            </Button>
          </div>
        </Panel>

        <Panel
          title="Broker-Gated Lab Acquisition"
          description="Collect read-only evidence strictly from an authorized Docker lab target. Host filesystems and host NICs are permanently excluded."
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-text-muted">Managed Lab</span>
              <select
                value={acqLabId}
                onChange={(e) => setAcqLabId(e.target.value)}
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              >
                <option value="">Select lab…</option>
                {labs.map((lab) => (
                  <option key={lab.id} value={lab.id}>
                    {lab.name} ({lab.lifecycleState})
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-text-muted">Target ID</span>
              <input
                type="text"
                value={acqTargetId}
                onChange={(e) => setAcqTargetId(e.target.value)}
                placeholder="Authorized target ID"
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary font-mono"
              />
            </label>
            <label className="space-y-1 sm:col-span-2">
              <span className="text-text-muted">Acquisition Kind</span>
              <select
                value={acqKind}
                onChange={(e) => setAcqKind(e.target.value as LiveAcquisitionKind)}
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              >
                {ACQUISITION_KINDS.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label}
                  </option>
                ))}
              </select>
            </label>
            {acqKind === 'selected-file' && (
              <label className="space-y-1 sm:col-span-2">
                <span className="text-text-muted">Container Path (allowlisted prefix)</span>
                <input
                  type="text"
                  value={acqPath}
                  onChange={(e) => setAcqPath(e.target.value)}
                  className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary font-mono"
                />
              </label>
            )}
            {acqKind === 'bounded-pcap' && (
              <>
                <label className="space-y-1">
                  <span className="text-text-muted">Duration (max {FORENSIC_LIMITS.maxLiveCaptureDurationSec}s)</span>
                  <input
                    type="number"
                    min={1}
                    max={FORENSIC_LIMITS.maxLiveCaptureDurationSec}
                    value={acqDuration}
                    onChange={(e) => setAcqDuration(Number(e.target.value))}
                    className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-text-muted">Packet Cap (max {FORENSIC_LIMITS.maxLiveCapturePackets})</span>
                  <input
                    type="number"
                    min={1}
                    max={FORENSIC_LIMITS.maxLiveCapturePackets}
                    value={acqPackets}
                    onChange={(e) => setAcqPackets(Number(e.target.value))}
                    className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary font-mono"
                  />
                </label>
              </>
            )}
            <div className="sm:col-span-2 pt-1">
              <Button variant="primary" size="sm" disabled={busy || labs.length === 0} onClick={() => void handleRequestAcq()}>
                Request Acquisition Approval
              </Button>
            </div>
          </div>
        </Panel>
      </div>

      <Panel
        title={`Evidence Locker (${caseDetail.evidence.length})`}
        description="Immutable raw evidence entries preserved with intake SHA-256 digests and provenance labels. Re-verify compares stored bytes against the recorded digest; local SQLite triggers do not defend against an OS administrator rewriting disk files directly."
        padded={false}
      >
        {caseDetail.evidence.length === 0 ? (
          <div className="p-6 text-xs text-text-muted">
            No evidence artefacts preserved in this case yet. Import a file, load a case pack, or request a lab acquisition.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-subtle text-text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Artefact</th>
                  <th className="px-4 py-2.5 font-medium">Origin / Class</th>
                  <th className="px-4 py-2.5 font-medium">Size</th>
                  <th className="px-4 py-2.5 font-medium">SHA-256 (prefix)</th>
                  <th className="px-4 py-2.5 font-medium">Integrity</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {caseDetail.evidence.map((ev) => {
                  const isCapture =
                    /\.(pcap|pcapng)$/i.test(ev.originalFilename ?? '') ||
                    ev.mimeType === 'application/vnd.tcpdump.pcap' ||
                    ev.acquisitionMethod === 'bounded-pcap';
                  return (
                    <tr key={ev.id} className="hover:bg-surface-hover/50">
                      <td className="px-4 py-3 align-top">
                        <div className="font-medium text-text-primary font-mono">
                          {ev.originalFilename ?? ev.id}
                        </div>
                        <div className="text-[11px] text-text-muted mt-0.5">{ev.sourceIdentifier}</div>
                        {ev.limitations && (
                          <div className="text-[11px] text-text-muted/80 mt-0.5 max-w-md">{ev.limitations}</div>
                        )}
                      </td>
                      <td className="px-4 py-3 align-top text-text-secondary">
                        <div>{ev.originClass}</div>
                        <div className="text-[11px] text-text-muted">{ev.epistemicClass}</div>
                      </td>
                      <td className="px-4 py-3 align-top font-mono text-text-secondary whitespace-nowrap">
                        {formatBytes(ev.sizeBytes)}
                      </td>
                      <td className="px-4 py-3 align-top font-mono text-text-secondary">
                        {ev.sha256.slice(0, 16)}…
                      </td>
                      <td className="px-4 py-3 align-top">
                        <span
                          className={
                            ev.integrityStatus === 'mismatch'
                              ? 'text-status-unavailable font-medium'
                              : ev.integrityStatus === 'verified'
                                ? 'text-status-ready font-medium'
                                : 'text-text-secondary'
                          }
                        >
                          {ev.integrityStatus}
                        </span>
                      </td>
                      <td className="px-4 py-3 align-top text-text-secondary">{ev.parsingStatus}</td>
                      <td className="px-4 py-3 align-top text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={busy}
                            onClick={() => void onVerifyIntegrity(ev.id)}
                          >
                            <ShieldCheck className="w-3.5 h-3.5" />
                            Verify
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={busy}
                            onClick={() => void onAnalyze(ev.id)}
                          >
                            Analyze
                          </Button>
                          {isCapture && (
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busy}
                              onClick={() => void onParseCapture(ev.id)}
                            >
                              Parse PCAP
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {caseDetail.acquisitions.length > 0 && (
        <Panel
          title={`Acquisition History (${caseDetail.acquisitions.length})`}
          description="Supervised Broker jobs for live lab evidence collection."
          padded={false}
        >
          <div className="divide-y divide-border-subtle text-xs">
            {caseDetail.acquisitions.map((job) => (
              <div key={job.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5 min-w-0">
                  <div className="font-medium text-text-primary">
                    {job.kind} · <span className="font-mono text-text-secondary">{job.targetId ?? '—'}</span>
                  </div>
                  <div className="text-[11px] text-text-muted">
                    {job.status} · {job.errorDetail ?? job.limitations ?? 'Completed within Broker policy.'}
                  </div>
                </div>
                <div className="text-[11px] font-mono text-text-muted">
                  {formatTimestamp(job.createdAt)}
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {caseDetail.evidenceLinks.length > 0 && (
        <Panel
          title={`Chain & Duplicate Links (${caseDetail.evidenceLinks.length})`}
          description="Deterministic relationships recorded between preserved artefacts."
        >
          <ul className="space-y-2 text-xs">
            {caseDetail.evidenceLinks.map((lnk) => (
              <li key={lnk.id} className="flex items-start gap-2 text-text-secondary">
                <Link2 className="w-3.5 h-3.5 text-text-muted shrink-0 mt-0.5" />
                <span>
                  <span className="font-mono text-text-primary">{lnk.relationType}</span>: {lnk.note || `${lnk.fromEvidenceId} → ${lnk.toEvidenceId}`}
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      )}

      {caseDetail.summary.integrityMismatchCount > 0 && (
        <div className="flex items-center gap-2 rounded-lg border border-red-900/60 bg-surface px-4 py-3 text-xs text-status-unavailable">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>
            {caseDetail.summary.integrityMismatchCount} evidence artefact(s) failed SHA-256 re-verification. Review chain of custody before drawing conclusions.
          </span>
        </div>
      )}
    </div>
  );
}
