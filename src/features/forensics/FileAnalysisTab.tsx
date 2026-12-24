import { AlertTriangle, FileSearch } from 'lucide-react';
import type { ForensicCaseDetail } from '@shared/contracts/forensics';
import { Panel } from '@/components/ui/Panel';
import { formatBytes } from '@/services/desktop-client';

export interface FileAnalysisTabProps {
  readonly caseDetail: ForensicCaseDetail;
}

export function FileAnalysisTab({ caseDetail }: FileAnalysisTabProps) {
  const { analyses, evidence } = caseDetail;
  const nameById = new Map(evidence.map((e) => [e.id, e.originalFilename ?? e.id]));

  if (analyses.length === 0) {
    return (
      <Panel title="Static Artefact Inspection" description="Zero-execution format, entropy, archive directory, PDF metadata, and log inspection.">
        <div className="flex items-center gap-2 text-xs text-text-muted">
          <FileSearch className="w-4 h-4" />
          <span>No static analysis results yet. Run Analyze on any artefact in the Evidence Locker.</span>
        </div>
      </Panel>
    );
  }

  return (
    <div className="space-y-6">
      {analyses.map((a) => (
        <Panel
          key={a.id}
          title={nameById.get(a.evidenceId) ?? a.evidenceId}
          description={`Format: ${a.detectedFormat} (${a.mimeType}) · Magic: ${a.magicHex || 'none'} · Size: ${formatBytes(a.sizeBytes)} · Entropy: ${a.entropyBitsPerByte.toFixed(2)} bits/byte · Status: ${a.parsingStatus}`}
        >
          <div className="space-y-4 text-xs">
            <div className="font-mono text-[11px] text-text-muted break-all">
              SHA-256: {a.sha256}
            </div>

            {(a.suspiciousCharacteristics.length > 0 || a.pathFlags.length > 0) && (
              <div className="rounded-md border border-amber-800/50 bg-canvas p-3 space-y-1.5">
                <div className="flex items-center gap-1.5 font-medium text-amber-400">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  <span>Static Inspection Indicators (No Execution Performed)</span>
                </div>
                <ul className="list-disc pl-5 space-y-1 text-text-secondary">
                  {a.pathFlags.map((flag, i) => (
                    <li key={`pf-${i}`}>{flag}</li>
                  ))}
                  {a.suspiciousCharacteristics.map((flag, i) => (
                    <li key={`sc-${i}`}>{flag}</li>
                  ))}
                </ul>
              </div>
            )}

            {Object.keys(a.documentMetadata).length > 0 && (
              <div>
                <h3 className="font-medium text-text-primary mb-2">Document Metadata</h3>
                <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                  {Object.entries(a.documentMetadata).map(([k, v]) => (
                    <div key={k} className="rounded border border-border-subtle bg-canvas px-3 py-2">
                      <dt className="text-[11px] text-text-muted">{k}</dt>
                      <dd className="text-text-primary font-mono break-all mt-0.5">{v}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            )}

            {a.archiveEntries.length > 0 && (
              <div>
                <h3 className="font-medium text-text-primary mb-2">
                  Archive Directory ({a.archiveEntries.length} entries — inspected without decompression)
                </h3>
                <div className="overflow-x-auto border border-border-subtle rounded-md">
                  <table className="w-full text-left">
                    <thead className="border-b border-border-subtle text-text-muted">
                      <tr>
                        <th className="px-3 py-1.5 font-medium">Entry Name</th>
                        <th className="px-3 py-1.5 font-medium">Size</th>
                        <th className="px-3 py-1.5 font-medium">Flags</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border-subtle font-mono text-[11px]">
                      {a.archiveEntries.map((entry, idx) => (
                        <tr key={`${entry.path}-${idx}`}>
                          <td className="px-3 py-1.5 text-text-primary">{entry.path}</td>
                          <td className="px-3 py-1.5 text-text-secondary whitespace-nowrap">
                            {formatBytes(entry.uncompressedBytes)}
                          </td>
                          <td className="px-3 py-1.5 text-amber-400">
                            {[
                              entry.method,
                              entry.encrypted ? 'encrypted' : '',
                              entry.suspiciousPath ? 'suspicious-path' : '',
                            ]
                              .filter(Boolean)
                              .join(', ') || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {a.extractedIocCandidates.length > 0 && (
              <div>
                <h3 className="font-medium text-text-primary mb-2">
                  Extracted Indicator Candidates ({a.extractedIocCandidates.length})
                </h3>
                <div className="flex flex-wrap gap-2">
                  {a.extractedIocCandidates.slice(0, 24).map((cand, idx) => (
                    <span
                      key={`${cand.iocType}-${cand.value}-${idx}`}
                      className="rounded border border-border-subtle bg-canvas px-2 py-1 font-mono text-[11px] text-text-secondary"
                    >
                      {cand.iocType}: {cand.value}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {a.textExcerpt && (
              <div>
                <h3 className="font-medium text-text-primary mb-2">Redacted Text Excerpt</h3>
                <pre className="max-h-64 overflow-auto rounded-md border border-border-subtle bg-canvas p-3 font-mono text-[11px] text-text-secondary whitespace-pre-wrap break-words">
                  {a.textExcerpt}
                </pre>
              </div>
            )}

            {a.limitations && (
              <p className="text-[11px] text-text-muted border-t border-border-subtle pt-2">
                Limitations: {a.limitations}
              </p>
            )}
          </div>
        </Panel>
      ))}
    </div>
  );
}
