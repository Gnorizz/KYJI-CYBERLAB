import { useState } from 'react';
import { Clock, GitCompare, Plus, Radar } from 'lucide-react';
import type {
  ConfidenceLevel,
  ForensicCaseDetail,
  IocClassification,
  IocType,
} from '@shared/contracts/forensics';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';

export interface IocExplorerTabProps {
  readonly caseDetail: ForensicCaseDetail;
  readonly busy: boolean;
  readonly onCreateIoc: (input: {
    iocType: IocType;
    value: string;
    classification: IocClassification;
    confidence: ConfidenceLevel;
    provenance: string;
    notes?: string;
  }) => Promise<void>;
  readonly onCorrelate: () => Promise<void>;
}

const IOC_TYPES: readonly IocType[] = [
  'ipv4',
  'ipv6',
  'domain',
  'hostname',
  'url',
  'sha256',
  'sha1',
  'md5',
  'filename',
  'email',
  'process',
  'event-pattern',
];

export function IocExplorerTab({ caseDetail, busy, onCreateIoc, onCorrelate }: IocExplorerTabProps) {
  const [iocType, setIocType] = useState<IocType>('ipv4');
  const [value, setValue] = useState<string>('');
  const [classification, setClassification] = useState<IocClassification>('suspicious');
  const [confidence, setConfidence] = useState<ConfidenceLevel>('medium');
  const [provenance, setProvenance] = useState<string>('Analyst entry');
  const [notes, setNotes] = useState<string>('');

  const handleSubmit = async () => {
    if (!value.trim()) return;
    await onCreateIoc({
      iocType,
      value: value.trim(),
      classification,
      confidence,
      provenance: provenance.trim() || 'Analyst entry',
      notes: notes.trim() || undefined,
    });
    setValue('');
    setNotes('');
  };

  return (
    <div className="space-y-6">
      <Panel
        title="Add Indicator of Compromise (Offline Only)"
        description="No external threat-intelligence lookups or uploads are performed. Indicators are matched deterministically against this case's preserved evidence and parsed captures."
        actions={
          <Button variant="primary" size="sm" disabled={busy} onClick={() => void onCorrelate()}>
            <Radar className="w-3.5 h-3.5" />
            Run Correlation
          </Button>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-text-muted">Type</span>
            <select
              value={iocType}
              onChange={(e) => setIocType(e.target.value as IocType)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            >
              {IOC_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1 lg:col-span-2">
            <span className="text-text-muted">Value</span>
            <input
              type="text"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="e.g. 198.51.100.77 or domain.example"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-text-muted">Classification</span>
            <select
              value={classification}
              onChange={(e) => setClassification(e.target.value as IocClassification)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            >
              <option value="unclassified">unclassified</option>
              <option value="benign">benign</option>
              <option value="suspicious">suspicious</option>
              <option value="malicious-claimed">malicious-claimed</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-text-muted">Confidence</span>
            <select
              value={confidence}
              onChange={(e) => setConfidence(e.target.value as ConfidenceLevel)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            >
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
            </select>
          </label>
          <div className="flex items-end">
            <Button size="sm" variant="secondary" disabled={busy || !value.trim()} onClick={() => void handleSubmit()}>
              <Plus className="w-3.5 h-3.5" />
              Add IOC
            </Button>
          </div>
          <label className="space-y-1 sm:col-span-2">
            <span className="text-text-muted">Provenance</span>
            <input
              type="text"
              value={provenance}
              onChange={(e) => setProvenance(e.target.value)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          <label className="space-y-1 lg:col-span-4">
            <span className="text-text-muted">Analyst Notes</span>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Optional context or caveats"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
        </div>
      </Panel>

      <Panel title={`Tracked IOCs (${caseDetail.iocs.length})`} padded={false}>
        {caseDetail.iocs.length === 0 ? (
          <div className="p-5 text-xs text-text-muted">No indicators recorded in this case yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-subtle text-text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Type</th>
                  <th className="px-4 py-2.5 font-medium">Indicator</th>
                  <th className="px-4 py-2.5 font-medium">Classification</th>
                  <th className="px-4 py-2.5 font-medium">Confidence</th>
                  <th className="px-4 py-2.5 font-medium">Matches</th>
                  <th className="px-4 py-2.5 font-medium">Provenance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {caseDetail.iocs.map((ioc) => (
                  <tr key={ioc.id}>
                    <td className="px-4 py-2.5 font-mono text-text-muted">{ioc.iocType}</td>
                    <td className="px-4 py-2.5 font-mono text-text-primary break-all">{ioc.value}</td>
                    <td className="px-4 py-2.5 text-text-secondary">{ioc.classification}</td>
                    <td className="px-4 py-2.5 text-text-secondary">{ioc.confidence}</td>
                    <td className="px-4 py-2.5 font-mono text-text-primary">{ioc.matchCount}</td>
                    <td className="px-4 py-2.5 text-text-muted">{ioc.provenance}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {caseDetail.iocMatches.length > 0 && (
        <Panel
          title={`Deterministic Matches (${caseDetail.iocMatches.length})`}
          description="Explainable exact matches across case artefacts and packet capture sessions. Presence alone does not prove malice."
          padded={false}
        >
          <div className="divide-y divide-border-subtle text-xs">
            {caseDetail.iocMatches.map((m) => (
              <div key={m.id} className="px-4 py-3 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-text-primary">{m.iocValue}</span>
                  <span className="text-text-muted">→</span>
                  <span className="font-mono text-text-secondary">{m.evidenceLabel}</span>
                  <span className="text-[11px] text-text-muted">({m.matchField})</span>
                </div>
                <p className="text-[11px] text-text-secondary">{m.explanation}</p>
                {m.snippet && (
                  <pre className="rounded bg-canvas px-2.5 py-1.5 font-mono text-[11px] text-text-muted overflow-x-auto">
                    {m.snippet}
                  </pre>
                )}
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}

export interface ForensicTimelineTabProps {
  readonly caseDetail: ForensicCaseDetail;
  readonly busy: boolean;
  readonly onRebuild: () => Promise<void>;
  readonly onAddNote: (input: {
    summary: string;
    targetHost?: string | null;
    originalTimestamp?: string | null;
    analystNote?: string;
  }) => Promise<void>;
}

export function ForensicTimelineTab({
  caseDetail,
  busy,
  onRebuild,
  onAddNote,
}: ForensicTimelineTabProps) {
  const [summary, setSummary] = useState('');
  const [targetHost, setTargetHost] = useState('');
  const [originalTimestamp, setOriginalTimestamp] = useState('');
  const [analystNote, setAnalystNote] = useState('');

  const handleAddNote = async () => {
    if (summary.trim().length < 3) return;
    await onAddNote({
      summary: summary.trim(),
      targetHost: targetHost.trim() || null,
      originalTimestamp: originalTimestamp.trim() || null,
      analystNote: analystNote.trim() || undefined,
    });
    setSummary('');
    setTargetHost('');
    setOriginalTimestamp('');
    setAnalystNote('');
  };

  return (
    <div className="space-y-6">
      <Panel
        title="Unified Timeline & Clock Uncertainty"
        description="Preserves raw source timestamps alongside normalized UTC values and explicit clock-confidence ratings. Ambiguous or missing offsets are never silently promoted."
        actions={
          <Button variant="primary" size="sm" disabled={busy} onClick={() => void onRebuild()}>
            <Clock className="w-3.5 h-3.5" />
            Rebuild Timeline &amp; Correlations
          </Button>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <label className="space-y-1 lg:col-span-2">
            <span className="text-text-muted">Analyst Note Summary</span>
            <input
              type="text"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="Document observation or gap…"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          <label className="space-y-1">
            <span className="text-text-muted">Source Host</span>
            <input
              type="text"
              value={targetHost}
              onChange={(e) => setTargetHost(e.target.value)}
              placeholder="optional"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-text-muted">Original Timestamp</span>
            <input
              type="text"
              value={originalTimestamp}
              onChange={(e) => setOriginalTimestamp(e.target.value)}
              placeholder="ISO-8601 or raw string"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary font-mono"
            />
          </label>
          <label className="space-y-1 lg:col-span-3">
            <span className="text-text-muted">Details</span>
            <input
              type="text"
              value={analystNote}
              onChange={(e) => setAnalystNote(e.target.value)}
              placeholder="Supporting rationale or clock-skew note"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          <div className="flex items-end">
            <Button size="sm" variant="secondary" disabled={busy || summary.trim().length < 3} onClick={() => void handleAddNote()}>
              <Plus className="w-3.5 h-3.5" />
              Add Note
            </Button>
          </div>
        </div>
      </Panel>

      <Panel title={`Timeline Events (${caseDetail.timeline.length})`} padded={false}>
        {caseDetail.timeline.length === 0 ? (
          <div className="p-5 text-xs text-text-muted">No timeline events yet. Click Rebuild Timeline to aggregate logs, captures, and acquisitions.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-subtle text-text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Normalized (UTC)</th>
                  <th className="px-4 py-2.5 font-medium">Original / Confidence</th>
                  <th className="px-4 py-2.5 font-medium">Source</th>
                  <th className="px-4 py-2.5 font-medium">Summary</th>
                  <th className="px-4 py-2.5 font-medium">Epistemic</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {caseDetail.timeline.map((ev) => (
                  <tr key={ev.id}>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-primary whitespace-nowrap">
                      {ev.normalizedTimestamp ?? '—'}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-secondary">
                      <div>{ev.originalTimestamp ?? 'missing'}</div>
                      <div
                        className={
                          ev.timestampConfidence === 'exact-utc'
                            ? 'text-status-ready'
                            : ev.timestampConfidence === 'ambiguous' || ev.timestampConfidence === 'missing'
                              ? 'text-amber-400'
                              : 'text-text-muted'
                        }
                      >
                        {ev.timestampConfidence}
                      </div>
                      {ev.clockNote && <div className="text-[10px] text-text-muted font-sans">{ev.clockNote}</div>}
                    </td>
                    <td className="px-4 py-2.5 text-text-secondary">
                      <div>{ev.sourceType}</div>
                      {ev.targetHost && <div className="font-mono text-[11px] text-text-muted">{ev.targetHost}</div>}
                    </td>
                    <td className="px-4 py-2.5 text-text-primary max-w-md">
                      <div>{ev.summary}</div>
                      {ev.analystNote && <div className="text-[11px] text-text-muted mt-0.5">{ev.analystNote}</div>}
                    </td>
                    <td className="px-4 py-2.5 text-text-muted whitespace-nowrap">{ev.epistemicClass}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {caseDetail.correlations.length > 0 && (
        <Panel
          title={`Cross-Evidence Correlations (${caseDetail.correlations.length})`}
          description="Deterministic links between artefacts sharing indicators or network flows."
        >
          <ul className="space-y-2 text-xs">
            {caseDetail.correlations.map((c) => (
              <li key={c.id} className="flex items-start gap-2.5 border-b border-border-subtle pb-2 last:border-0 last:pb-0">
                <GitCompare className="w-3.5 h-3.5 text-accent shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-mono text-text-primary">
                    {c.correlationType} · {c.entityValue}
                    <span className="ml-2 font-sans text-[11px] text-text-muted">({c.confidence}, {c.epistemicClass})</span>
                  </div>
                  <div className="text-text-secondary">{c.explanation}</div>
                </div>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
