import { useState } from 'react';
import { ClipboardCheck, Plus } from 'lucide-react';
import type {
  ConfidenceLevel,
  EpistemicClass,
  ForensicCaseDetail,
} from '@shared/contracts/forensics';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { formatTimestamp } from '@/services/desktop-client';

export interface FindingsTabProps {
  readonly caseDetail: ForensicCaseDetail;
  readonly busy: boolean;
  readonly onAddFinding: (input: {
    title: string;
    category: string;
    severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
    confidence: ConfidenceLevel;
    epistemicClass: EpistemicClass;
    statement: string;
    limitations?: string;
    supportingEvidenceIds: string[];
  }) => Promise<void>;
}

export function FindingsTab({ caseDetail, busy, onAddFinding }: FindingsTabProps) {
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState('investigation');
  const [severity, setSeverity] = useState<'info' | 'low' | 'medium' | 'high' | 'critical'>('medium');
  const [confidence, setConfidence] = useState<ConfidenceLevel>('medium');
  const [epistemicClass, setEpistemicClass] = useState<EpistemicClass>('derived-finding');
  const [statement, setStatement] = useState('');
  const [limitations, setLimitations] = useState('');
  const [selectedEvidence, setSelectedEvidence] = useState<string[]>([]);

  const toggleEvidence = (id: string) => {
    setSelectedEvidence((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleSave = async () => {
    if (title.trim().length < 3 || statement.trim().length < 5) return;
    await onAddFinding({
      title: title.trim(),
      category: category.trim() || 'investigation',
      severity,
      confidence,
      epistemicClass,
      statement: statement.trim(),
      limitations: limitations.trim() || undefined,
      supportingEvidenceIds: selectedEvidence,
    });
    setTitle('');
    setStatement('');
    setLimitations('');
    setSelectedEvidence([]);
  };

  return (
    <div className="space-y-6">
      <Panel
        title="Record Forensic Finding"
        description="Explicitly classify whether each statement is directly observed, parsed, derived, analyst interpretation, or an unverified hypothesis."
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <label className="space-y-1 lg:col-span-2">
            <span className="text-text-muted">Title</span>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Concise finding heading"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          <label className="space-y-1">
            <span className="text-text-muted">Category</span>
            <input
              type="text"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          <label className="space-y-1">
            <span className="text-text-muted">Severity</span>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as typeof severity)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            >
              <option value="info">info</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </label>
          <label className="space-y-1 lg:col-span-2">
            <span className="text-text-muted">Epistemic Class</span>
            <select
              value={epistemicClass}
              onChange={(e) => setEpistemicClass(e.target.value as EpistemicClass)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            >
              <option value="observed-fact">observed-fact</option>
              <option value="parsed-fact">parsed-fact</option>
              <option value="derived-finding">derived-finding</option>
              <option value="analyst-interpretation">analyst-interpretation</option>
              <option value="hypothesis">hypothesis</option>
            </select>
          </label>
          <label className="space-y-1 lg:col-span-2">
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
          <label className="space-y-1 sm:col-span-2 lg:col-span-4">
            <span className="text-text-muted">Statement</span>
            <textarea
              rows={3}
              value={statement}
              onChange={(e) => setStatement(e.target.value)}
              placeholder="State only what the linked evidence supports."
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          <label className="space-y-1 sm:col-span-2 lg:col-span-4">
            <span className="text-text-muted">Limitations &amp; Gaps</span>
            <input
              type="text"
              value={limitations}
              onChange={(e) => setLimitations(e.target.value)}
              placeholder="Note missing logs, opaque TLS payloads, or clock skew"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          {caseDetail.evidence.length > 0 && (
            <div className="sm:col-span-2 lg:col-span-4 space-y-1.5">
              <span className="text-text-muted">Link Supporting Evidence (same case only)</span>
              <div className="flex flex-wrap gap-2">
                {caseDetail.evidence.map((ev) => {
                  const active = selectedEvidence.includes(ev.id);
                  return (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => toggleEvidence(ev.id)}
                      className={`rounded border px-2.5 py-1 text-[11px] font-mono transition-colors ${
                        active
                          ? 'border-accent bg-accent-strong/20 text-text-primary'
                          : 'border-border-subtle bg-canvas text-text-secondary hover:bg-surface-hover'
                      }`}
                    >
                      {ev.originalFilename ?? ev.id}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
          <div className="sm:col-span-2 lg:col-span-4 pt-1">
            <Button
              variant="primary"
              size="sm"
              disabled={busy || title.trim().length < 3 || statement.trim().length < 5}
              onClick={() => void handleSave()}
            >
              <Plus className="w-3.5 h-3.5" />
              Save Finding
            </Button>
          </div>
        </div>
      </Panel>

      <Panel title={`Recorded Findings (${caseDetail.findings.length})`} padded={false}>
        {caseDetail.findings.length === 0 ? (
          <div className="p-5 text-xs text-text-muted flex items-center gap-2">
            <ClipboardCheck className="w-4 h-4" />
            <span>No findings recorded for this investigation yet.</span>
          </div>
        ) : (
          <div className="divide-y divide-border-subtle">
            {caseDetail.findings.map((f) => (
              <div key={f.id} className="p-4 space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-text-primary">{f.title}</div>
                  <div className="text-[11px] font-mono text-text-muted">
                    {f.severity} · {f.epistemicClass} · confidence={f.confidence}
                  </div>
                </div>
                <p className="text-text-secondary leading-relaxed">{f.statement}</p>
                {f.limitations && (
                  <p className="text-[11px] text-text-muted">Limitations: {f.limitations}</p>
                )}
                <div className="text-[11px] text-text-muted">
                  Linked evidence: {f.supportingEvidenceIds.length} · Recorded {formatTimestamp(f.createdAt)}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
