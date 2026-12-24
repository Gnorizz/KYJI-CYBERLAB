import { useCallback, useEffect, useState } from 'react';
import { Bot, Download, FileJson, FileText, RefreshCw, Shield } from 'lucide-react';
import type { AiProviderId, AiReportDraft } from '@shared/contracts/ai';
import type {
  ForensicCaseSummary,
  ForensicReportDetail,
  ForensicReportSummary,
} from '@shared/contracts/forensics';
import type { AcademyProgressReport } from '@shared/contracts/academy';
import type { DesktopState } from '@/hooks/useDesktopState';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { formatTimestamp } from '@/services/desktop-client';

export interface ReportsViewProps {
  readonly state: DesktopState;
}

function triggerBlobDownload(base64: string, mimeType: string, fileName: string): void {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function ReportsView({ state }: ReportsViewProps) {
  const { bridge } = state;

  const [cases, setCases] = useState<ForensicCaseSummary[]>([]);
  const [reports, setReports] = useState<ForensicReportSummary[]>([]);
  const [aiDrafts, setAiDrafts] = useState<AiReportDraft[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [reportTitle, setReportTitle] = useState('');
  const [aiFocusPrompt, setAiFocusPrompt] = useState('');
  const [aiProviderId, setAiProviderId] = useState<AiProviderId>('gemini');
  const [selectedReport, setSelectedReport] = useState<ForensicReportDetail | null>(null);
  const [academyReport, setAcademyReport] = useState<AcademyProgressReport | null>(
    state.academyProgressReport,
  );
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);

  const refresh = useCallback(async () => {
    if (!bridge.available) return;
    const [caseRes, repRes, draftRes, academyRes] = await Promise.all([
      bridge.api.listForensicCases(),
      bridge.api.listForensicReports(),
      bridge.api.listAiReportDrafts(),
      bridge.api.getAcademyProgressReport(),
    ]);
    if (caseRes.ok) {
      setCases(caseRes.data);
      setSelectedCaseId((prev) =>
        prev && caseRes.data.some((c) => c.id === prev) ? prev : (caseRes.data[0]?.id ?? ''),
      );
    }
    if (repRes.ok) {
      setReports(repRes.data);
    }
    if (draftRes.ok) {
      setAiDrafts(draftRes.data);
    }
    if (academyRes.ok) {
      setAcademyReport(academyRes.data);
    }
  }, [bridge]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  if (!bridge.available) {
    return (
      <div className="space-y-6">
        <header className="space-y-2 border-b border-border-subtle pb-5">
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
            Reports &amp; Research
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl">
            Immutable forensic investigation snapshots with redacted JSON and PDF export.
          </p>
        </header>
        <UnavailableState title="Electron Desktop Bridge Required" description={bridge.reason} />
      </div>
    );
  }

  const handleGenerate = async () => {
    if (!selectedCaseId) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await bridge.api.generateForensicReport({
        caseId: selectedCaseId,
        title: reportTitle.trim().length >= 3 ? reportTitle.trim() : undefined,
      });
      if (!res.ok) throw new Error(res.error.message);
      setSelectedReport(res.data);
      setReportTitle('');
      await refresh();
      setFeedback({ kind: 'success', message: `Immutable report snapshot created (${res.data.sha256.slice(0, 16)}…).` });
    } catch (err) {
      setFeedback({ kind: 'error', message: err instanceof Error ? err.message : 'Report generation failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleOpen = async (reportId: string) => {
    setBusy(true);
    try {
      const res = await bridge.api.getForensicReport({ reportId });
      if (!res.ok) throw new Error(res.error.message);
      setSelectedReport(res.data);
    } catch (err) {
      setFeedback({ kind: 'error', message: err instanceof Error ? err.message : 'Failed to load report.' });
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async (reportId: string, format: 'json' | 'pdf') => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await bridge.api.exportForensicReport({ reportId, format });
      if (!res.ok) throw new Error(res.error.message);
      triggerBlobDownload(res.data.contentBase64, res.data.mimeType, res.data.fileName);
      setFeedback({
        kind: 'success',
        message: `Exported ${res.data.fileName} (SHA-256: ${res.data.sha256.slice(0, 16)}…).`,
      });
    } catch (err) {
      setFeedback({ kind: 'error', message: err instanceof Error ? err.message : 'Export failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateAiDraft = async () => {
    if (!selectedCaseId) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await bridge.api.generateAiReportDraft({
        caseId: selectedCaseId,
        providerId: aiProviderId,
        focusPrompt: aiFocusPrompt.trim().length >= 3 ? aiFocusPrompt.trim() : undefined,
      });
      if (!res.ok) throw new Error(res.error.message);
      setAiFocusPrompt('');
      await refresh();
      setFeedback({
        kind: 'success',
        message: `AI-assisted investigation draft saved (${res.data.sourceEvidenceIds.length} source evidence ID(s) referenced).`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'AI draft generation failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-5">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
            <span>Phase 8 — Intelligence &amp; Forensics</span>
            <span aria-hidden="true">·</span>
            <span>Immutable snapshots, secret redaction, JSON &amp; PDF export</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
            Reports &amp; Research
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
            Generate tamper-evident local report snapshots from any Digital Forensics case. Exports are secret-redacted, checksummed with SHA-256, and rendered offline without external services.
          </p>
        </div>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => void refresh()}>
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </Button>
      </header>

      {feedback && (
        <div
          role={feedback.kind === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-xs ${
            feedback.kind === 'error'
              ? 'border-red-900/50 bg-surface text-status-unavailable'
              : 'border-emerald-900/50 bg-surface text-status-ready'
          }`}
        >
          <span>{feedback.message}</span>
          <Button size="sm" variant="ghost" onClick={() => setFeedback(null)}>
            Dismiss
          </Button>
        </div>
      )}

      <Panel
        title="Generate Immutable Report Snapshot"
        description="Captures case metadata, evidence digests, findings, IOCs, and timeline state at generation time."
      >
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-text-muted">Source Case</span>
            <select
              value={selectedCaseId}
              onChange={(e) => setSelectedCaseId(e.target.value)}
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            >
              {cases.length === 0 && <option value="">Create or load a case first</option>}
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.caseNumber} — {c.title}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-text-muted">Custom Title (optional)</span>
            <input
              type="text"
              value={reportTitle}
              onChange={(e) => setReportTitle(e.target.value)}
              placeholder="e.g. Executive Incident Briefing"
              className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
            />
          </label>
          <div className="flex items-end">
            <Button variant="primary" size="sm" disabled={busy || !selectedCaseId} onClick={() => void handleGenerate()}>
              <FileText className="w-3.5 h-3.5" />
              Generate Snapshot
            </Button>
          </div>
        </div>
      </Panel>

      <Panel
        title={`Archived Report Snapshots (${reports.length})`}
        description="Immutable once persisted via SQLite triggers; local digests do not defend against an OS administrator rewriting the database file directly."
        padded={false}
      >
        {reports.length === 0 ? (
          <div className="p-5 text-xs text-text-muted">No reports generated yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border-subtle text-text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Case / Title</th>
                  <th className="px-4 py-2.5 font-medium">Counts</th>
                  <th className="px-4 py-2.5 font-medium">SHA-256</th>
                  <th className="px-4 py-2.5 font-medium">Created</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {reports.map((r) => (
                  <tr key={r.id} className="hover:bg-surface-hover/50">
                    <td className="px-4 py-3">
                      <div className="font-medium text-text-primary">{r.title}</div>
                      <div className="font-mono text-[11px] text-text-muted">{r.caseNumber}</div>
                    </td>
                    <td className="px-4 py-3 text-text-secondary whitespace-nowrap">
                      {r.evidenceCount} ev · {r.findingCount} fnd · {r.iocCount} ioc · {r.timelineCount} evt
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-text-muted">
                      {r.sha256.slice(0, 16)}…
                    </td>
                    <td className="px-4 py-3 text-text-muted whitespace-nowrap">
                      {formatTimestamp(r.createdAt)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button size="sm" variant="ghost" disabled={busy} onClick={() => void handleOpen(r.id)}>
                          Inspect
                        </Button>
                        <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handleExport(r.id, 'json')}>
                          <FileJson className="w-3.5 h-3.5" />
                          JSON
                        </Button>
                        <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handleExport(r.id, 'pdf')}>
                          <Download className="w-3.5 h-3.5" />
                          PDF
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selectedReport && (
        <Panel
          title={selectedReport.title}
          description={`Case ${selectedReport.caseNumber} · Schema ${selectedReport.formatVersion} · Snapshot SHA-256: ${selectedReport.sha256}`}
          actions={
            <div className="flex items-center gap-2">
              <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handleExport(selectedReport.id, 'json')}>
                <FileJson className="w-3.5 h-3.5" />
                Export JSON
              </Button>
              <Button size="sm" variant="primary" disabled={busy} onClick={() => void handleExport(selectedReport.id, 'pdf')}>
                <Download className="w-3.5 h-3.5" />
                Export PDF
              </Button>
            </div>
          }
        >
          <div className="space-y-3 text-xs">
            <div className="flex items-center gap-2 text-text-muted">
              <Shield className="w-4 h-4 shrink-0" />
              <span>
                Integrity note: this snapshot digest confirms byte consistency inside the local database. It does not claim hardware-backed signing or protection against privileged local disk modification.
              </span>
            </div>
            <pre className="max-h-[28rem] overflow-auto rounded-md border border-border-subtle bg-canvas p-3 font-mono text-[11px] text-text-secondary whitespace-pre-wrap break-words">
              {selectedReport.payloadJson}
            </pre>
          </div>
        </Panel>
      )}

      <Panel
        title={`AI-Assisted Investigation Drafts (${aiDrafts.length})`}
        description="Generates an advisory executive draft grounded in redacted stored forensic evidence. AI drafts preserve source IDs and uncertainty notes and never modify or masquerade as observed evidence."
      >
        <div className="space-y-4 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="space-y-1">
              <span className="text-text-muted">AI Provider</span>
              <select
                value={aiProviderId}
                onChange={(e) => setAiProviderId(e.target.value as AiProviderId)}
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              >
                <option value="gemini">Google Gemini (Cloud)</option>
                <option value="ollama">Ollama (Local Daemon)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-text-muted">Focus Prompt (optional)</span>
              <input
                type="text"
                value={aiFocusPrompt}
                onChange={(e) => setAiFocusPrompt(e.target.value)}
                placeholder="e.g. Summarize lateral movement timeline and gaps"
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              />
            </label>
            <div className="flex items-end">
              <Button
                variant="secondary"
                size="sm"
                disabled={busy || !selectedCaseId}
                onClick={() => void handleGenerateAiDraft()}
              >
                <Bot className="w-3.5 h-3.5" />
                Generate AI Draft
              </Button>
            </div>
          </div>

          {aiDrafts.length > 0 && (
            <div className="space-y-3">
              {aiDrafts.map((d) => (
                <div key={d.id} className="rounded-lg border border-border-subtle bg-canvas p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-text-primary">{d.title}</span>
                    <span className="rounded bg-amber-950/60 px-2 py-0.5 text-[11px] text-amber-200 uppercase">
                      {d.epistemicLabel} · Redacted · Not Observed Evidence
                    </span>
                  </div>
                  <p className="text-text-secondary leading-relaxed">{d.executiveSummary}</p>
                  <div className="text-text-muted">
                    Source Evidence IDs ({d.sourceEvidenceIds.length}):{' '}
                    <span className="font-mono text-[11px]">
                      {d.sourceEvidenceIds.join(', ') || 'none'}
                    </span>
                  </div>
                  <div className="text-text-muted">Uncertainties: {d.uncertaintyNotes}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </Panel>

      <Panel
        title="Academy Learning & Mission Achievements"
        description="Persisted SQLite record of enrolled courses, completed lessons, graded assessments, mission completions, and earned Academy achievements."
      >
        {!academyReport ? (
          <div className="text-xs text-text-muted">Loading Academy progress summary...</div>
        ) : (
          <div className="space-y-5 text-xs">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              <div className="rounded border border-border-subtle bg-canvas p-3">
                <div className="text-text-muted">Courses Enrolled</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-text-primary">
                  {academyReport.enrolledCourses}
                </div>
              </div>
              <div className="rounded border border-border-subtle bg-canvas p-3">
                <div className="text-text-muted">Courses Completed</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-text-primary">
                  {academyReport.completedCourses}/{academyReport.totalCourses}
                </div>
              </div>
              <div className="rounded border border-border-subtle bg-canvas p-3">
                <div className="text-text-muted">Lessons Completed</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-text-primary">
                  {academyReport.completedLessons}/{academyReport.totalLessons}
                </div>
              </div>
              <div className="rounded border border-border-subtle bg-canvas p-3">
                <div className="text-text-muted">Passed Assessments</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-text-primary">
                  {academyReport.passedAssessments}
                </div>
              </div>
              <div className="rounded border border-border-subtle bg-canvas p-3">
                <div className="text-text-muted">Missions Completed</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-text-primary">
                  {academyReport.completedMissionsCount}/{academyReport.totalMissionsCount}
                </div>
              </div>
            </div>

            {academyReport.recentAssessments.length > 0 && (
              <div className="overflow-x-auto rounded border border-border-subtle bg-canvas">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-border-subtle text-text-muted">
                      <th className="px-4 py-2 font-medium">Course ID</th>
                      <th className="px-4 py-2 font-medium">Score</th>
                      <th className="px-4 py-2 font-medium">Outcome</th>
                      <th className="px-4 py-2 font-medium">Evaluated</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {academyReport.recentAssessments.map((att) => (
                      <tr key={att.id}>
                        <td className="px-4 py-2 font-mono text-text-primary">{att.courseId}</td>
                        <td className="px-4 py-2 font-mono tabular-nums text-text-secondary">
                          {att.correctAnswers}/{att.totalQuestions} ({att.scorePercent}%)
                        </td>
                        <td
                          className={`px-4 py-2 font-mono ${att.passed ? 'text-status-ready' : 'text-status-unavailable'}`}
                        >
                          {att.passed ? 'Passed' : 'Failed'}
                        </td>
                        <td className="px-4 py-2 text-text-muted whitespace-nowrap">
                          {formatTimestamp(att.evaluatedAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <div className="space-y-2">
              <div className="font-medium text-text-primary">
                Earned Achievements ({academyReport.achievements.length})
              </div>
              {academyReport.achievements.length === 0 ? (
                <div className="text-text-muted">
                  No achievements earned yet. Complete courses, missions, or adversary–defender
                  campaigns in the Academy workspace.
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {academyReport.achievements.map((ach) => (
                    <div
                      key={ach.id}
                      className="rounded border border-border-subtle bg-canvas p-3 space-y-0.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-text-primary">{ach.title}</span>
                        <span className="font-mono text-[11px] text-status-ready">{ach.kind}</span>
                      </div>
                      <div className="text-text-secondary">{ach.detail}</div>
                      <div className="text-[11px] text-text-muted">
                        Earned {formatTimestamp(ach.earnedAt)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
