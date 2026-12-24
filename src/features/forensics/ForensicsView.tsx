import { useCallback, useEffect, useState } from 'react';
import { FolderPlus, Package, RefreshCw } from 'lucide-react';
import type {
  ForensicCaseDetail,
  ForensicCasePackSummary,
  ForensicCaseStatus,
  ForensicCaseSummary,
} from '@shared/contracts/forensics';
import type { DesktopState } from '@/hooks/useDesktopState';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { EvidenceLockerTab } from './EvidenceLockerTab';
import { FileAnalysisTab } from './FileAnalysisTab';
import { NetworkForensicsTab } from './NetworkForensicsTab';
import { ForensicTimelineTab, IocExplorerTab } from './IocAndTimelineTabs';
import { FindingsTab } from './FindingsTab';

type ForensicTab = 'evidence' | 'files' | 'network' | 'iocs' | 'timeline' | 'findings';

export interface ForensicsViewProps {
  readonly state: DesktopState;
}

export function ForensicsView({ state }: ForensicsViewProps) {
  const { bridge, managedLabs } = state;

  const [tab, setTab] = useState<ForensicTab>('evidence');
  const [cases, setCases] = useState<ForensicCaseSummary[]>([]);
  const [packs, setPacks] = useState<ForensicCasePackSummary[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [caseDetail, setCaseDetail] = useState<ForensicCaseDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);

  const [newTitle, setNewTitle] = useState('');
  const [newOrg, setNewOrg] = useState('');
  const [newSeverity, setNewSeverity] = useState<'low' | 'medium' | 'high' | 'critical'>('medium');
  const [showCreate, setShowCreate] = useState(false);

  const loadList = useCallback(async () => {
    if (!bridge.available) return;
    const [caseRes, packRes] = await Promise.all([
      bridge.api.listForensicCases(),
      bridge.api.listForensicCasePacks(),
    ]);
    if (caseRes.ok) {
      setCases(caseRes.data);
      setSelectedCaseId((prev) =>
        prev && caseRes.data.some((c) => c.id === prev) ? prev : (caseRes.data[0]?.id ?? ''),
      );
    } else {
      setFeedback({ kind: 'error', message: caseRes.error.message });
    }
    if (packRes.ok) {
      setPacks(packRes.data);
    }
  }, [bridge]);

  const loadDetail = useCallback(
    async (caseId: string) => {
      if (!bridge.available || !caseId) {
        setCaseDetail(null);
        return;
      }
      const res = await bridge.api.getForensicCaseDetail({ caseId });
      if (res.ok) {
        setCaseDetail(res.data);
      } else {
        setFeedback({ kind: 'error', message: res.error.message });
      }
    },
    [bridge],
  );

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (selectedCaseId) {
      void loadDetail(selectedCaseId);
    } else {
      setCaseDetail(null);
    }
  }, [selectedCaseId, loadDetail]);

  const runAction = async <T,>(fn: () => Promise<T>, successMsg?: string): Promise<T | null> => {
    setBusy(true);
    setFeedback(null);
    try {
      const value = await fn();
      if (successMsg) setFeedback({ kind: 'success', message: successMsg });
      return value;
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Forensic operation failed.',
      });
      return null;
    } finally {
      setBusy(false);
    }
  };

  if (!bridge.available) {
    return (
      <div className="space-y-6">
        <header className="space-y-2 border-b border-border-subtle pb-5">
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
            Digital Forensics
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl">
            Evidence preservation, static artefact inspection, PCAP/PCAPNG analysis, IOC correlation, and timeline reconstruction.
          </p>
        </header>
        <UnavailableState title="Electron Desktop Bridge Required" description={bridge.reason} />
      </div>
    );
  }

  const tabs: ReadonlyArray<{ id: ForensicTab; label: string }> = [
    { id: 'evidence', label: `Evidence Locker (${caseDetail?.evidence.length ?? 0})` },
    { id: 'files', label: `File Analysis (${caseDetail?.analyses.length ?? 0})` },
    { id: 'network', label: `Network Forensics (${caseDetail?.captures.length ?? 0})` },
    { id: 'iocs', label: `IOC Explorer (${caseDetail?.iocs.length ?? 0})` },
    { id: 'timeline', label: `Timeline (${caseDetail?.timeline.length ?? 0})` },
    { id: 'findings', label: `Findings (${caseDetail?.findings.length ?? 0})` },
  ];

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-5">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
            <span>Phase 8 — Intelligence &amp; Forensics</span>
            <span aria-hidden="true">·</span>
            <span>Immutable local custody, zero-execution parsing &amp; offline IOC correlation</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
            Digital Forensics
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
            Preserve raw evidence with SHA-256 digests, dissect PCAP/PCAPNG captures, inspect files without executing code, correlate indicators offline, and reconstruct dual-timestamp incident timelines.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => setShowCreate((v) => !v)}>
            <FolderPlus className="w-3.5 h-3.5" />
            New Case
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            onClick={() => {
              void loadList();
              if (selectedCaseId) void loadDetail(selectedCaseId);
            }}
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </Button>
        </div>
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

      {showCreate && (
        <Panel title="Create Investigation Case">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs">
            <label className="space-y-1 sm:col-span-2">
              <span className="text-text-muted">Case Title</span>
              <input
                type="text"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g. Treasury Workstation Data Transfer"
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              />
            </label>
            <label className="space-y-1">
              <span className="text-text-muted">Organisation</span>
              <input
                type="text"
                value={newOrg}
                onChange={(e) => setNewOrg(e.target.value)}
                placeholder="Meridian Financial Group"
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              />
            </label>
            <label className="space-y-1">
              <span className="text-text-muted">Severity</span>
              <select
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value as typeof newSeverity)}
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </label>
            <div className="sm:col-span-4 flex items-center gap-2 pt-1">
              <Button
                variant="primary"
                size="sm"
                disabled={busy || newTitle.trim().length < 3 || newOrg.trim().length < 2}
                onClick={() =>
                  void runAction(async () => {
                    const res = await bridge.api.createForensicCase({
                      title: newTitle.trim(),
                      organisation: newOrg.trim(),
                      severity: newSeverity,
                    });
                    if (!res.ok) throw new Error(res.error.message);
                    setShowCreate(false);
                    setNewTitle('');
                    setNewOrg('');
                    await loadList();
                    setSelectedCaseId(res.data.id);
                    return res.data;
                  }, 'Investigation case created.')
                }
              >
                Create Case
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
            </div>
          </div>
        </Panel>
      )}

      <Panel
        title="Active Case & Investigation Packs"
        description="Switch between open cases or load a bundled corporate incident pack with preserved logs, documents, and binary packet captures."
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-end gap-3 text-xs">
            <label className="space-y-1 min-w-[260px] flex-1 max-w-md">
              <span className="text-text-muted">Selected Case</span>
              <select
                value={selectedCaseId}
                onChange={(e) => setSelectedCaseId(e.target.value)}
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              >
                {cases.length === 0 && <option value="">No cases yet — load a pack or create one</option>}
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.caseNumber} — {c.title} ({c.organisation})
                  </option>
                ))}
              </select>
            </label>

            {caseDetail && (
              <label className="space-y-1">
                <span className="text-text-muted">Status</span>
                <select
                  value={caseDetail.summary.status}
                  disabled={busy}
                  onChange={(e) => {
                    const status = e.target.value as ForensicCaseStatus;
                    void runAction(async () => {
                      const res = await bridge.api.updateForensicCaseStatus({
                        caseId: caseDetail.summary.id,
                        status,
                      });
                      if (!res.ok) throw new Error(res.error.message);
                      await loadList();
                      await loadDetail(caseDetail.summary.id);
                    }, `Case status updated to ${status}.`);
                  }}
                  className="rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
                >
                  <option value="open">open</option>
                  <option value="active">active</option>
                  <option value="on-hold">on-hold</option>
                  <option value="closed">closed</option>
                </select>
              </label>
            )}
          </div>

          {packs.length > 0 && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 pt-2 border-t border-border-subtle">
              {packs.map((pack) => (
                <div
                  key={pack.id}
                  className="rounded-md border border-border-subtle bg-canvas p-3 flex flex-col justify-between gap-3 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-text-muted">{pack.caseNumber}</span>
                      <span className="text-[11px] text-text-muted">{pack.severity}</span>
                    </div>
                    <div className="font-semibold text-text-primary">{pack.title}</div>
                    <div className="text-[11px] text-text-secondary">{pack.organisation}</div>
                    <p className="text-[11px] text-text-muted leading-relaxed">{pack.summary}</p>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() =>
                      void runAction(async () => {
                        const res = await bridge.api.loadForensicCasePack({ packId: pack.id });
                        if (!res.ok) throw new Error(res.error.message);
                        await loadList();
                        setSelectedCaseId(res.data.summary.id);
                        setCaseDetail(res.data);
                      }, `Loaded investigation pack ${pack.caseNumber}.`)
                    }
                  >
                    <Package className="w-3.5 h-3.5" />
                    Load Pack ({pack.artefactCount})
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </Panel>

      {caseDetail && (
        <div className="space-y-4">
          <nav aria-label="Forensic workspace tabs" className="flex flex-wrap gap-1 border-b border-border-subtle">
            {tabs.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors ${
                  tab === t.id
                    ? 'border-accent text-text-primary'
                    : 'border-transparent text-text-secondary hover:text-text-primary'
                }`}
              >
                {t.label}
              </button>
            ))}
          </nav>

          {tab === 'evidence' && (
            <EvidenceLockerTab
              caseDetail={caseDetail}
              labs={managedLabs}
              busy={busy}
              onReportError={(msg) => setFeedback({ kind: 'error', message: msg })}
              onVerifyIntegrity={async (evidenceId) => {
                await runAction(async () => {
                  const res = await bridge.api.verifyForensicIntegrity({
                    caseId: caseDetail.summary.id,
                    evidenceId,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                  const ok = res.data.integrityStatus === 'verified';
                  setFeedback({
                    kind: ok ? 'success' : 'error',
                    message: ok
                      ? `SHA-256 verified (${res.data.sha256.slice(0, 16)}…).`
                      : `Integrity mismatch detected! Stored digest ${res.data.sha256.slice(0, 16)}… does not match current bytes.`,
                  });
                });
              }}
              onAnalyze={async (evidenceId) => {
                await runAction(async () => {
                  const res = await bridge.api.analyzeForensicEvidence({
                    caseId: caseDetail.summary.id,
                    evidenceId,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                }, 'Static analysis completed.');
              }}
              onParseCapture={async (evidenceId) => {
                await runAction(async () => {
                  const res = await bridge.api.parseForensicCapture({
                    caseId: caseDetail.summary.id,
                    evidenceId,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                }, 'Packet capture parsed.');
              }}
              onImportFile={async (payload) => {
                await runAction(async () => {
                  const res = await bridge.api.importForensicEvidence({
                    caseId: caseDetail.summary.id,
                    ...payload,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                }, `Preserved "${payload.filename}" in evidence locker.`);
              }}
              onImportPlatformRefs={async (sourceKind) => {
                await runAction(async () => {
                  const res = await bridge.api.importForensicPlatformRefs({
                    caseId: caseDetail.summary.id,
                    sourceKind,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                  setFeedback({
                    kind: 'success',
                    message: `Imported ${res.data.importedCount} reference record(s) from ${sourceKind}.`,
                  });
                });
              }}
              onRequestAcquisition={async (input) => {
                return runAction(async () => {
                  const res = await bridge.api.requestForensicAcquisition({
                    caseId: caseDetail.summary.id,
                    ...input,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  return res.data;
                });
              }}
              onConfirmAcquisition={async (ticket, decision) => {
                await runAction(async () => {
                  const res = await bridge.api.confirmForensicAcquisition({
                    acquisitionJobId: ticket.acquisitionJobId,
                    approvalId: ticket.approvalId,
                    decision,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                  setFeedback({
                    kind: decision === 'deny' ? 'error' : 'success',
                    message: res.data.message,
                  });
                });
              }}
            />
          )}

          {tab === 'files' && <FileAnalysisTab caseDetail={caseDetail} />}
          {tab === 'network' && <NetworkForensicsTab caseDetail={caseDetail} />}

          {tab === 'iocs' && (
            <IocExplorerTab
              caseDetail={caseDetail}
              busy={busy}
              onCreateIoc={async (input) => {
                await runAction(async () => {
                  const res = await bridge.api.createForensicIoc({
                    caseId: caseDetail.summary.id,
                    ...input,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                }, 'IOC added to case.');
              }}
              onCorrelate={async () => {
                await runAction(async () => {
                  const res = await bridge.api.correlateForensicIocs({
                    caseId: caseDetail.summary.id,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                  setFeedback({
                    kind: 'success',
                    message: `Correlation complete: ${res.data.length} match(es) recorded.`,
                  });
                });
              }}
            />
          )}

          {tab === 'timeline' && (
            <ForensicTimelineTab
              caseDetail={caseDetail}
              busy={busy}
              onRebuild={async () => {
                await runAction(async () => {
                  const res = await bridge.api.rebuildForensicTimeline({
                    caseId: caseDetail.summary.id,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                  setFeedback({
                    kind: 'success',
                    message: `Rebuilt ${res.data.eventCount} timeline event(s) and ${res.data.correlationCount} correlation(s).`,
                  });
                });
              }}
              onAddNote={async (input) => {
                await runAction(async () => {
                  const res = await bridge.api.addForensicTimelineNote({
                    caseId: caseDetail.summary.id,
                    ...input,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                }, 'Analyst note appended to timeline.');
              }}
            />
          )}

          {tab === 'findings' && (
            <FindingsTab
              caseDetail={caseDetail}
              busy={busy}
              onAddFinding={async (input) => {
                await runAction(async () => {
                  const res = await bridge.api.addForensicFinding({
                    caseId: caseDetail.summary.id,
                    ...input,
                  });
                  if (!res.ok) throw new Error(res.error.message);
                  await loadDetail(caseDetail.summary.id);
                }, 'Forensic finding saved.');
              }}
            />
          )}
        </div>
      )}
    </div>
  );
}
