import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cpu,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  AiContextScopeType,
  AiInteractionRecord,
  AiProviderCapabilities,
  AiProviderId,
} from '@shared/contracts/ai';
import type { ForensicCaseSummary } from '@shared/contracts/forensics';
import type { DesktopState } from '@/hooks/useDesktopState';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { formatTimestamp } from '@/services/desktop-client';

export interface AiAssistantViewProps {
  readonly state: DesktopState;
}

const SCOPE_OPTIONS: ReadonlyArray<{ id: AiContextScopeType; label: string }> = [
  { id: 'general', label: 'Platform Overview' },
  { id: 'forensic-case', label: 'Forensic Case' },
  { id: 'operation-run', label: 'Operational Tool Run' },
  { id: 'defensive-investigation', label: 'Defensive Investigation' },
  { id: 'mission-instance', label: 'Mission Attempt' },
  { id: 'network-lab', label: 'Lab Network Observations' },
];

export function AiAssistantView({ state }: AiAssistantViewProps) {
  const { bridge } = state;

  const [providers, setProviders] = useState<AiProviderCapabilities[]>([]);
  const [interactions, setInteractions] = useState<AiInteractionRecord[]>([]);
  const [forensicCases, setForensicCases] = useState<ForensicCaseSummary[]>([]);
  const [scopeType, setScopeType] = useState<AiContextScopeType>('general');
  const [scopeRefId, setScopeRefId] = useState('');
  const [question, setQuestion] = useState('');
  const [selectedProviderId, setSelectedProviderId] = useState<AiProviderId>('gemini');
  const [ollamaUrlDraft, setOllamaUrlDraft] = useState('http://127.0.0.1:11434');
  const [ollamaModelDraft, setOllamaModelDraft] = useState('llama3.2');
  const [inFlightRequestId, setInFlightRequestId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);

  const refresh = useCallback(async () => {
    if (!bridge.available) return;
    const [provRes, intRes, caseRes] = await Promise.all([
      bridge.api.listAiProviders(),
      bridge.api.listAiInteractions({ limit: 15 }),
      bridge.api.listForensicCases(),
    ]);
    if (provRes.ok) {
      setProviders(provRes.data);
      const active = provRes.data.find((p) => p.isActive) ?? provRes.data[0];
      if (active) setSelectedProviderId(active.providerId);
      const ollama = provRes.data.find((p) => p.providerId === 'ollama');
      if (ollama) {
        if (ollama.endpointUrl) setOllamaUrlDraft(ollama.endpointUrl);
        setOllamaModelDraft(ollama.selectedModel);
      }
    }
    if (intRes.ok) setInteractions(intRes.data);
    if (caseRes.ok) setForensicCases(caseRes.data);
  }, [bridge]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    setScopeRefId('');
  }, [scopeType]);

  if (!bridge.available) {
    return (
      <div className="space-y-6">
        <header className="space-y-2 border-b border-border-subtle pb-5">
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
            AI Security Assistant
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl">
            Advisory-only investigation and learning assistant with secret redaction and Execution Broker approval boundaries.
          </p>
        </header>
        <UnavailableState title="Electron Desktop Bridge Required" description={bridge.reason} />
      </div>
    );
  }

  const handleValidate = async (providerId: AiProviderId) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await bridge.api.validateAiProvider({ providerId });
      if (!res.ok) throw new Error(res.error.message);
      setFeedback({
        kind: res.data.valid ? 'success' : 'error',
        message: `${providerId}: ${res.data.detail}`,
      });
      await refresh();
    } catch (err) {
      setFeedback({ kind: 'error', message: err instanceof Error ? err.message : 'Validation failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleConfigure = async (patch: {
    providerId: AiProviderId;
    setActive?: boolean;
    modelName?: string;
    endpointUrl?: string;
  }) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await bridge.api.configureAiProvider(patch);
      if (!res.ok) throw new Error(res.error.message);
      setProviders(res.data);
      setFeedback({ kind: 'success', message: `Updated ${patch.providerId} configuration.` });
    } catch (err) {
      setFeedback({ kind: 'error', message: err instanceof Error ? err.message : 'Configuration update failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleAsk = async () => {
    if (question.trim().length < 3) return;
    const reqId = `air-${crypto.randomUUID()}`;
    setInFlightRequestId(reqId);
    setBusy(true);
    setFeedback(null);
    try {
      const res = await bridge.api.askAiAssistant({
        requestId: reqId,
        providerId: selectedProviderId,
        scopeType,
        scopeRefId: scopeRefId.trim() || undefined,
        question: question.trim(),
      });
      if (!res.ok) throw new Error(res.error.message);
      setQuestion('');
      await refresh();
      setFeedback({ kind: 'success', message: `Advisory analysis completed (${res.data.providerId}/${res.data.modelName}).` });
    } catch (err) {
      setFeedback({ kind: 'error', message: err instanceof Error ? err.message : 'AI request failed.' });
      await refresh();
    } finally {
      setInFlightRequestId(null);
      setBusy(false);
    }
  };

  const handleCancel = async () => {
    if (!inFlightRequestId) return;
    await bridge.api.cancelAiRequest({ requestId: inFlightRequestId });
    setFeedback({ kind: 'error', message: 'Cancellation signal sent for active AI request.' });
  };

  const handleProposalDecision = async (
    proposalId: string,
    decision: 'prepare-approval' | 'reject',
  ) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await bridge.api.submitAiProposalDecision({ proposalId, decision });
      if (!res.ok) throw new Error(res.error.message);
      setFeedback({ kind: 'success', message: res.data.note });
      await refresh();
    } catch (err) {
      setFeedback({ kind: 'error', message: err instanceof Error ? err.message : 'Proposal action failed.' });
    } finally {
      setBusy(false);
    }
  };

  const renderScopeSelector = () => {
    if (scopeType === 'general') return null;
    if (scopeType === 'forensic-case') {
      return (
        <select
          value={scopeRefId}
          onChange={(e) => setScopeRefId(e.target.value)}
          className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
        >
          <option value="">Latest forensic case</option>
          {forensicCases.map((c) => (
            <option key={c.id} value={c.id}>
              {c.caseNumber} — {c.title}
            </option>
          ))}
        </select>
      );
    }
    if (scopeType === 'operation-run') {
      return (
        <select
          value={scopeRefId}
          onChange={(e) => setScopeRefId(e.target.value)}
          className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
        >
          <option value="">Latest operational run</option>
          {state.operationalRuns.map((r) => (
            <option key={r.id} value={r.id}>
              {r.toolId} ({r.status} · {r.executionTruth})
            </option>
          ))}
        </select>
      );
    }
    if (scopeType === 'defensive-investigation') {
      return (
        <select
          value={scopeRefId}
          onChange={(e) => setScopeRefId(e.target.value)}
          className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
        >
          <option value="">Latest defensive investigation</option>
          {state.investigations.map((inv) => (
            <option key={inv.id} value={inv.id}>
              {inv.title} ({inv.status})
            </option>
          ))}
        </select>
      );
    }
    if (scopeType === 'mission-instance') {
      return (
        <select
          value={scopeRefId}
          onChange={(e) => setScopeRefId(e.target.value)}
          className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
        >
          <option value="">Latest mission attempt</option>
          {state.missionHistory.map((m) => (
            <option key={m.id} value={m.id}>
              {m.missionTitle} ({m.state})
            </option>
          ))}
        </select>
      );
    }
    return (
      <select
        value={scopeRefId}
        onChange={(e) => setScopeRefId(e.target.value)}
        className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
      >
        <option value="">Primary managed lab</option>
        {state.managedLabs.map((l) => (
          <option key={l.id} value={l.id}>
            {l.name} ({l.lifecycleState})
          </option>
        ))}
      </select>
    );
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-5">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
            <span>Phase 8 — Intelligence Engine</span>
            <span aria-hidden="true">·</span>
            <span>Advisory-only · Redacted context · Zero execution bypass</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
            AI Security Assistant
          </h1>
          <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
            Explain tool runs, mission progress, network observations, defensive alerts, and forensic evidence. Secrets are scrubbed in the main process, untrusted artefacts are fenced as data, and all proposed actions require manual Execution Broker approval.
          </p>
        </div>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => void refresh()}>
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Status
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

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {providers.map((p) => (
          <Panel
            key={p.providerId}
            title={p.displayName}
            description={p.detail}
            actions={
              <div className="flex items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium ${
                    p.status === 'ready'
                      ? 'bg-emerald-950/60 text-status-ready'
                      : p.status === 'unconfigured'
                        ? 'bg-amber-950/60 text-amber-300'
                        : 'bg-surface-hover text-text-muted'
                  }`}
                >
                  {p.status === 'ready' ? (
                    <CheckCircle2 className="w-3 h-3" />
                  ) : (
                    <AlertTriangle className="w-3 h-3" />
                  )}
                  {p.status}
                </span>
                {p.isActive && (
                  <span className="rounded bg-blue-950/70 px-2 py-0.5 text-[11px] text-blue-300">
                    Active
                  </span>
                )}
              </div>
            }
          >
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center gap-3 text-text-muted">
                <span className="inline-flex items-center gap-1">
                  <Cpu className="w-3.5 h-3.5" />
                  Kind: {p.kind}
                </span>
                {p.providerId === 'gemini' && (
                  <span className="inline-flex items-center gap-1">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Main-process key source: {p.credentialSource} (OS vault: {p.osEncryptionAvailable ? 'available' : 'unavailable'})
                  </span>
                )}
              </div>

              {p.providerId === 'gemini' ? (
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={p.selectedModel}
                    onChange={(e) =>
                      void handleConfigure({ providerId: 'gemini', modelName: e.target.value })
                    }
                    className="rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
                  >
                    {p.availableModels.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                  <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handleValidate('gemini')}>
                    Validate
                  </Button>
                  {!p.isActive && (
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() => void handleConfigure({ providerId: 'gemini', setActive: true })}
                    >
                      Use Gemini
                    </Button>
                  )}
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <input
                      type="text"
                      value={ollamaUrlDraft}
                      onChange={(e) => setOllamaUrlDraft(e.target.value)}
                      placeholder="http://127.0.0.1:11434"
                      className="rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 font-mono text-[11px] text-text-primary"
                    />
                    <input
                      type="text"
                      value={ollamaModelDraft}
                      onChange={(e) => setOllamaModelDraft(e.target.value)}
                      placeholder="llama3.2"
                      list="ollama-pulled-models"
                      className="rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 font-mono text-[11px] text-text-primary"
                    />
                    <datalist id="ollama-pulled-models">
                      {p.availableModels.map((m) => (
                        <option key={m} value={m} />
                      ))}
                    </datalist>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() =>
                        void handleConfigure({
                          providerId: 'ollama',
                          endpointUrl: ollamaUrlDraft,
                          modelName: ollamaModelDraft,
                        })
                      }
                    >
                      Save Loopback Config
                    </Button>
                    <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handleValidate('ollama')}>
                      Probe Local Daemon
                    </Button>
                    {!p.isActive && (
                      <Button
                        size="sm"
                        variant="primary"
                        disabled={busy}
                        onClick={() => void handleConfigure({ providerId: 'ollama', setActive: true })}
                      >
                        Use Ollama
                      </Button>
                    )}
                  </div>
                </div>
              )}
            </div>
          </Panel>
        ))}
      </div>

      <Panel
        title="Ask Advisory Security Assistant"
        description="Context is assembled from SQLite with secret redaction and untrusted-data framing. Prompts never trigger direct tool execution."
      >
        <div className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="space-y-1">
              <span className="text-text-muted">Provider</span>
              <select
                value={selectedProviderId}
                onChange={(e) => setSelectedProviderId(e.target.value as AiProviderId)}
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              >
                <option value="gemini">Google Gemini (Cloud)</option>
                <option value="ollama">Ollama (Local Daemon)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-text-muted">Context Domain</span>
              <select
                value={scopeType}
                onChange={(e) => setScopeType(e.target.value as AiContextScopeType)}
                className="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-primary"
              >
                {SCOPE_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-text-muted">Target Record (optional)</span>
              {renderScopeSelector() ?? (
                <div className="rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-text-muted">
                  Recent platform overview
                </div>
              )}
            </label>
          </div>

          <textarea
            rows={3}
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask the assistant to explain findings, packet sessions, mission objectives, or next safe investigative checks..."
            className="w-full rounded-md border border-border-subtle bg-canvas p-2.5 text-xs text-text-primary"
          />

          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="primary"
              disabled={busy || question.trim().length < 3}
              onClick={() => void handleAsk()}
            >
              <Send className="w-3.5 h-3.5" />
              Request Advisory Analysis
            </Button>
            {inFlightRequestId && (
              <Button size="sm" variant="secondary" onClick={() => void handleCancel()}>
                <XCircle className="w-3.5 h-3.5" />
                Cancel Request
              </Button>
            )}
          </div>
        </div>
      </Panel>

      <Panel
        title={`Advisory History (${interactions.length})`}
        description="Observed evidence citations, AI interpretations, uncertainties, and Execution-Broker-gated action proposals remain strictly separated."
      >
        {interactions.length === 0 ? (
          <div className="text-xs text-text-muted flex items-center gap-2 py-2">
            <Bot className="w-4 h-4" />
            <span>No AI assistant interactions recorded yet.</span>
          </div>
        ) : (
          <div className="space-y-4">
            {interactions.map((item) => (
              <div
                key={item.id}
                className="rounded-lg border border-border-subtle bg-canvas p-4 space-y-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle pb-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[11px] rounded bg-surface px-2 py-0.5 text-text-secondary">
                      {item.providerId}/{item.modelName}
                    </span>
                    <span className="rounded bg-amber-950/60 px-2 py-0.5 text-[11px] text-amber-200 uppercase tracking-wide">
                      {item.epistemicLabel} — Advisory Only
                    </span>
                    <span className="text-text-muted">{item.redactedContextSummary}</span>
                  </div>
                  <span className="text-text-muted">{formatTimestamp(item.createdAt)}</span>
                </div>

                <div className="text-text-primary font-medium">
                  Analyst prompt: {item.userPromptRedacted}
                </div>

                {item.errorMessage && (
                  <div className="rounded border border-red-900/50 bg-surface px-3 py-2 text-status-unavailable">
                    {item.errorCode}: {item.errorMessage}
                  </div>
                )}

                {item.response && (
                  <div className="space-y-3">
                    <p className="text-text-secondary leading-relaxed">{item.response.summary}</p>

                    {item.response.observedFacts.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-medium text-emerald-300">
                          Observed Facts Cited from Context
                        </div>
                        <ul className="space-y-1 pl-4 list-disc text-text-secondary">
                          {item.response.observedFacts.map((fact, idx) => (
                            <li key={idx}>
                              {fact.statement}{' '}
                              <span className="font-mono text-[11px] text-text-muted">
                                [{fact.sourceRef}]
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {item.response.interpretations.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-medium text-amber-300">
                          AI Interpretations (Requires Analyst Verification)
                        </div>
                        <ul className="space-y-1 pl-4 list-disc text-text-secondary">
                          {item.response.interpretations.map((interp, idx) => (
                            <li key={idx}>
                              <span className="uppercase font-mono text-[10px] text-text-muted mr-1.5">
                                [{interp.confidence}]
                              </span>
                              {interp.statement}{' '}
                              <span className="text-text-muted">(Basis: {interp.basis})</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {item.response.uncertainties.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-medium text-text-muted">
                          Uncertainties &amp; Limitations
                        </div>
                        <ul className="space-y-1 pl-4 list-disc text-text-muted">
                          {item.response.uncertainties.map((u, idx) => (
                            <li key={idx}>{u}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {item.response.recommendations.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-medium text-blue-300">Recommended Next Steps</div>
                        <ul className="space-y-1 pl-4 list-disc text-text-secondary">
                          {item.response.recommendations.map((rec, idx) => (
                            <li key={idx}>
                              <span className="font-mono text-[10px] uppercase text-text-muted mr-1.5">
                                [{rec.riskLevel}]
                              </span>
                              {rec.action} — <span className="text-text-muted">{rec.rationale}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {item.proposals.length > 0 && (
                  <div className="space-y-2 border-t border-border-subtle pt-3">
                    <div className="flex items-center gap-1.5 font-medium text-text-primary">
                      <ShieldAlert className="w-4 h-4 text-amber-300" />
                      Proposed Actions (Execution Broker Approval Required)
                    </div>
                    {item.proposals.map((prop) => (
                      <div
                        key={prop.id}
                        className="flex flex-wrap items-center justify-between gap-3 rounded border border-border-subtle bg-surface p-2.5"
                      >
                        <div className="space-y-0.5">
                          <div className="font-mono text-[11px] text-text-primary">
                            {prop.toolId} · target={prop.targetId} · risk={prop.riskLevel} · status={prop.status}
                          </div>
                          <div className="text-text-secondary">{prop.rationale}</div>
                          <div className="text-text-muted">Expected effect: {prop.expectedEffect}</div>
                          {prop.linkedApprovalId && (
                            <div className="font-mono text-[11px] text-emerald-300">
                              Broker Approval Pending: {prop.linkedApprovalId}
                            </div>
                          )}
                        </div>
                        {prop.status === 'proposed' && (
                          <div className="flex items-center gap-2">
                            <Button
                              size="sm"
                              variant="primary"
                              disabled={busy}
                              onClick={() => void handleProposalDecision(prop.id, 'prepare-approval')}
                            >
                              Prepare Broker Approval
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busy}
                              onClick={() => void handleProposalDecision(prop.id, 'reject')}
                            >
                              Reject
                            </Button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
