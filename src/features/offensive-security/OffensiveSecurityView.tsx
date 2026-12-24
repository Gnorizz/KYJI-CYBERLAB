import { useEffect, useState } from 'react';
import {
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  TerminalSquare,
  XCircle,
} from 'lucide-react';
import type {
  LabSessionEvent,
  OperationApprovalTicket,
  OperationalRunDetail,
  SessionCommandApprovalTicket,
  SessionOpenApprovalTicket,
  ToolId,
} from '@shared/contracts/operations';
import type { ManagedLabDetail } from '@shared/contracts/range';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';

export interface OffensiveSecurityViewProps {
  readonly state: DesktopState;
}

const AVAILABILITY_TONE: Record<string, string> = {
  available: 'text-status-ready',
  unknown: 'text-text-secondary',
  'lab-stopped': 'text-status-scheduled',
  'target-stopped': 'text-status-scheduled',
  'dependency-missing': 'text-status-unavailable',
  'policy-blocked': 'text-status-unavailable',
  'isolation-unverified': 'text-status-unavailable',
  'provider-unsupported': 'text-status-unimplemented',
  'target-capability-missing': 'text-status-unavailable',
  unavailable: 'text-status-unavailable',
};

const CONFIDENCE_TONE: Record<string, string> = {
  confirmed: 'text-status-ready',
  potential: 'text-status-scheduled',
  inconclusive: 'text-text-secondary',
  unavailable: 'text-status-unavailable',
};

export function OffensiveSecurityView({ state }: OffensiveSecurityViewProps) {
  const {
    bridge,
    managedLabs,
    operationalTools,
    toolCapabilities,
    operationalRuns,
    operationEvidence,
    labSessions,
    busyAction,
    actionFeedback,
  } = state;

  const [selectedLabId, setSelectedLabId] = useState<string>('');
  const [labDetail, setLabDetail] = useState<ManagedLabDetail | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState<string>('');
  const [selectedToolId, setSelectedToolId] = useState<ToolId>('network-discovery');

  // Typed parameter form state
  const [discoveryMaxHosts, setDiscoveryMaxHosts] = useState<number>(16);
  const [enumPortsText, setEnumPortsText] = useState<string>('80, 443');
  const [grabBanner, setGrabBanner] = useState<boolean>(true);
  const [httpPort, setHttpPort] = useState<number>(80);
  const [httpScheme, setHttpScheme] = useState<'http' | 'https'>('http');
  const [httpPath, setHttpPath] = useState<string>('/');
  const [httpMethod, setHttpMethod] = useState<'GET' | 'HEAD'>('HEAD');
  const [dnsQueryName, setDnsQueryName] = useState<string>('lab.local');
  const [dnsRecordType, setDnsRecordType] = useState<'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'NS'>('A');
  const [dnsPort, setDnsPort] = useState<number>(53);

  const [pendingTicket, setPendingTicket] = useState<OperationApprovalTicket | null>(null);
  const [selectedRun, setSelectedRun] = useState<OperationalRunDetail | null>(null);

  // Isolated container session state (Broker-gated open & command approvals)
  const [pendingSessionOpenTicket, setPendingSessionOpenTicket] =
    useState<SessionOpenApprovalTicket | null>(null);
  const [pendingSessionCmdTicket, setPendingSessionCmdTicket] =
    useState<SessionCommandApprovalTicket | null>(null);
  const [sessionCmd, setSessionCmd] = useState<string>('whoami');
  const [sessionLog, setSessionLog] = useState<LabSessionEvent[]>([]);

  useEffect(() => {
    if (!selectedLabId && managedLabs.length > 0) {
      setSelectedLabId(managedLabs[0]!.id);
    }
  }, [managedLabs, selectedLabId]);

  useEffect(() => {
    if (!bridge.available || !selectedLabId) {
      setLabDetail(null);
      setSelectedTargetId('');
      return;
    }
    let cancelled = false;
    void state.getManagedLabDetails(selectedLabId).then((detail) => {
      if (cancelled || !detail) return;
      setLabDetail(detail);
      setSelectedTargetId((prev) =>
        detail.targets.some((t) => t.id === prev) ? prev : (detail.targets[0]?.id ?? ''),
      );
    });
    return () => {
      cancelled = true;
    };
  }, [bridge.available, selectedLabId, state.getManagedLabDetails]);

  useEffect(() => {
    if (!bridge.available) return;
    void state.checkToolCapabilities(
      selectedLabId
        ? selectedTargetId
          ? { labId: selectedLabId, targetId: selectedTargetId }
          : { labId: selectedLabId }
        : undefined,
    );
  }, [bridge.available, selectedLabId, selectedTargetId, state.checkToolCapabilities]);

  const activeSession = labSessions.find((s) => s.state === 'active') ?? null;

  const buildParams = (): Record<string, unknown> => {
    switch (selectedToolId) {
      case 'network-discovery':
        return {
          subnetCidr: labDetail?.network?.subnetCidr ?? undefined,
          maxHosts: discoveryMaxHosts,
          probeTimeoutMs: 1000,
        };
      case 'service-enumeration': {
        const ports = enumPortsText
          .split(',')
          .map((s) => Number.parseInt(s.trim(), 10))
          .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
        return {
          ports: ports.length > 0 ? ports : [80],
          connectTimeoutMs: 1200,
          grabBanner,
        };
      }
      case 'http-inspection':
        return {
          port: httpPort,
          scheme: httpScheme,
          path: httpPath.startsWith('/') ? httpPath : `/${httpPath}`,
          method: httpMethod,
          followRedirects: false,
          maxResponseBytes: 8192,
        };
      case 'dns-inspection':
        return {
          queryName: dnsQueryName.trim(),
          recordType: dnsRecordType,
          resolverPort: dnsPort,
        };
      case 'web-security-check':
        return {
          port: httpPort,
          scheme: httpScheme,
          path: httpPath.startsWith('/') ? httpPath : `/${httpPath}`,
          checkHeaders: true,
          checkCookies: true,
          checkTlsMetadata: true,
        };
    }
  };

  const handleRequestRun = async () => {
    if (!selectedLabId || !selectedTargetId) return;
    const ticket = await state.requestOperation({
      labId: selectedLabId,
      targetId: selectedTargetId,
      toolId: selectedToolId,
      params: buildParams(),
    });
    if (ticket) {
      setPendingTicket(ticket);
    }
  };

  const handleConfirm = async (decision: 'grant' | 'deny') => {
    if (!pendingTicket) return;
    const result = await state.confirmOperation({
      runId: pendingTicket.runId,
      jobId: pendingTicket.jobId,
      approvalId: pendingTicket.approvalId,
      decision,
    });
    setPendingTicket(null);
    if (result) {
      setSelectedRun(result);
    }
  };

  const handleRequestSessionOpen = async () => {
    if (!selectedLabId || !selectedTargetId) return;
    const ticket = await state.requestSessionOpen(selectedLabId, selectedTargetId);
    if (ticket) {
      setPendingSessionOpenTicket(ticket);
    }
  };

  const handleConfirmSessionOpen = async (decision: 'grant' | 'deny') => {
    if (!pendingSessionOpenTicket) return;
    await state.confirmSessionOpen({
      jobId: pendingSessionOpenTicket.jobId,
      approvalId: pendingSessionOpenTicket.approvalId,
      decision,
    });
    setPendingSessionOpenTicket(null);
  };

  const handleRequestSessionCmd = async () => {
    if (!activeSession || !sessionCmd.trim()) return;
    const res = await state.requestSessionCommand(activeSession.id, sessionCmd.trim());
    if (!res) return;
    if (res.status === 'rejected' && res.event) {
      setSessionLog((prev) => [...prev.slice(-30), res.event!]);
    } else if (res.status === 'awaiting_approval' && res.ticket) {
      setPendingSessionCmdTicket(res.ticket);
    }
  };

  const handleConfirmSessionCmd = async (decision: 'grant' | 'deny') => {
    if (!pendingSessionCmdTicket) return;
    const res = await state.confirmSessionCommand({
      sessionId: pendingSessionCmdTicket.sessionId,
      jobId: pendingSessionCmdTicket.jobId,
      approvalId: pendingSessionCmdTicket.approvalId,
      decision,
    });
    setPendingSessionCmdTicket(null);
    if (res?.event) {
      setSessionLog((prev) => [...prev.slice(-30), res.event!]);
    }
  };

  const selectedCap = toolCapabilities.find((c) => c.toolId === selectedToolId) ?? null;

  return (
    <div className="space-y-6">
      <header className="space-y-2 border-b border-border-subtle pb-5">
        <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
          <span>Phase 5 — First Real Operations</span>
          <span aria-hidden="true">·</span>
          <span>Approval-gated &amp; isolated container execution only</span>
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
          Offensive Security
        </h1>
        <p className="text-sm text-text-secondary max-w-3xl leading-relaxed">
          Bounded discovery, enumeration, HTTP/DNS inspection, and safe web security checks executed
          strictly inside owned, running, internally isolated lab containers via the Execution
          Broker. No host execution fallback, no auto-downloads, and no exploitation tools.
        </p>
      </header>

      {actionFeedback && (
        <div
          role={actionFeedback.kind === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-xs ${
            actionFeedback.kind === 'error'
              ? 'border-red-900/50 bg-surface text-status-unavailable'
              : 'border-emerald-900/50 bg-surface text-status-ready'
          }`}
        >
          <span>{actionFeedback.message}</span>
          <Button variant="ghost" size="sm" onClick={state.clearFeedback}>
            Dismiss
          </Button>
        </div>
      )}

      {!bridge.available && (
        <UnavailableState
          title="Desktop IPC unavailable — browser preview"
          description={bridge.reason}
          detail="Operational tools and isolated container sessions require the Electron desktop runtime and a verified local Docker lab provider. Zero tool results are fabricated in browser preview."
        />
      )}

      {bridge.available && (
        <>
          {/* Scope & Target Selector */}
          <Panel
            title="Lab, Target & Scope Context"
            description="Select an explicit managed lab and target container. Tools remain blocked unless isolation, ownership, running state, and scope policy are verified."
            actions={
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  void state.checkToolCapabilities(
                    selectedLabId
                      ? selectedTargetId
                        ? { labId: selectedLabId, targetId: selectedTargetId }
                        : { labId: selectedLabId }
                      : undefined,
                  )
                }
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Refresh capabilities</span>
              </Button>
            }
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
              <label className="space-y-1">
                <span className="text-text-secondary">Managed Lab</span>
                <select
                  value={selectedLabId}
                  onChange={(e) => setSelectedLabId(e.target.value)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                >
                  {managedLabs.length === 0 ? (
                    <option value="">No managed labs configured</option>
                  ) : (
                    managedLabs.map((l) => (
                      <option key={l.id} value={l.id}>
                        {l.name} ({l.lifecycleState})
                      </option>
                    ))
                  )}
                </select>
              </label>

              <label className="space-y-1">
                <span className="text-text-secondary">Target Container</span>
                <select
                  value={selectedTargetId}
                  onChange={(e) => setSelectedTargetId(e.target.value)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                >
                  {!labDetail || labDetail.targets.length === 0 ? (
                    <option value="">No targets available</option>
                  ) : (
                    labDetail.targets.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name} ({t.ipAddress ?? t.targetType})
                      </option>
                    ))
                  )}
                </select>
              </label>

              <div className="space-y-1 rounded-md border border-border-subtle bg-surface-elevated/40 px-3 py-2">
                <div className="text-text-muted">Active Scope Summary</div>
                <div className="font-mono text-text-primary">
                  {labDetail?.network?.subnetCidr ?? 'No isolated subnet'}
                </div>
                <div className="text-text-secondary">
                  Mode: {labDetail?.network?.isolationMode ?? 'unverified'} · Rev{' '}
                  {labDetail?.topologyRevision ?? '-'}
                </div>
              </div>
            </div>
          </Panel>

          {/* Tool Catalogue & Availability */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel
              title="Operational Tool Catalogue"
              description="Main-process registered tools only. Renderer-defined executables are prohibited."
              padded={false}
            >
              <div className="divide-y divide-border-subtle">
                {operationalTools.map((tool) => {
                  const cap = toolCapabilities.find((c) => c.toolId === tool.id);
                  const isSelected = selectedToolId === tool.id;
                  return (
                    <button
                      key={tool.id}
                      type="button"
                      onClick={() => setSelectedToolId(tool.id)}
                      className={`w-full text-left px-5 py-3.5 transition-colors ${
                        isSelected ? 'bg-surface-elevated' : 'hover:bg-surface-elevated/40'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-xs font-medium text-text-primary">
                          {tool.displayName}
                        </span>
                        <span
                          className={`font-mono text-xs ${
                            AVAILABILITY_TONE[cap?.availability ?? 'unavailable'] ??
                            'text-text-muted'
                          }`}
                        >
                          {cap?.availability ?? 'unchecked'}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-text-secondary leading-relaxed">
                        {tool.description}
                      </p>
                      <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[11px] font-mono text-text-muted">
                        <span>risk: {tool.defaultRiskLevel}</span>
                        <span>timeout: {Math.round(tool.maxTimeoutMs / 1000)}s</span>
                        <span>
                          deps ({tool.binaryRequirementMode ?? 'all'}):{' '}
                          {(tool.requiredRuntimeTools ?? []).join(', ')}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </Panel>

            {/* Typed Parameters & Approval Review */}
            <Panel
              title="Configure & Request Operation"
              description="Every operation requires explicit single-use approval bound to target, parameters, and topology revision."
            >
              <div className="space-y-4 text-xs">
                {selectedCap && selectedCap.availability !== 'available' && (
                  <div className="rounded-md border border-border-subtle bg-surface-elevated/60 p-3 space-y-1">
                    <div
                      className={`flex items-center gap-1.5 font-medium ${
                        selectedCap.availability === 'unknown'
                          ? 'text-text-secondary'
                          : 'text-status-scheduled'
                      }`}
                    >
                      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Status: {selectedCap.availability}</span>
                    </div>
                    <p className="text-text-secondary">{selectedCap.reason}</p>
                    {selectedCap.missingDependency && (
                      <p className="font-mono text-[11px] text-status-unavailable">
                        Missing container dependency: {selectedCap.missingDependency}
                      </p>
                    )}
                    {selectedCap.manualGuidance && (
                      <p className="text-text-muted">{selectedCap.manualGuidance}</p>
                    )}
                  </div>
                )}

                {selectedToolId === 'network-discovery' && (
                  <label className="block space-y-1">
                    <span className="text-text-secondary">Max hosts to probe (1–32)</span>
                    <input
                      type="number"
                      min={1}
                      max={32}
                      value={discoveryMaxHosts}
                      onChange={(e) => setDiscoveryMaxHosts(Number(e.target.value))}
                      className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                    />
                  </label>
                )}

                {selectedToolId === 'service-enumeration' && (
                  <div className="space-y-3">
                    <label className="block space-y-1">
                      <span className="text-text-secondary">Allowlisted TCP ports (comma-separated, max 16)</span>
                      <input
                        type="text"
                        value={enumPortsText}
                        onChange={(e) => setEnumPortsText(e.target.value)}
                        className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                      />
                    </label>
                    <label className="inline-flex items-center gap-2 text-text-secondary">
                      <input
                        type="checkbox"
                        checked={grabBanner}
                        onChange={(e) => setGrabBanner(e.target.checked)}
                      />
                      <span>Capture bounded redacted banner</span>
                    </label>
                  </div>
                )}

                {(selectedToolId === 'http-inspection' ||
                  selectedToolId === 'web-security-check') && (
                  <div className="grid grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="text-text-secondary">Scheme</span>
                      <select
                        value={httpScheme}
                        onChange={(e) => setHttpScheme(e.target.value as 'http' | 'https')}
                        className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                      >
                        <option value="http">http</option>
                        <option value="https">https</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="text-text-secondary">Port</span>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={httpPort}
                        onChange={(e) => setHttpPort(Number(e.target.value))}
                        className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                      />
                    </label>
                    <label className="space-y-1 col-span-2">
                      <span className="text-text-secondary">Path</span>
                      <input
                        type="text"
                        value={httpPath}
                        onChange={(e) => setHttpPath(e.target.value)}
                        className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                      />
                    </label>
                    {selectedToolId === 'http-inspection' && (
                      <label className="space-y-1 col-span-2">
                        <span className="text-text-secondary">Method (GET / HEAD only)</span>
                        <select
                          value={httpMethod}
                          onChange={(e) => setHttpMethod(e.target.value as 'GET' | 'HEAD')}
                          className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                        >
                          <option value="HEAD">HEAD</option>
                          <option value="GET">GET</option>
                        </select>
                      </label>
                    )}
                  </div>
                )}

                {selectedToolId === 'dns-inspection' && (
                  <div className="grid grid-cols-2 gap-3">
                    <label className="space-y-1 col-span-2">
                      <span className="text-text-secondary">Query hostname (no wildcards)</span>
                      <input
                        type="text"
                        value={dnsQueryName}
                        onChange={(e) => setDnsQueryName(e.target.value)}
                        className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-text-secondary">Record type</span>
                      <select
                        value={dnsRecordType}
                        onChange={(e) =>
                          setDnsRecordType(
                            e.target.value as 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'NS',
                          )
                        }
                        className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                      >
                        <option value="A">A</option>
                        <option value="AAAA">AAAA</option>
                        <option value="CNAME">CNAME</option>
                        <option value="MX">MX</option>
                        <option value="TXT">TXT</option>
                        <option value="NS">NS</option>
                      </select>
                    </label>
                    <label className="space-y-1">
                      <span className="text-text-secondary">In-lab resolver port</span>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={dnsPort}
                        onChange={(e) => setDnsPort(Number(e.target.value))}
                        className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                      />
                    </label>
                  </div>
                )}

                <Button
                  variant="primary"
                  size="sm"
                  disabled={!selectedLabId || !selectedTargetId || busyAction !== null}
                  onClick={() => void handleRequestRun()}
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Request approval-gated run</span>
                </Button>

                {pendingTicket && (
                  <div className="rounded-md border border-amber-700/60 bg-surface-elevated p-4 space-y-2">
                    <div className="flex items-center gap-1.5 font-medium text-status-scheduled">
                      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                      <span>Single-Use Execution Approval Required</span>
                    </div>
                    <p className="text-text-primary">{pendingTicket.expectedEffect}</p>
                    <p className="font-mono text-[11px] text-text-muted">
                      {pendingTicket.scopeSummary} · Risk: {pendingTicket.riskLevel} · Expires{' '}
                      {formatTimestamp(pendingTicket.expiresAt)}
                    </p>
                    <div className="flex items-center gap-2 pt-1">
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={busyAction !== null}
                        onClick={() => void handleConfirm('grant')}
                      >
                        Approve &amp; Run Once
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={busyAction !== null}
                        onClick={() => void handleConfirm('deny')}
                      >
                        Deny
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            </Panel>
          </div>

          {/* Isolated Lab Diagnostic Session */}
          <Panel
            title="Isolated Lab Diagnostic Session (Non-Host Container Only)"
            description="Strictly bound to one owned, running lab container on its isolated network. Opening a session and every command require Execution Broker single-use approval and active inspect scope."
            actions={
              activeSession ? (
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => void state.closeLabSession(activeSession.id)}
                >
                  <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Close session</span>
                </Button>
              ) : (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!selectedLabId || !selectedTargetId || busyAction !== null}
                  onClick={() => void handleRequestSessionOpen()}
                >
                  <TerminalSquare className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Request isolated session</span>
                </Button>
              )
            }
          >
            {pendingSessionOpenTicket && !activeSession && (
              <div className="mb-3 rounded-md border border-amber-700/60 bg-surface-elevated p-4 space-y-2 text-xs">
                <div className="flex items-center gap-1.5 font-medium text-status-scheduled">
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  <span>Single-Use Session Open Approval Required</span>
                </div>
                <p className="text-text-primary">{pendingSessionOpenTicket.expectedEffect}</p>
                <p className="font-mono text-[11px] text-text-muted">
                  {pendingSessionOpenTicket.scopeSummary} · Expires{' '}
                  {formatTimestamp(pendingSessionOpenTicket.expiresAt)}
                </p>
                <div className="flex items-center gap-2 pt-1">
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleConfirmSessionOpen('grant')}
                  >
                    Approve &amp; Open Session
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleConfirmSessionOpen('deny')}
                  >
                    Deny
                  </Button>
                </div>
              </div>
            )}

            {!activeSession ? (
              <p className="text-xs text-text-muted">
                No active container session. Sessions close automatically when a lab stops, restarts,
                is removed, expires (10 min), or drifts in topology or target identity revision.
              </p>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 text-text-secondary">
                  <span>
                    Bound to <strong className="text-text-primary">{activeSession.targetName}</strong>{' '}
                    (rev {activeSession.topologyRevision})
                  </span>
                  <span className="font-mono text-text-muted">
                    Output: {activeSession.outputBytesUsed} / {activeSession.maxOutputBytes} B ·
                    Expires {formatTimestamp(activeSession.expiresAt)}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={sessionCmd}
                    onChange={(e) => setSessionCmd(e.target.value)}
                    className="rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                  >
                    {activeSession.allowedCommands.map((cmd) => (
                      <option key={cmd} value={cmd}>
                        {cmd}
                      </option>
                    ))}
                  </select>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleRequestSessionCmd()}
                  >
                    Request read-only command
                  </Button>
                </div>

                {pendingSessionCmdTicket && (
                  <div className="rounded-md border border-amber-700/60 bg-surface-elevated p-4 space-y-2">
                    <div className="flex items-center gap-1.5 font-medium text-status-scheduled">
                      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                      <span>Single-Use Command Approval Required</span>
                    </div>
                    <p className="text-text-primary">{pendingSessionCmdTicket.expectedEffect}</p>
                    <p className="font-mono text-[11px] text-text-muted">
                      {pendingSessionCmdTicket.scopeSummary} · Expires{' '}
                      {formatTimestamp(pendingSessionCmdTicket.expiresAt)}
                    </p>
                    <div className="flex items-center gap-2 pt-1">
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={busyAction !== null}
                        onClick={() => void handleConfirmSessionCmd('grant')}
                      >
                        Approve &amp; Run Once
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={busyAction !== null}
                        onClick={() => void handleConfirmSessionCmd('deny')}
                      >
                        Deny
                      </Button>
                    </div>
                  </div>
                )}

                {sessionLog.length > 0 && (
                  <pre className="max-h-48 overflow-auto rounded-md border border-border-subtle bg-surface-elevated p-3 font-mono text-[11px] text-text-primary whitespace-pre-wrap">
                    {sessionLog
                      .map((e) => `$ ${e.commandText ?? e.eventKind}\n${e.outputText ?? ''}`)
                      .join('\n\n')}
                  </pre>
                )}
              </div>
            )}
          </Panel>

          {/* Operation History & Evidence */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel title="Operation History" padded={false}>
              {operationalRuns.length === 0 ? (
                <p className="px-5 py-4 text-xs text-text-muted">
                  No operational runs recorded yet in SQLite.
                </p>
              ) : (
                <div className="divide-y divide-border-subtle text-xs">
                  {operationalRuns.map((run) => (
                    <div
                      key={run.id}
                      className="flex items-start justify-between gap-3 px-5 py-3 hover:bg-surface-elevated/40"
                    >
                      <button
                        type="button"
                        onClick={() => void state.getOperation(run.id).then((d) => d && setSelectedRun(d))}
                        className="text-left space-y-1 flex-1"
                      >
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-text-primary">{run.toolId}</span>
                          <span className="font-mono text-text-muted">{run.status}</span>
                          <span className={`font-mono ${CONFIDENCE_TONE[run.confidence] ?? 'text-text-muted'}`}>
                            {run.confidence}
                          </span>
                        </div>
                        <p className="text-text-secondary">
                          {run.summary ?? run.errorMessage ?? 'Pending execution'}
                        </p>
                        <p className="font-mono text-[11px] text-text-muted">
                          {formatTimestamp(run.createdAt)} · truth: {run.executionTruth} · evidence:{' '}
                          {run.evidenceCount}
                        </p>
                      </button>
                      {(run.status === 'ready' || run.status === 'queued' || run.status === 'running') && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => void state.cancelOperation({ runId: run.id })}
                        >
                          Cancel
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Panel>

            <Panel title="Selected Run & Redacted Evidence">
              {selectedRun ? (
                <div className="space-y-3 text-xs">
                  <div className="font-mono text-text-muted">
                    {selectedRun.id} · {selectedRun.toolId} · {selectedRun.status} ({selectedRun.confidence})
                  </div>
                  {(selectedRun.structuredResult?.kind === 'http-inspection' ||
                    selectedRun.structuredResult?.kind === 'web-security-check') && (
                    <div className="rounded border border-border-subtle bg-surface-elevated/40 px-3 py-2 font-mono text-[11px] text-text-secondary">
                      TLS Status: {selectedRun.structuredResult.tlsStatus} · Protocol:{' '}
                      {selectedRun.structuredResult.tlsProtocol ?? 'none'}
                    </div>
                  )}
                  {selectedRun.rawOutput && (
                    <pre className="max-h-40 overflow-auto rounded-md border border-border-subtle bg-surface-elevated p-3 font-mono text-[11px] text-text-primary whitespace-pre-wrap">
                      {selectedRun.rawOutput}
                    </pre>
                  )}
                  <div className="space-y-1.5">
                    <div className="font-medium text-text-primary">
                      Evidence ({selectedRun.evidence.length})
                    </div>
                    {selectedRun.evidence.map((ev) => (
                      <div
                        key={ev.id}
                        className="rounded border border-border-subtle bg-surface-elevated/40 px-3 py-2 font-mono text-[11px] space-y-0.5"
                      >
                        <div className="text-text-primary">
                          {ev.evidenceType} · trust: {ev.trustClass} · {ev.sizeBytes} B
                        </div>
                        <div className="text-text-muted break-all">sha256: {ev.contentHash}</div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="space-y-2 text-xs text-text-muted">
                  <p>Select any run from Operation History to inspect bounded output and evidence hashes.</p>
                  <p>Total persisted operational evidence records: {operationEvidence.length}</p>
                </div>
              )}
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
