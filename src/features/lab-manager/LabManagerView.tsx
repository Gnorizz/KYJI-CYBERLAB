import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import {
  DEFAULT_LAB_RESOURCE_LIMITS,
  DEFAULT_TARGET_RESOURCE_LIMITS,
  RESOURCE_HARD_CEILINGS,
  type CapabilityEnforcementState,
  type LabActionApprovalTicket,
  type LabLifecycleAction,
  type ManagedLabDetail,
  type ProviderStatus,
} from '@shared/contracts/range';
import type { TargetType } from '@shared/contracts/execution';
import type { DesktopState } from '@/hooks/useDesktopState';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { EmptyState, UnavailableState } from '@/components/ui/StatePanel';
import { KeyValueRow } from '@/components/ui/StatusText';
import { EnvironmentRecoveryTab } from './EnvironmentRecoveryTab';
import { EnvironmentTemplatesTab } from './EnvironmentTemplatesTab';
import { EnvironmentsTab } from './EnvironmentsTab';
import { TopologyTab } from './TopologyTab';
import { VmProvidersTab } from './VmProvidersTab';

type LabManagerTab =
  | 'environments'
  | 'templates'
  | 'topology'
  | 'vm-providers'
  | 'single-host'
  | 'recovery';

const LAB_MANAGER_TABS: ReadonlyArray<{ id: LabManagerTab; label: string }> = [
  { id: 'environments', label: 'Environments' },
  { id: 'templates', label: 'Templates' },
  { id: 'topology', label: 'Topology & Networks' },
  { id: 'vm-providers', label: 'VM Providers' },
  { id: 'single-host', label: 'Single-Host Labs' },
  { id: 'recovery', label: 'Recovery & Health' },
];

export interface LabManagerViewProps {
  readonly state: DesktopState;
}

function capabilityTone(
  value: CapabilityEnforcementState,
): 'ready' | 'warn' | 'error' | 'muted' {
  switch (value) {
    case 'enforced':
      return 'ready';
    case 'supported-not-configured':
      return 'warn';
    case 'unsupported':
      return 'error';
    case 'unknown':
      return 'muted';
  }
}

function availabilityTone(
  value: ProviderStatus['availability'],
): 'ready' | 'warn' | 'error' | 'muted' {
  switch (value) {
    case 'available':
      return 'ready';
    case 'stopped':
    case 'inaccessible':
      return 'warn';
    case 'unavailable':
    case 'unsupported':
      return 'error';
    case 'unknown':
      return 'muted';
  }
}

function formatMetric(value: number | null, unit: string): string {
  return value === null ? 'Unavailable' : `${value.toFixed(1)} ${unit}`;
}

export function LabManagerView({ state }: LabManagerViewProps) {
  const {
    bridge,
    providerStatus,
    managedLabs,
    reconciliationReport,
    busyAction,
    actionFeedback,
  } = state;

  const [activeTab, setActiveTab] = useState<LabManagerTab>('environments');
  const [selectedEnvId, setSelectedEnvId] = useState<string | null>(null);
  const [envFeedback, setEnvFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);
  const [envRefreshTick, setEnvRefreshTick] = useState<number>(0);

  const [selectedLabId, setSelectedLabId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ManagedLabDetail | null>(null);
  const [pendingTicket, setPendingTicket] = useState<LabActionApprovalTicket | null>(null);
  const [showCreateForm, setShowCreateForm] = useState<boolean>(false);

  // Create Lab form state (conservative laptop defaults).
  const [labName, setLabName] = useState<string>('');
  const [labDescription, setLabDescription] = useState<string>('');
  const [subnetCidr, setSubnetCidr] = useState<string>('10.40.0.0/24');
  const [targetName, setTargetName] = useState<string>('web-target-01');
  const [targetType, setTargetType] = useState<TargetType>('container');
  const [imageReference, setImageReference] = useState<string>('');
  const [ipAddress, setIpAddress] = useState<string>('10.40.0.10');
  const [allowedPortsText, setAllowedPortsText] = useState<string>('80, 8080');
  const [cpuCores, setCpuCores] = useState<number>(DEFAULT_TARGET_RESOURCE_LIMITS.cpuCores);
  const [memoryMb, setMemoryMb] = useState<number>(DEFAULT_TARGET_RESOURCE_LIMITS.memoryMb);
  const [pidsLimit, setPidsLimit] = useState<number>(DEFAULT_TARGET_RESOURCE_LIMITS.pidsLimit);
  const [readOnlyRootFs, setReadOnlyRootFs] = useState<boolean>(true);
  const [formError, setFormError] = useState<string | null>(null);

  const loadSelectedDetail = useCallback(
    async (labId: string) => {
      const detail = await state.getManagedLabDetails(labId);
      if (detail) {
        setSelectedDetail(detail);
      }
    },
    [state],
  );

  // Check provider status lazily when opening Lab Manager in Electron (never blocks app startup).
  useEffect(() => {
    if (bridge.available && providerStatus === null && busyAction !== 'range:provider') {
      void state.refreshRangeProvider();
    }
  }, [bridge.available, providerStatus, busyAction, state]);

  useEffect(() => {
    if (!selectedLabId && managedLabs.length > 0) {
      const firstId = managedLabs[0]!.id;
      setSelectedLabId(firstId);
      void loadSelectedDetail(firstId);
    } else if (selectedLabId && managedLabs.some((l) => l.id === selectedLabId)) {
      void loadSelectedDetail(selectedLabId);
    }
  }, [managedLabs, selectedLabId, loadSelectedDetail]);

  const handleCreateSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(null);

    const trimmedName = labName.trim();
    const trimmedImage = imageReference.trim();
    const trimmedTargetName = targetName.trim();
    const trimmedSubnet = subnetCidr.trim();
    const trimmedIp = ipAddress.trim();

    if (trimmedName.length < 2) {
      setFormError('Lab name must be at least 2 characters.');
      return;
    }
    if (trimmedTargetName.length < 2) {
      setFormError('Target name must be at least 2 characters.');
      return;
    }
    if (!trimmedImage) {
      setFormError('Provide a version-pinned or digest-pinned local container image reference (no :latest).');
      return;
    }

    const parsedPorts = allowedPortsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => Number.parseInt(s, 10));

    if (parsedPorts.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
      setFormError('Allowed ports must be comma-separated integers between 1 and 65535.');
      return;
    }

    const created = await state.createManagedLab({
      name: trimmedName,
      description: labDescription.trim() || undefined,
      providerId: 'docker',
      subnetCidr: trimmedSubnet,
      allowInternet: false,
      hostNetwork: false,
      labLimits: {
        maxContainers: DEFAULT_LAB_RESOURCE_LIMITS.maxContainers,
        maxTotalCpuCores: Math.max(DEFAULT_LAB_RESOURCE_LIMITS.maxTotalCpuCores, cpuCores),
        maxTotalMemoryMb: Math.max(DEFAULT_LAB_RESOURCE_LIMITS.maxTotalMemoryMb, memoryMb),
        maxTotalPids: Math.max(DEFAULT_LAB_RESOURCE_LIMITS.maxTotalPids, pidsLimit),
        operationTimeoutMs: DEFAULT_LAB_RESOURCE_LIMITS.operationTimeoutMs,
      },
      targets: [
        {
          name: trimmedTargetName,
          targetType,
          imageReference: trimmedImage,
          ipAddress: trimmedIp,
          allowedPorts: parsedPorts,
          resourceLimits: {
            cpuCores,
            memoryMb,
            pidsLimit,
            storageMb: null,
            operationTimeoutMs: DEFAULT_TARGET_RESOURCE_LIMITS.operationTimeoutMs,
          },
          hardening: {
            privileged: false,
            readOnlyRootFs,
            capDropAll: true,
            noNewPrivileges: true,
            nonRootUser: null,
            tmpfsPaths: readOnlyRootFs ? ['/tmp'] : [],
            mounts: [],
          },
        },
      ],
    });

    if (created) {
      setSelectedLabId(created.id);
      setSelectedDetail(created);
      setLabName('');
      setLabDescription('');
      setImageReference('');
      setShowCreateForm(false);
    }
  };

  const handleRequestAction = async (labId: string, action: LabLifecycleAction) => {
    const ticket = await state.requestLabAction(labId, action);
    if (ticket) {
      setPendingTicket(ticket);
    }
  };

  const handleConfirmAction = async (decision: 'grant' | 'deny') => {
    if (!pendingTicket) return;
    const outcome = await state.confirmLabAction({
      jobId: pendingTicket.jobId,
      approvalId: pendingTicket.approvalId,
      decision,
      reason: decision === 'deny' ? 'User declined action in Lab Manager.' : undefined,
    });
    setPendingTicket(null);
    if (outcome?.lab) {
      await loadSelectedDetail(outcome.lab.id);
    }
  };

  const openIssues = reconciliationReport?.issues ?? selectedDetail?.issues ?? [];

  return (
    <div className="space-y-8">
      <header className="space-y-2 border-b border-border-subtle pb-6">
        <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
          <span>Phase 7 — Advanced Environments</span>
          <span aria-hidden="true">·</span>
          <span>Multi-host isolated segments</span>
          <span aria-hidden="true">·</span>
          <span>No auto-pull · No host fallback</span>
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
          Lab Manager
        </h1>
        <p className="text-sm text-text-secondary max-w-2xl leading-relaxed">
          Manage multi-host Linux environments across isolated internal Docker segments, inspect
          verified topologies, check optional VM providers, and control legacy single-host labs
          behind the Execution Broker.
        </p>
        <nav className="flex flex-wrap gap-2 pt-3" aria-label="Lab Manager sections">
          {LAB_MANAGER_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                activeTab === tab.id
                  ? 'border-border-strong bg-surface-elevated text-text-primary'
                  : 'border-border-subtle bg-surface text-text-secondary hover:text-text-primary'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </nav>
      </header>

      {(envFeedback || actionFeedback) && (
        <div
          role={(envFeedback ?? actionFeedback)!.kind === 'error' ? 'alert' : 'status'}
          className={`flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-xs ${
            (envFeedback ?? actionFeedback)!.kind === 'error'
              ? 'border-red-900/50 bg-surface text-status-unavailable'
              : 'border-emerald-900/50 bg-surface text-status-ready'
          }`}
        >
          <span>{(envFeedback ?? actionFeedback)!.message}</span>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setEnvFeedback(null);
              state.clearFeedback();
            }}
          >
            Dismiss
          </Button>
        </div>
      )}

      {activeTab === 'environments' && (
        <EnvironmentsTab
          bridge={bridge}
          selectedEnvId={selectedEnvId}
          onSelectEnv={setSelectedEnvId}
          onOpenTemplates={() => setActiveTab('templates')}
          onFeedback={(kind, message) => setEnvFeedback({ kind, message })}
          refreshTick={envRefreshTick}
        />
      )}

      {activeTab === 'templates' && (
        <EnvironmentTemplatesTab
          bridge={bridge}
          onCreated={(envId) => {
            setSelectedEnvId(envId);
            setEnvRefreshTick((t) => t + 1);
            setActiveTab('environments');
          }}
          onFeedback={(kind, message) => setEnvFeedback({ kind, message })}
        />
      )}

      {activeTab === 'topology' && (
        <TopologyTab
          bridge={bridge}
          selectedEnvId={selectedEnvId}
          onFeedback={(kind, message) => setEnvFeedback({ kind, message })}
        />
      )}

      {activeTab === 'vm-providers' && (
        <VmProvidersTab
          bridge={bridge}
          onFeedback={(kind, message) => setEnvFeedback({ kind, message })}
        />
      )}

      {activeTab === 'recovery' && (
        <EnvironmentRecoveryTab
          bridge={bridge}
          selectedEnvId={selectedEnvId}
          onFeedback={(kind, message) => setEnvFeedback({ kind, message })}
          onReconciled={() => setEnvRefreshTick((t) => t + 1)}
        />
      )}

      {activeTab === 'single-host' && (
        <div className="space-y-8">
      {!bridge.available && (
        <UnavailableState
          title="Desktop IPC unavailable — browser preview"
          description={bridge.reason}
          detail="Docker status, managed labs, lifecycle approvals, and reconciliation require the Electron desktop runtime. No Docker state or container metrics are simulated here."
        />
      )}

      {/* Provider Status & Capability Enforcement */}
      <Panel
        title="Docker Provider Status & Capabilities"
        description="Read directly from the local Docker CLI via fixed non-shell execution. Docker is never installed automatically and images are never pulled automatically."
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={!bridge.available || busyAction === 'range:provider'}
            onClick={() => void state.refreshRangeProvider()}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{busyAction === 'range:provider' ? 'Checking...' : 'Check provider'}</span>
          </Button>
        }
      >
        <div className="grid grid-cols-1 gap-x-8 lg:grid-cols-2">
          <dl>
            <KeyValueRow
              label="Availability"
              value={providerStatus ? providerStatus.availability : bridge.available ? 'Not checked' : 'Unavailable'}
              mono={Boolean(providerStatus)}
              tone={providerStatus ? availabilityTone(providerStatus.availability) : 'muted'}
            />
            <KeyValueRow
              label="Daemon running"
              value={providerStatus ? (providerStatus.daemonRunning ? 'Yes' : 'No') : 'Unavailable'}
              tone={providerStatus?.daemonRunning ? 'ready' : 'muted'}
            />
            <KeyValueRow
              label="Engine / API version"
              value={
                providerStatus?.version
                  ? `${providerStatus.version}${providerStatus.apiVersion ? ` (API ${providerStatus.apiVersion})` : ''}`
                  : 'Unavailable'
              }
              mono={Boolean(providerStatus?.version)}
              tone={providerStatus?.version ? 'default' : 'muted'}
            />
            <KeyValueRow
              label="Last checked"
              value={providerStatus ? formatTimestamp(providerStatus.checkedAt) : 'Never'}
              tone="muted"
            />
            <KeyValueRow
              label="Image pull policy"
              value="never-pull (local images only)"
              mono
              tone="ready"
            />
          </dl>

          <dl>
            <KeyValueRow
              label="Internal isolated networks"
              value={providerStatus ? providerStatus.capabilities.internalIsolatedNetworks : 'unknown'}
              mono
              tone={providerStatus ? capabilityTone(providerStatus.capabilities.internalIsolatedNetworks) : 'muted'}
            />
            <KeyValueRow
              label="CPU / Memory / PID limits"
              value={
                providerStatus
                  ? `${providerStatus.capabilities.cpuLimits} / ${providerStatus.capabilities.memoryLimits} / ${providerStatus.capabilities.pidLimits}`
                  : 'unknown'
              }
              mono
              tone={
                providerStatus
                  ? capabilityTone(
                      providerStatus.capabilities.cpuLimits === 'enforced' &&
                        providerStatus.capabilities.memoryLimits === 'enforced' &&
                        providerStatus.capabilities.pidLimits === 'enforced'
                        ? 'enforced'
                        : 'unsupported',
                    )
                  : 'muted'
              }
            />
            <KeyValueRow
              label="Cap-drop ALL & no-new-privileges"
              value={
                providerStatus
                  ? `${providerStatus.capabilities.capDropAll} / ${providerStatus.capabilities.noNewPrivileges}`
                  : 'unknown'
              }
              mono
              tone={providerStatus ? capabilityTone(providerStatus.capabilities.capDropAll) : 'muted'}
            />
            <KeyValueRow
              label="Read-only rootfs / storage quotas"
              value={
                providerStatus
                  ? `${providerStatus.capabilities.readOnlyRootFs} / ${providerStatus.capabilities.storageQuotas}`
                  : 'unknown'
              }
              mono
              tone="muted"
            />
            <KeyValueRow
              label="Container stats / rootless mode"
              value={
                providerStatus
                  ? `${providerStatus.capabilities.containerStats} / ${providerStatus.capabilities.rootlessMode}`
                  : 'unknown'
              }
              mono
              tone="muted"
            />
          </dl>
        </div>

        {providerStatus && providerStatus.availability !== 'available' && (
          <div className="mt-4 border-t border-border-subtle pt-4 text-xs text-text-secondary space-y-1">
            <p className="font-medium text-status-scheduled">{providerStatus.message}</p>
            {providerStatus.guidance && <p className="text-text-muted">{providerStatus.guidance}</p>}
          </div>
        )}
      </Panel>

      {/* Pending Single-Use Approval Confirmation */}
      {pendingTicket && (
        <Panel
          title={`Confirm Lab Lifecycle Action — ${pendingTicket.action.toUpperCase()}`}
          description="This action requires an explicit single-use approval bound to the current configuration and topology revision."
        >
          <div className="grid grid-cols-1 gap-x-8 lg:grid-cols-2 mb-5">
            <dl>
              <KeyValueRow label="Lab" value={pendingTicket.labName} />
              <KeyValueRow label="Action" value={pendingTicket.action} mono />
              <KeyValueRow
                label="Risk level"
                value={pendingTicket.riskLevel}
                mono
                tone={pendingTicket.riskLevel === 'high' ? 'error' : pendingTicket.riskLevel === 'medium' ? 'warn' : 'ready'}
              />
              <KeyValueRow
                label="Revisions (config / topology)"
                value={`v${pendingTicket.configRevision} / v${pendingTicket.topologyRevision}`}
                mono
              />
            </dl>
            <dl>
              <KeyValueRow label="Expected effect" value={pendingTicket.expectedEffect} />
              <KeyValueRow label="Resources" value={pendingTicket.resourceSummary} />
              <KeyValueRow label="Approval expires" value={formatTimestamp(pendingTicket.expiresAt)} mono />
              <KeyValueRow label="Execution path" value="Phase 2 ExecutionBroker (no host fallback)" />
            </dl>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant={pendingTicket.action === 'remove' ? 'danger' : 'primary'}
              size="sm"
              disabled={busyAction !== null}
              onClick={() => void handleConfirmAction('grant')}
            >
              {busyAction === 'range:confirm:grant' ? 'Executing...' : 'Confirm & Execute'}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={busyAction !== null}
              onClick={() => void handleConfirmAction('deny')}
            >
              Deny / Cancel
            </Button>
          </div>
        </Panel>
      )}

      {/* Managed Labs List + Create Form */}
      <Panel
        title="Managed Labs"
        description="Draft and provisioned lab configurations persisted in local SQLite. Normal startup never auto-starts containers."
        actions={
          <div className="flex items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              disabled={!bridge.available}
              onClick={() => setShowCreateForm((v) => !v)}
            >
              {showCreateForm ? 'Close form' : 'Create isolated lab'}
            </Button>
          </div>
        }
        padded={false}
      >
        {showCreateForm && (
          <form
            onSubmit={(e) => void handleCreateSubmit(e)}
            className="border-b border-border-subtle p-5 space-y-5 bg-surface-elevated/40"
          >
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-text-primary">
                New Isolated Lab Configuration
              </h3>
              <span className="text-xs text-text-muted">
                Enforced defaults: no privileged mode · cap-drop ALL · no-new-privileges · no internet · never-pull
              </span>
            </div>

            {formError && (
              <p role="alert" className="text-xs text-status-unavailable">
                {formError}
              </p>
            )}

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">Lab name</span>
                <input
                  type="text"
                  required
                  value={labName}
                  onChange={(e) => setLabName(e.target.value)}
                  placeholder="Local Web Sandbox"
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">Isolated subnet CIDR (private)</span>
                <input
                  type="text"
                  required
                  value={subnetCidr}
                  onChange={(e) => setSubnetCidr(e.target.value)}
                  placeholder="10.40.0.0/24"
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">Description (optional)</span>
                <input
                  type="text"
                  value={labDescription}
                  onChange={(e) => setLabDescription(e.target.value)}
                  placeholder="Isolated practice environment"
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">Target name</span>
                <input
                  type="text"
                  required
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">Target type</span>
                <select
                  value={targetType}
                  onChange={(e) => setTargetType(e.target.value as TargetType)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary"
                >
                  <option value="container">container</option>
                  <option value="web-app">web-app</option>
                  <option value="service">service</option>
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">Target IP (inside subnet)</span>
                <input
                  type="text"
                  required
                  value={ipAddress}
                  onChange={(e) => setIpAddress(e.target.value)}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs md:col-span-2">
                <span className="text-text-secondary">
                  Pinned local image reference (must exist locally; :latest rejected)
                </span>
                <input
                  type="text"
                  required
                  value={imageReference}
                  onChange={(e) => setImageReference(e.target.value)}
                  placeholder="nginx:1.27.3-alpine or alpine:3.20.3@sha256:..."
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">Allowed ports (comma-separated)</span>
                <input
                  type="text"
                  value={allowedPortsText}
                  onChange={(e) => setAllowedPortsText(e.target.value)}
                  placeholder="80, 8080"
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">
                  CPU limit (max {RESOURCE_HARD_CEILINGS.maxCpuCoresPerTarget} cores)
                </span>
                <input
                  type="number"
                  step="0.25"
                  min={0.1}
                  max={RESOURCE_HARD_CEILINGS.maxCpuCoresPerTarget}
                  value={cpuCores}
                  onChange={(e) => setCpuCores(Number(e.target.value))}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">
                  Memory limit (MB, max {RESOURCE_HARD_CEILINGS.maxMemoryMbPerTarget})
                </span>
                <input
                  type="number"
                  step="64"
                  min={64}
                  max={RESOURCE_HARD_CEILINGS.maxMemoryMbPerTarget}
                  value={memoryMb}
                  onChange={(e) => setMemoryMb(Number(e.target.value))}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-text-secondary">
                  PIDs limit (max {RESOURCE_HARD_CEILINGS.maxPidsPerTarget})
                </span>
                <input
                  type="number"
                  step="16"
                  min={16}
                  max={RESOURCE_HARD_CEILINGS.maxPidsPerTarget}
                  value={pidsLimit}
                  onChange={(e) => setPidsLimit(Number(e.target.value))}
                  className="w-full rounded-md border border-border-strong bg-surface px-3 py-1.5 font-mono text-xs text-text-primary"
                />
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-border-subtle">
              <label className="inline-flex items-center gap-2 text-xs text-text-secondary">
                <input
                  type="checkbox"
                  checked={readOnlyRootFs}
                  onChange={(e) => setReadOnlyRootFs(e.target.checked)}
                />
                <span>Read-only root filesystem (with /tmp tmpfs)</span>
              </label>
              <div className="flex items-center gap-3">
                <span className="text-xs font-mono text-text-muted">
                  Budget: {cpuCores} CPU · {memoryMb} MB · {pidsLimit} PIDs
                </span>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  disabled={busyAction === 'range:create'}
                >
                  {busyAction === 'range:create' ? 'Creating...' : 'Save draft lab'}
                </Button>
              </div>
            </div>
          </form>
        )}

        {managedLabs.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No managed labs configured"
              description={
                bridge.available
                  ? 'Create an isolated lab draft above. Configurations stay in SQLite until you explicitly approve provisioning.'
                  : 'Connect through the Electron desktop runtime to create or inspect managed labs.'
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle text-xs font-medium text-text-muted">
                  <th className="px-5 py-3">Lab</th>
                  <th className="px-5 py-3">Lifecycle</th>
                  <th className="px-5 py-3">Provider state</th>
                  <th className="px-5 py-3">Verification</th>
                  <th className="px-5 py-3">Subnet</th>
                  <th className="px-5 py-3">Issues</th>
                  <th className="px-5 py-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {managedLabs.map((lab) => {
                  const selected = lab.id === selectedLabId;
                  return (
                    <tr
                      key={lab.id}
                      className={`transition-colors duration-100 ${
                        selected ? 'bg-surface-elevated/80' : 'hover:bg-surface-elevated/40'
                      }`}
                    >
                      <td className="px-5 py-3 font-medium text-text-primary whitespace-nowrap">
                        {lab.name}
                      </td>
                      <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                        {lab.lifecycleState}
                      </td>
                      <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                        {lab.providerState}
                      </td>
                      <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                        {lab.verificationStatus}
                      </td>
                      <td className="px-5 py-3 font-mono text-text-secondary whitespace-nowrap">
                        {lab.network?.subnetCidr ?? '—'}
                      </td>
                      <td
                        className={`px-5 py-3 font-mono whitespace-nowrap ${
                          lab.openIssueCount > 0 ? 'text-status-unavailable' : 'text-text-muted'
                        }`}
                      >
                        {lab.openIssueCount}
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedLabId(lab.id);
                            void loadSelectedDetail(lab.id);
                          }}
                          className="text-xs font-medium text-accent hover:text-blue-300"
                        >
                          {selected ? 'Selected' : 'View'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {/* Selected Lab Detail Inspector */}
      {selectedDetail && (
        <Panel
          title={`Lab Inspector — ${selectedDetail.name}`}
          description={`Config rev v${selectedDetail.configRevision} · Topology rev v${selectedDetail.topologyRevision} · Provider ${selectedDetail.providerId}`}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={busyAction !== null}
                onClick={() => void state.refreshLabHealth(selectedDetail.id)}
              >
                Refresh health
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={
                  busyAction !== null ||
                  !['draft', 'stopped', 'error'].includes(selectedDetail.lifecycleState)
                }
                onClick={() => void handleRequestAction(selectedDetail.id, 'provision')}
              >
                Provision
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={
                  busyAction !== null ||
                  !['ready', 'stopped', 'error'].includes(selectedDetail.lifecycleState)
                }
                onClick={() => void handleRequestAction(selectedDetail.id, 'start')}
              >
                Start
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={
                  busyAction !== null ||
                  !['ready', 'running', 'error'].includes(selectedDetail.lifecycleState)
                }
                onClick={() => void handleRequestAction(selectedDetail.id, 'stop')}
              >
                Stop
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={
                  busyAction !== null ||
                  !['ready', 'running', 'stopped', 'error'].includes(selectedDetail.lifecycleState)
                }
                onClick={() => void handleRequestAction(selectedDetail.id, 'restart')}
              >
                Restart
              </Button>
              <Button
                variant="danger"
                size="sm"
                disabled={
                  busyAction !== null ||
                  !['draft', 'ready', 'stopped', 'error'].includes(selectedDetail.lifecycleState)
                }
                onClick={() => void handleRequestAction(selectedDetail.id, 'remove')}
              >
                Remove
              </Button>
            </div>
          }
        >
          <div className="grid grid-cols-1 gap-x-8 lg:grid-cols-2">
            <dl>
              <KeyValueRow label="Requested state" value={selectedDetail.requestedState ?? 'None'} mono />
              <KeyValueRow label="Provider state" value={selectedDetail.providerState} mono />
              <KeyValueRow label="Last known state" value={selectedDetail.lastKnownState} mono />
              <KeyValueRow
                label="Verification status"
                value={selectedDetail.verificationStatus}
                mono
                tone={
                  selectedDetail.verificationStatus === 'verified'
                    ? 'ready'
                    : selectedDetail.verificationStatus === 'mismatch'
                      ? 'error'
                      : 'muted'
                }
              />
              <KeyValueRow
                label="Cleanup status"
                value={
                  selectedDetail.cleanupDetail
                    ? `${selectedDetail.cleanupStatus} — ${selectedDetail.cleanupDetail}`
                    : selectedDetail.cleanupStatus
                }
                tone={selectedDetail.cleanupStatus === 'failed' ? 'error' : 'muted'}
              />
            </dl>
            <dl>
              <KeyValueRow
                label="Network isolation"
                value={
                  selectedDetail.network
                    ? `${selectedDetail.network.subnetCidr} (${selectedDetail.network.isolationMode}, internet: ${selectedDetail.network.allowInternet ? 'yes' : 'no'})`
                    : 'Not configured'
                }
                mono
              />
              <KeyValueRow
                label="Network enforcement"
                value={selectedDetail.network?.enforcementStatus ?? 'unknown'}
                mono
                tone={
                  selectedDetail.network
                    ? capabilityTone(selectedDetail.network.enforcementStatus)
                    : 'muted'
                }
              />
              <KeyValueRow
                label="Lab limits (CPU / RAM / PIDs)"
                value={`${selectedDetail.labLimits.maxTotalCpuCores} cores / ${selectedDetail.labLimits.maxTotalMemoryMb} MB / ${selectedDetail.labLimits.maxTotalPids}`}
                mono
              />
              <KeyValueRow
                label="Resource enforcement (C/M/P/S)"
                value={`${selectedDetail.resourceEnforcement.cpu} / ${selectedDetail.resourceEnforcement.memory} / ${selectedDetail.resourceEnforcement.pids} / ${selectedDetail.resourceEnforcement.storage}`}
                mono
              />
              <KeyValueRow
                label="Last error"
                value={selectedDetail.lastError ?? 'None'}
                tone={selectedDetail.lastError ? 'error' : 'muted'}
              />
            </dl>
          </div>

          {selectedDetail.targets.length > 0 && (
            <div className="mt-6 border-t border-border-subtle pt-4 space-y-3">
              <h3 className="text-xs font-semibold text-text-primary">Targets &amp; Real Health</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-border-subtle text-text-muted">
                      <th className="py-2 pr-4">Target</th>
                      <th className="py-2 pr-4">Image (never-pull)</th>
                      <th className="py-2 pr-4">IP / Ports</th>
                      <th className="py-2 pr-4">Hardening</th>
                      <th className="py-2 pr-4">Health</th>
                      <th className="py-2 pr-4">CPU</th>
                      <th className="py-2">Memory</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {selectedDetail.targets.map((t) => (
                      <tr key={t.id}>
                        <td className="py-2.5 pr-4 font-medium text-text-primary">{t.name}</td>
                        <td className="py-2.5 pr-4 font-mono text-text-secondary">
                          {t.image ? (
                            <span>
                              {t.image.reference}{' '}
                              <span className="text-text-muted">
                                ({t.image.trustClass}, local:{' '}
                                {t.image.presentLocally === null
                                  ? 'unchecked'
                                  : t.image.presentLocally
                                    ? 'yes'
                                    : 'missing'}
                                )
                              </span>
                            </span>
                          ) : (
                            'Unavailable'
                          )}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-text-secondary">
                          {t.ipAddress ?? '—'} · [{t.allowedPorts.join(', ') || 'none'}]
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-text-muted">
                          capDrop · noNewPriv · {t.hardening.readOnlyRootFs ? 'ro-root' : 'rw-root'}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-text-secondary">
                          {t.health ? t.health.healthStatus : 'Unavailable'}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-text-secondary">
                          {t.health ? formatMetric(t.health.cpuPercent, '%') : 'Unavailable'}
                        </td>
                        <td className="py-2.5 font-mono text-text-secondary">
                          {t.health ? formatMetric(t.health.memoryUsageMb, 'MB') : 'Unavailable'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Panel>
      )}

      {/* Reconciliation & Orphaned Resource Recovery */}
      <Panel
        title="Reconciliation & Orphaned Resources"
        description="Non-destructive comparison between SQLite records and KYJI-labeled Docker resources. Nothing is ever deleted automatically."
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={!bridge.available || busyAction === 'range:reconcile'}
            onClick={() => void state.reconcileRange()}
          >
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{busyAction === 'range:reconcile' ? 'Reconciling...' : 'Run reconciliation'}</span>
          </Button>
        }
      >
        {reconciliationReport && (
          <div className="mb-4 text-xs text-text-secondary">
            <span>{reconciliationReport.message}</span>
            <span className="ml-2 font-mono text-text-muted">
              ({reconciliationReport.inspectedResources} managed resource(s) inspected at{' '}
              {formatTimestamp(reconciliationReport.checkedAt)})
            </span>
          </div>
        )}

        {openIssues.length === 0 ? (
          <p className="text-xs text-text-muted">
            {reconciliationReport
              ? 'No open reconciliation issues or orphaned managed resources detected.'
              : 'Run reconciliation to inspect tracked labs and detect orphaned KYJI-labeled resources.'}
          </p>
        ) : (
          <div className="divide-y divide-border-subtle">
            {openIssues.map((issue) => (
              <div key={issue.id} className="flex flex-wrap items-start justify-between gap-4 py-3 text-xs">
                <div className="space-y-1 max-w-2xl">
                  <div className="flex items-center gap-2">
                    <span
                      className={`font-mono font-medium ${
                        issue.severity === 'error'
                          ? 'text-status-unavailable'
                          : issue.severity === 'warning'
                            ? 'text-status-scheduled'
                            : 'text-text-secondary'
                      }`}
                    >
                      {issue.kind}
                    </span>
                    <span className="text-text-muted">
                      ownership: {issue.ownershipVerified ? 'verified' : 'unverified'}
                    </span>
                  </div>
                  <p className="text-text-primary">{issue.summary}</p>
                  <p className="text-text-muted">{issue.recommendedAction}</p>
                </div>
                {issue.kind === 'orphan-managed-resource' && issue.ownershipVerified && (
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void state.removeOrphanResource(issue.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Remove verified orphan</span>
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title="Active Operations & Isolated Lab Sessions"
        description="Real-time view of active container-bound sessions and in-flight operational runs. Stopping, restarting, or removing a lab automatically closes its sessions."
      >
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
          <div className="space-y-1.5">
            <div className="font-medium text-text-primary">
              Active Isolated Sessions ({state.labSessions.filter((s) => s.state === 'active').length})
            </div>
            {state.labSessions.filter((s) => s.state === 'active').length === 0 ? (
              <p className="text-text-muted">No open container sessions.</p>
            ) : (
              state.labSessions
                .filter((s) => s.state === 'active')
                .map((ses) => (
                  <div
                    key={ses.id}
                    className="flex items-center justify-between gap-2 rounded border border-border-subtle bg-surface-elevated/40 px-3 py-2"
                  >
                    <span className="font-mono text-text-primary truncate">
                      {ses.targetName} (rev {ses.topologyRevision})
                    </span>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => void state.closeLabSession(ses.id, 'Closed from Lab Manager.')}
                    >
                      Close
                    </Button>
                  </div>
                ))
            )}
          </div>
          <div className="space-y-1.5">
            <div className="font-medium text-text-primary">
              In-Flight Operational Runs (
              {
                state.operationalRuns.filter(
                  (r) => r.status === 'ready' || r.status === 'queued' || r.status === 'running',
                ).length
              }
              )
            </div>
            {state.operationalRuns.filter(
              (r) => r.status === 'ready' || r.status === 'queued' || r.status === 'running',
            ).length === 0 ? (
              <p className="text-text-muted">No operational tool runs currently queued or running.</p>
            ) : (
              state.operationalRuns
                .filter((r) => r.status === 'ready' || r.status === 'queued' || r.status === 'running')
                .map((run) => (
                  <div
                    key={run.id}
                    className="flex items-center justify-between gap-2 rounded border border-border-subtle bg-surface-elevated/40 px-3 py-2"
                  >
                    <span className="font-mono text-text-primary truncate">
                      {run.toolId} · {run.status}
                    </span>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() =>
                        void state.cancelOperation({
                          runId: run.id,
                          reason: 'Cancelled from Lab Manager.',
                        })
                      }
                    >
                      Cancel
                    </Button>
                  </div>
                ))
            )}
          </div>
        </div>
      </Panel>
        </div>
      )}
    </div>
  );
}
