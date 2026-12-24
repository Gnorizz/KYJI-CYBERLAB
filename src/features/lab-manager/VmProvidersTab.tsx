import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { VmProviderStatus } from '@shared/contracts/environments';
import type { DesktopBridgeStatus } from '@/services/desktop-client';
import { formatTimestamp } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { KeyValueRow } from '@/components/ui/StatusText';

export interface VmProvidersTabProps {
  readonly bridge: DesktopBridgeStatus;
  readonly onFeedback: (kind: 'success' | 'error', message: string) => void;
}

export function VmProvidersTab({ bridge, onFeedback }: VmProvidersTabProps) {
  const [providers, setProviders] = useState<VmProviderStatus[]>([]);
  const [busy, setBusy] = useState(false);

  const loadCached = useCallback(async () => {
    if (!bridge.available) return;
    const res = await bridge.api.listVmProviders();
    if (res.ok) {
      setProviders(res.data);
    }
  }, [bridge]);

  useEffect(() => {
    void loadCached();
  }, [loadCached]);

  const refreshAll = async () => {
    if (!bridge.available) return;
    setBusy(true);
    try {
      const res = await bridge.api.refreshVmProviders();
      if (!res.ok) {
        onFeedback('error', res.error.message);
        return;
      }
      setProviders(res.data);
      onFeedback('success', 'Completed read-only optional VM provider check.');
    } finally {
      setBusy(false);
    }
  };

  if (!bridge.available) {
    return (
      <UnavailableState
        title="Desktop IPC unavailable — browser preview"
        description={bridge.reason}
        detail="Optional Hyper-V and VirtualBox detection requires the Electron desktop runtime."
      />
    );
  }

  return (
    <div className="space-y-6">
      <Panel
        title="Optional Virtual Machine Providers"
        description="Read-only local detection for Hyper-V and VirtualBox. Docker isolated Linux labs work without either hypervisor. Zero auto-install or disk downloads."
        actions={
          <Button variant="secondary" size="sm" disabled={busy} onClick={() => void refreshAll()}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{busy ? 'Checking...' : 'Refresh VM providers'}</span>
          </Button>
        }
      >
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {providers.map((p) => (
            <div
              key={p.providerId}
              className="space-y-3 rounded-lg border border-border-subtle bg-surface p-4"
            >
              <div>
                <h3 className="text-sm font-semibold text-text-primary">{p.displayName}</h3>
                <p className="text-xs text-text-secondary">{p.message}</p>
              </div>
              <dl className="divide-y divide-border-subtle">
                <KeyValueRow label="Availability" value={p.availability} />
                <KeyValueRow label="Version" value={p.version ?? 'Not detected'} />
                <KeyValueRow label="Host Platform Supported" value={p.platformSupported ? 'Yes' : 'No'} />
                <KeyValueRow label="Visible VMs" value={String(p.registeredVmCount)} />
                <KeyValueRow label="Lifecycle Control (Phase 7)" value={p.capabilities.lifecycleControl} />
                <KeyValueRow label="Auto-Install / Downloads" value="Disabled" />
                <KeyValueRow
                  label="Last Checked"
                  value={p.checkedAt.startsWith('1970-') ? 'Not checked yet' : formatTimestamp(p.checkedAt)}
                />
              </dl>
              {p.guidance && <p className="text-[11px] text-text-muted">{p.guidance}</p>}
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
