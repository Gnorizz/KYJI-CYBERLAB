import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Layers } from 'lucide-react';
import type {
  EnvironmentTemplate,
  TemplateReadinessReport,
} from '@shared/contracts/environments';
import type { DesktopBridgeStatus } from '@/services/desktop-client';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';

export interface EnvironmentTemplatesTabProps {
  readonly bridge: DesktopBridgeStatus;
  readonly onCreated: (environmentId: string) => void;
  readonly onFeedback: (kind: 'success' | 'error', message: string) => void;
}

export function EnvironmentTemplatesTab({
  bridge,
  onCreated,
  onFeedback,
}: EnvironmentTemplatesTabProps) {
  const [templates, setTemplates] = useState<EnvironmentTemplate[]>([]);
  const [readiness, setReadiness] = useState<Record<string, TemplateReadinessReport>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadTemplates = useCallback(async () => {
    if (!bridge.available) return;
    const res = await bridge.api.listEnvironmentTemplates();
    if (res.ok) {
      setTemplates(res.data);
    } else {
      onFeedback('error', res.error.message);
    }
  }, [bridge, onFeedback]);

  useEffect(() => {
    void loadTemplates();
  }, [loadTemplates]);

  const checkReadiness = async (templateId: string) => {
    if (!bridge.available) return;
    setBusyId(`check:${templateId}`);
    try {
      const res = await bridge.api.checkTemplateReadiness({ templateId });
      if (res.ok) {
        setReadiness((prev) => ({ ...prev, [templateId]: res.data }));
      } else {
        onFeedback('error', res.error.message);
      }
    } finally {
      setBusyId(null);
    }
  };

  const instantiate = async (templateId: string) => {
    if (!bridge.available) return;
    setBusyId(`create:${templateId}`);
    try {
      const res = await bridge.api.createEnvironmentFromTemplate({ templateId });
      if (!res.ok) {
        onFeedback('error', res.error.message);
        return;
      }
      onFeedback('success', `Created environment plan "${res.data.name}". Review topology before provisioning.`);
      onCreated(res.data.id);
    } finally {
      setBusyId(null);
    }
  };

  if (!bridge.available) {
    return (
      <UnavailableState
        title="Desktop IPC unavailable — browser preview"
        description={bridge.reason}
        detail="Starter templates and local image readiness checks require the Electron desktop runtime."
      />
    );
  }

  return (
    <div className="space-y-6">
      <Panel
        title="Starter Environment Templates"
        description="Validated, non-executable topology definitions with pinned image tags and zero automatic pulls."
      >
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {templates.map((tpl) => {
            const report = readiness[tpl.id];
            const totalRam = tpl.targets.reduce((sum, t) => sum + t.resourceLimits.memoryMb, 0);
            const totalCpu = tpl.targets.reduce((sum, t) => sum + t.resourceLimits.cpuCores, 0);
            return (
              <div
                key={tpl.id}
                className="flex flex-col justify-between space-y-4 rounded-lg border border-border-subtle bg-surface p-4"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-text-primary">{tpl.name}</h3>
                      <p className="font-mono text-[11px] text-text-muted">
                        {tpl.id} · v{tpl.version} · sha256:{tpl.contentSha256.slice(0, 10)}
                      </p>
                    </div>
                    <span className="text-[11px] uppercase tracking-wider text-text-muted">
                      {tpl.category}
                    </span>
                  </div>
                  <p className="text-xs leading-relaxed text-text-secondary">{tpl.description}</p>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-text-secondary">
                    <span>{tpl.networks.length} segment(s)</span>
                    <span>{tpl.targets.length} host(s)</span>
                    <span>{totalRam} MB RAM</span>
                    <span>{totalCpu.toFixed(2)} CPU</span>
                  </div>
                  <p className="text-[11px] text-text-muted">{tpl.isolationNotes}</p>
                  {report && (
                    <div className="rounded border border-border-subtle bg-surface-elevated p-2.5 text-[11px]">
                      <p className={report.readyToProvision ? 'text-status-ready' : 'text-status-warn'}>
                        {report.readyToProvision
                          ? 'Ready to provision locally (all images present).'
                          : `Not ready: ${report.blockers[0] ?? 'Check blockers below.'}`}
                      </p>
                      {report.missingImages.length > 0 && (
                        <p className="mt-1 font-mono text-text-muted">
                          Missing locally: {report.missingImages.join(', ')}
                        </p>
                      )}
                      {report.resourceEstimate.warnings.map((w) => (
                        <p key={w} className="mt-1 text-status-warn">
                          {w}
                        </p>
                      ))}
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2 border-t border-border-subtle pt-3">
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={busyId !== null}
                    onClick={() => void instantiate(tpl.id)}
                  >
                    <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{busyId === `create:${tpl.id}` ? 'Creating...' : 'Create plan'}</span>
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busyId !== null}
                    onClick={() => void checkReadiness(tpl.id)}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {busyId === `check:${tpl.id}` ? 'Checking...' : 'Check readiness'}
                    </span>
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      </Panel>
    </div>
  );
}
