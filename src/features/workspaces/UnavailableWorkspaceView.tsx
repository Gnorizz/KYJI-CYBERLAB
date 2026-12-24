import { ArrowLeft } from 'lucide-react';
import {
  getWorkspaceDefinition,
  type WorkspaceId,
} from '@shared/contracts/workspaces';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { UnavailableState } from '@/components/ui/StatePanel';
import { KeyValueRow, StatusText } from '@/components/ui/StatusText';
import type { NavDestination } from '@/components/layout/Sidebar';

export interface UnavailableWorkspaceViewProps {
  readonly workspaceId: WorkspaceId;
  readonly onNavigate: (destination: NavDestination) => void;
}

export function UnavailableWorkspaceView({
  workspaceId,
  onNavigate,
}: UnavailableWorkspaceViewProps) {
  const workspace = getWorkspaceDefinition(workspaceId);

  return (
    <div className="space-y-6">
      <header className="space-y-2 border-b border-border-subtle pb-6">
        <div className="flex items-center gap-2 text-xs text-text-muted">
          <StatusText availability={workspace.availability} />
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">Target Phase {workspace.targetPhase}</span>
        </div>
        <h1 className="text-2xl font-semibold tracking-tight text-text-primary">
          {workspace.label}
        </h1>
        <p className="text-sm text-text-secondary max-w-2xl leading-relaxed">
          {workspace.summary}
        </p>
      </header>

      <UnavailableState
        title={
          workspace.availability === 'scheduled'
            ? `Scheduled for Phase ${workspace.targetPhase}`
            : 'Not yet implemented'
        }
        description={workspace.prerequisiteNote}
        detail="No simulated controls, fake terminal output, or fabricated operational data are shown in unimplemented workspaces."
        action={
          <Button variant="secondary" size="sm" onClick={() => onNavigate('command-centre')}>
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Return to Command Centre</span>
          </Button>
        }
      />

      <Panel
        title="Planned Scope & Dependencies"
        description="Architectural status tracked against the approved KYJI CYBERLAB roadmap."
      >
        <dl>
          <KeyValueRow label="Workspace identifier" value={workspace.id} mono />
          <KeyValueRow
            label="Current status"
            value={
              workspace.availability === 'scheduled'
                ? 'Scheduled'
                : 'Not implemented'
            }
            tone={workspace.availability === 'scheduled' ? 'warn' : 'muted'}
          />
          <KeyValueRow
            label="Planned delivery"
            value={`Phase ${workspace.targetPhase}`}
            mono
          />
          <KeyValueRow
            label="Prerequisite boundary"
            value="Phase 2 Execution Broker & default-deny scope policy"
            tone="muted"
          />
        </dl>
      </Panel>
    </div>
  );
}
