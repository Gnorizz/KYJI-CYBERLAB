import type { ReactNode } from 'react';
import { AlertTriangle, Clock, Info, Loader2 } from 'lucide-react';

interface StatePanelProps {
  readonly title: string;
  readonly description: string;
  readonly action?: ReactNode;
  readonly detail?: string;
}

export function LoadingState({ title, description }: Pick<StatePanelProps, 'title' | 'description'>) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex flex-col items-start gap-2 rounded-lg border border-border-subtle bg-surface p-6"
    >
      <div className="flex items-center gap-2 text-text-secondary">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
        <span className="text-sm font-medium text-text-primary">{title}</span>
      </div>
      <p className="text-xs text-text-secondary max-w-2xl leading-relaxed">{description}</p>
    </div>
  );
}

export function EmptyState({ title, description, action }: StatePanelProps) {
  return (
    <div className="flex flex-col items-start gap-2 rounded-lg border border-border-subtle bg-surface p-6">
      <div className="flex items-center gap-2 text-text-secondary">
        <Info className="h-4 w-4 shrink-0" aria-hidden="true" />
        <h3 className="text-sm font-medium text-text-primary">{title}</h3>
      </div>
      <p className="text-xs text-text-secondary max-w-2xl leading-relaxed">{description}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function UnavailableState({ title, description, detail, action }: StatePanelProps) {
  return (
    <div
      role="region"
      aria-label={title}
      className="flex flex-col items-start gap-2 rounded-lg border border-border-subtle bg-surface p-6"
    >
      <div className="flex items-center gap-2 text-status-scheduled">
        <Clock className="h-4 w-4 shrink-0" aria-hidden="true" />
        <h3 className="text-sm font-medium text-text-primary">{title}</h3>
      </div>
      <p className="text-xs text-text-secondary max-w-2xl leading-relaxed">{description}</p>
      {detail && <p className="text-xs text-text-muted max-w-2xl leading-relaxed">{detail}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ title, description, detail, action }: StatePanelProps) {
  return (
    <div
      role="alert"
      className="flex flex-col items-start gap-2 rounded-lg border border-red-900/50 bg-surface p-6"
    >
      <div className="flex items-center gap-2 text-status-unavailable">
        <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
        <h3 className="text-sm font-medium text-text-primary">{title}</h3>
      </div>
      <p className="text-xs text-text-secondary max-w-2xl leading-relaxed">{description}</p>
      {detail && (
        <p className="mt-1 font-mono text-xs text-text-muted break-words max-w-full">{detail}</p>
      )}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}
