import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/Button';

export interface TopBarProps {
  readonly activeLabel: string;
  readonly runtimeModeLabel: string;
  readonly runtimeAvailable: boolean;
  readonly canRefresh: boolean;
  readonly isRefreshing: boolean;
  readonly onRefresh: () => void;
}

export function TopBar({
  activeLabel,
  runtimeModeLabel,
  runtimeAvailable,
  canRefresh,
  isRefreshing,
  onRefresh,
}: TopBarProps) {
  return (
    <header className="flex h-14 items-center justify-between gap-6 border-b border-border-subtle bg-surface px-6 shrink-0">
      <div className="flex items-center gap-2 min-w-0 text-sm">
        <span className="text-text-muted whitespace-nowrap shrink-0">KYJI CYBERLAB</span>
        <span className="text-text-muted" aria-hidden="true">/</span>
        <span className="font-medium text-text-primary truncate whitespace-nowrap">
          {activeLabel}
        </span>
      </div>

      <div className="flex items-center gap-4 shrink-0">
        <span
          className={`text-xs font-medium whitespace-nowrap shrink-0 ${
            runtimeAvailable ? 'text-status-ready' : 'text-status-scheduled'
          }`}
        >
          {runtimeModeLabel}
        </span>
        {canRefresh && (
          <Button
            variant="ghost"
            size="sm"
            onClick={onRefresh}
            disabled={isRefreshing}
            aria-label="Refresh desktop readiness"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </Button>
        )}
      </div>
    </header>
  );
}
