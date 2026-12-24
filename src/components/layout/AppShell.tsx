import type { ReactNode } from 'react';
import type { DensityMode } from '@shared/contracts/settings';
import { Sidebar, type NavDestination } from './Sidebar';
import { TopBar } from './TopBar';

export interface AppShellProps {
  readonly active: NavDestination;
  readonly activeLabel: string;
  readonly sidebarCollapsed: boolean;
  readonly density: DensityMode;
  readonly runtimeModeLabel: string;
  readonly runtimeAvailable: boolean;
  readonly canRefresh: boolean;
  readonly isRefreshing: boolean;
  readonly onSelect: (destination: NavDestination) => void;
  readonly onToggleSidebar: () => void;
  readonly onRefresh: () => void;
  readonly children: ReactNode;
}

export function AppShell({
  active,
  activeLabel,
  sidebarCollapsed,
  density,
  runtimeModeLabel,
  runtimeAvailable,
  canRefresh,
  isRefreshing,
  onSelect,
  onToggleSidebar,
  onRefresh,
  children,
}: AppShellProps) {
  return (
    <div className="flex h-screen w-screen overflow-hidden bg-canvas text-text-primary">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-accent-strong focus:px-3 focus:py-2 focus:text-xs focus:font-medium focus:text-white"
      >
        Skip to main content
      </a>

      <Sidebar
        active={active}
        collapsed={sidebarCollapsed}
        onSelect={onSelect}
        onToggleCollapsed={onToggleSidebar}
      />

      <div className="flex flex-1 flex-col min-w-0 min-h-0">
        <TopBar
          activeLabel={activeLabel}
          runtimeModeLabel={runtimeModeLabel}
          runtimeAvailable={runtimeAvailable}
          canRefresh={canRefresh}
          isRefreshing={isRefreshing}
          onRefresh={onRefresh}
        />

        <main
          id="main-content"
          tabIndex={-1}
          className={`flex-1 overflow-y-auto focus:outline-none ${
            density === 'compact' ? 'px-5 py-5' : 'px-8 py-7'
          }`}
        >
          <div className="mx-auto max-w-6xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
