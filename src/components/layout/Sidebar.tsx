import {
  Activity,
  Bot,
  FileText,
  GraduationCap,
  HardDrive,
  LayoutDashboard,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Shield,
  Target,
  type LucideIcon,
} from 'lucide-react';
import {
  WORKSPACE_DEFINITIONS,
  type WorkspaceDefinition,
  type WorkspaceId,
} from '@shared/contracts/workspaces';

export type NavDestination = WorkspaceId | 'settings';

const WORKSPACE_ICONS: Record<WorkspaceId, LucideIcon> = {
  'command-centre': LayoutDashboard,
  'lab-manager': HardDrive,
  'offensive-security': Target,
  'defensive-security': Shield,
  'network-analysis': Network,
  'digital-forensics': Activity,
  academy: GraduationCap,
  'ai-assistant': Bot,
  'reports-research': FileText,
};

const GROUPS: Array<{ id: WorkspaceDefinition['group']; label: string }> = [
  { id: 'core', label: 'Core' },
  { id: 'operations', label: 'Operations' },
  { id: 'learning', label: 'Learning' },
  { id: 'analysis', label: 'Analysis' },
];

export interface SidebarProps {
  readonly active: NavDestination;
  readonly collapsed: boolean;
  readonly onSelect: (destination: NavDestination) => void;
  readonly onToggleCollapsed: () => void;
}

export function Sidebar({ active, collapsed, onSelect, onToggleCollapsed }: SidebarProps) {
  return (
    <aside
      className={`flex flex-col border-r border-border-subtle bg-surface shrink-0 transition-[width] duration-150 ${
        collapsed ? 'w-16' : 'w-64'
      }`}
    >
      <div className="flex h-14 items-center justify-between border-b border-border-subtle px-3">
        <button
          type="button"
          onClick={() => onSelect('command-centre')}
          className="flex items-center gap-2.5 min-w-0 rounded-md px-1 py-1 text-left focus-visible:outline-2 focus-visible:outline-accent"
          title="KYJI CYBERLAB"
        >
          <span
            aria-hidden="true"
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border-strong bg-canvas"
          >
            <svg viewBox="0 0 32 32" className="h-4 w-4" fill="none">
              <path d="M10 7V25" stroke="#E6EDF5" strokeWidth="3.2" strokeLinecap="round" />
              <path d="M11 16L22 7" stroke="#60A5FA" strokeWidth="3" strokeLinecap="round" />
              <path d="M12.5 14.5L22.5 25" stroke="#E6EDF5" strokeWidth="3" strokeLinecap="round" />
            </svg>
          </span>
          {!collapsed && (
            <span className="font-display text-sm font-semibold tracking-wide text-text-primary whitespace-nowrap truncate">
              KYJI CYBERLAB
            </span>
          )}
        </button>

        {!collapsed && (
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label="Collapse sidebar"
            title="Collapse sidebar"
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-text-muted hover:bg-surface-elevated hover:text-text-primary transition-colors"
          >
            <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
          </button>
        )}
      </div>

      <nav
        aria-label="Primary workspaces"
        className="flex-1 overflow-y-auto px-2 py-3 space-y-5"
      >
        {GROUPS.map((group) => {
          const items = WORKSPACE_DEFINITIONS.filter((ws) => ws.group === group.id);
          return (
            <div key={group.id} className="space-y-1">
              {!collapsed && (
                <div className="px-2.5 pb-1 text-xs font-medium text-text-muted">
                  {group.label}
                </div>
              )}
              {items.map((ws) => {
                const Icon = WORKSPACE_ICONS[ws.id];
                const isActive = active === ws.id;
                const isAvailable = ws.availability === 'available';

                return (
                  <button
                    key={ws.id}
                    type="button"
                    onClick={() => onSelect(ws.id)}
                    aria-current={isActive ? 'page' : undefined}
                    title={
                      collapsed
                        ? `${ws.label} (${isAvailable ? 'Available' : `Phase ${ws.targetPhase}`})`
                        : undefined
                    }
                    className={`group flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm transition-colors duration-150 ${
                      isActive
                        ? 'bg-accent-muted text-text-primary font-medium'
                        : isAvailable
                          ? 'text-text-secondary hover:bg-surface-elevated hover:text-text-primary'
                          : 'text-text-muted hover:bg-surface-elevated hover:text-text-secondary'
                    } ${collapsed ? 'justify-center px-0' : ''}`}
                  >
                    <Icon
                      className={`h-4 w-4 shrink-0 ${
                        isActive ? 'text-accent' : isAvailable ? 'text-text-secondary' : 'text-text-muted'
                      }`}
                      aria-hidden="true"
                    />
                    {!collapsed && (
                      <>
                        <span className="flex-1 truncate whitespace-nowrap">{ws.label}</span>
                        {!isAvailable && (
                          <span className="text-xs font-mono tabular-nums text-text-muted shrink-0">
                            P{ws.targetPhase}
                          </span>
                        )}
                      </>
                    )}
                  </button>
                );
              })}
            </div>
          );
        })}
      </nav>

      <div className="border-t border-border-subtle p-2 space-y-1">
        {collapsed && (
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label="Expand sidebar"
            title="Expand sidebar"
            className="flex w-full items-center justify-center rounded-md py-2 text-text-muted hover:bg-surface-elevated hover:text-text-primary transition-colors"
          >
            <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
          </button>
        )}
        <button
          type="button"
          onClick={() => onSelect('settings')}
          aria-current={active === 'settings' ? 'page' : undefined}
          title={collapsed ? 'Settings & Diagnostics' : undefined}
          className={`flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors duration-150 ${
            active === 'settings'
              ? 'bg-accent-muted text-text-primary font-medium'
              : 'text-text-secondary hover:bg-surface-elevated hover:text-text-primary'
          } ${collapsed ? 'justify-center px-0' : ''}`}
        >
          <Settings
            className={`h-4 w-4 shrink-0 ${active === 'settings' ? 'text-accent' : 'text-text-secondary'}`}
            aria-hidden="true"
          />
          {!collapsed && <span className="truncate whitespace-nowrap">Settings</span>}
        </button>
      </div>
    </aside>
  );
}
