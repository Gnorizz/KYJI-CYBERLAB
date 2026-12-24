import { useEffect, useRef, useState } from 'react';
import { getWorkspaceDefinition } from '@shared/contracts/workspaces';
import { AppShell } from '@/components/layout/AppShell';
import type { NavDestination } from '@/components/layout/Sidebar';
import { CommandCentreView } from '@/features/command-centre/CommandCentreView';
import { DefensiveSecurityView } from '@/features/defensive-security/DefensiveSecurityView';
import { LabManagerView } from '@/features/lab-manager/LabManagerView';
import { AcademyWorkspace } from '@/features/academy/AcademyWorkspace';
import { NetworkAnalysisView } from '@/features/network-analysis/NetworkAnalysisView';
import { OffensiveSecurityView } from '@/features/offensive-security/OffensiveSecurityView';
import { ForensicsView } from '@/features/forensics/ForensicsView';
import { ReportsView } from '@/features/reports/ReportsView';
import { AiAssistantView } from '@/features/ai-assistant/AiAssistantView';
import { SettingsView } from '@/features/settings/SettingsView';
import { UnavailableWorkspaceView } from '@/features/workspaces/UnavailableWorkspaceView';
import { useDesktopState } from '@/hooks/useDesktopState';

export function App() {
  const state = useDesktopState();
  const [active, setActive] = useState<NavDestination>('command-centre');
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(false);
  const initializedFromSettings = useRef(false);

  useEffect(() => {
    if (initializedFromSettings.current || !state.bridge.available || state.loading) return;
    initializedFromSettings.current = true;
    setActive(state.settings.defaultWorkspace);
    setSidebarCollapsed(state.settings.sidebarCollapsed);
  }, [state.bridge.available, state.loading, state.settings.defaultWorkspace, state.settings.sidebarCollapsed]);

  const activeLabel =
    active === 'settings'
      ? 'Settings & Diagnostics'
      : getWorkspaceDefinition(active).label;

  const runtimeModeLabel = state.bridge.available
    ? state.appInfo?.environment === 'development'
      ? 'Electron desktop (dev)'
      : 'Electron desktop'
    : 'Browser preview';

  const handleToggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      if (state.bridge.available && state.readiness?.database.status === 'ready') {
        void state.updateSettings({ sidebarCollapsed: next });
      }
      return next;
    });
  };

  return (
    <AppShell
      active={active}
      activeLabel={activeLabel}
      sidebarCollapsed={sidebarCollapsed}
      density={state.settings.density}
      runtimeModeLabel={runtimeModeLabel}
      runtimeAvailable={state.bridge.available}
      canRefresh={state.bridge.available}
      isRefreshing={state.loading}
      onSelect={(dest) => {
        state.clearFeedback();
        setActive(dest);
      }}
      onToggleSidebar={handleToggleSidebar}
      onRefresh={() => void state.refreshAll()}
    >
      {active === 'command-centre' && (
        <CommandCentreView state={state} onNavigate={setActive} />
      )}
      {active === 'lab-manager' && <LabManagerView state={state} />}
      {active === 'offensive-security' && <OffensiveSecurityView state={state} />}
      {active === 'defensive-security' && <DefensiveSecurityView state={state} />}
      {active === 'network-analysis' && <NetworkAnalysisView state={state} />}
      {active === 'digital-forensics' && <ForensicsView state={state} />}
      {active === 'reports-research' && <ReportsView state={state} />}
      {active === 'ai-assistant' && <AiAssistantView state={state} />}
      {active === 'academy' && <AcademyWorkspace state={state} onNavigate={setActive} />}
      {active === 'settings' && <SettingsView state={state} />}
      {active !== 'command-centre' &&
        active !== 'lab-manager' &&
        active !== 'offensive-security' &&
        active !== 'defensive-security' &&
        active !== 'network-analysis' &&
        active !== 'digital-forensics' &&
        active !== 'reports-research' &&
        active !== 'ai-assistant' &&
        active !== 'academy' &&
        active !== 'settings' && (
          <UnavailableWorkspaceView workspaceId={active} onNavigate={setActive} />
        )}
    </AppShell>
  );
}
