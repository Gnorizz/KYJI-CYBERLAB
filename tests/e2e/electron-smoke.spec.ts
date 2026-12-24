import path from 'node:path';
import { expect, test, _electron as electron } from '@playwright/test';

/**
 * Electron End-to-End Smoke Test (Phase 1).
 *
 * Prerequisites to execute:
 * 1. Production build completed (`npm run build`).
 * 2. Native `better-sqlite3` built for the installed Electron ABI
 *    (`npm run rebuild:native` or Windows package step).
 * 3. Display server available (Windows 10/11 desktop, or `xvfb-run` on headless Linux).
 *
 * NOTE: Not executed inside headless AI Studio Linux environments lacking display/Electron ABI.
 */
test.describe('KYJI CYBERLAB Electron desktop shell', () => {
  test('launches securely, exposes narrow kyjiAPI, and renders all nine workspaces', async () => {
    const mainEntry = path.resolve(process.cwd(), 'dist-electron', 'main', 'index.cjs');
    const electronApp = await electron.launch({
      args: [mainEntry],
      env: { ...process.env, NODE_ENV: 'production' },
    });

    try {
      const window = await electronApp.firstWindow();
      await window.waitForLoadState('domcontentloaded');

      // Verify renderer has NO Node integration and ONLY the approved narrow bridge
      const securityCheck = await window.evaluate(() => {
        const win = window as unknown as Record<string, unknown>;
        const api = win['kyjiAPI'] as Record<string, unknown> | undefined;
        return {
          hasRequire: typeof win['require'] !== 'undefined',
          hasProcess: typeof win['process'] !== 'undefined',
          hasApi: Boolean(api),
          apiKeys: api ? Object.keys(api).sort() : [],
        };
      });

      expect(securityCheck.hasRequire).toBe(false);
      expect(securityCheck.hasProcess).toBe(false);
      expect(securityCheck.hasApi).toBe(true);
      expect(securityCheck.apiKeys).toEqual(
        [
          'addInvestigationFinding',
          'apiVersion',
          'cancelJob',
          'cancelMission',
          'cancelOperation',
          'checkDefensiveSources',
          'checkToolCapabilities',
          'closeLabSession',
          'collectFromTarget',
          'collectKyjiTelemetry',
          'confirmLabAction',
          'confirmOperation',
          'confirmResponseAction',
          'confirmSessionCommand',
          'confirmSessionOpen',
          'createDatabaseBackup',
          'createInvestigation',
          'createManagedLab',
          'decideApproval',
          'getAppInfo',
          'getDefensiveOverview',
          'getExecutionStatus',
          'getInvestigation',
          'getManagedLabDetails',
          'getMissionDetails',
          'getMissionInstance',
          'getOperation',
          'getRangeProviderStatus',
          'getReadiness',
          'getSettings',
          'isElectron',
          'linkInvestigationItem',
          'listAlerts',
          'listApprovals',
          'listAuditEvents',
          'listCollectionRuns',
          'listDatabaseBackups',
          'listDefensiveSources',
          'listDetectionRules',
          'listDiscoveries',
          'listFixturePacks',
          'listInvestigations',
          'listJobs',
          'listLabSessions',
          'listManagedLabs',
          'listMissionCatalogue',
          'listMissionHistory',
          'listOperationEvidence',
          'listOperationalTools',
          'listOperations',
          'listRecentLogs',
          'listResponseActions',
          'listResponseCapabilities',
          'loadFixturePack',
          'pauseMission',
          'pinSecurityEvent',
          'querySecurityEvents',
          'reconcileRange',
          'refreshLabHealth',
          'removeOrphanResource',
          'requestLabAction',
          'requestOperation',
          'requestResponseAction',
          'requestSessionCommand',
          'requestSessionOpen',
          'resetMission',
          'resetSettings',
          'resumeMission',
          'revealMissionHint',
          'runDetections',
          'setDetectionRuleEnabled',
          'skipMissionObjective',
          'startMission',
          'submitMissionChallenge',
          'transitionAlert',
          'updateInvestigationStatus',
          'updateSettings',
        ].sort(),
      );

      await expect(window.getByRole('heading', { name: 'Command Centre' })).toBeVisible();
      await expect(window.getByText('Lab Manager')).toBeVisible();
      await expect(window.getByText('Offensive Security')).toBeVisible();
      await expect(window.getByText('Defensive Security')).toBeVisible();
      await expect(window.getByText('Network Analysis')).toBeVisible();
      await expect(window.getByText('Digital Forensics')).toBeVisible();
      await expect(window.getByText('Academy')).toBeVisible();
      await expect(window.getByText('AI Security Assistant')).toBeVisible();
      await expect(window.getByText('Reports & Research')).toBeVisible();
    } finally {
      await electronApp.close();
    }
  });
});
