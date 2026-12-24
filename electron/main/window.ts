import { existsSync } from 'node:fs';
import { BrowserWindow } from 'electron';
import { attachNavigationRestrictions } from '../security/navigation';
import type { LoggerService } from '../services/logger.service';
import type { AppBundlePaths } from './paths';

export interface CreateMainWindowOptions {
  readonly bundlePaths: AppBundlePaths;
  readonly devServerUrl?: string;
  readonly logger: LoggerService;
  readonly shouldConfirmClose: () => boolean;
}

export function createMainWindow(options: CreateMainWindowOptions): BrowserWindow {
  const iconExists = existsSync(options.bundlePaths.windowIconPath);

  const win = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 960,
    minHeight: 640,
    show: false,
    title: 'KYJI CYBERLAB',
    backgroundColor: '#0b0f14',
    autoHideMenuBar: true,
    ...(iconExists ? { icon: options.bundlePaths.windowIconPath } : {}),
    webPreferences: {
      preload: options.bundlePaths.preloadScriptPath,
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      nodeIntegrationInSubFrames: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
      safeDialogs: true,
    },
  });

  attachNavigationRestrictions(win.webContents, {
    allowedDevOrigin: options.devServerUrl,
    onBlockedNavigation: (targetUrl, reason) => {
      options.logger.warn('window', 'navigation-blocked', 'Blocked disallowed navigation event.', {
        context: { reason, protocol: safeProtocol(targetUrl) },
      });
    },
  });

  win.once('ready-to-show', () => {
    win.show();
  });

  win.on('closed', () => {
    options.logger.info('window', 'closed', 'Main application window closed.');
  });

  return win;
}

function safeProtocol(rawUrl: string): string {
  try {
    return new URL(rawUrl).protocol;
  } catch {
    return 'invalid';
  }
}

export async function loadMainWindowContent(
  win: BrowserWindow,
  bundlePaths: AppBundlePaths,
  devServerUrl?: string,
): Promise<void> {
  if (devServerUrl) {
    await win.loadURL(devServerUrl);
    return;
  }
  await win.loadFile(bundlePaths.rendererIndexPath);
}
