import path from 'node:path';

export interface AppBundlePaths {
  readonly preloadScriptPath: string;
  readonly rendererIndexPath: string;
  readonly windowIconPath: string;
}

/**
 * Resolves packaged and development bundle paths relative to the compiled main entry
 * (`dist-electron/main/index.cjs`), avoiding fragile `process.cwd()` assumptions.
 */
export function resolveBundlePaths(mainDirname: string, appPath: string): AppBundlePaths {
  const preloadScriptPath = path.resolve(mainDirname, '..', 'preload', 'index.cjs');
  const rendererIndexPath = path.resolve(appPath, 'dist', 'index.html');
  const windowIconPath = path.resolve(appPath, 'build', 'icon.png');

  return {
    preloadScriptPath,
    rendererIndexPath,
    windowIconPath,
  };
}
