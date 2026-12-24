import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdir } from 'node:fs/promises';
import esbuild from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

const sharedConfig = {
  bundle: true,
  platform: 'node',
  target: 'node22',
  format: 'cjs',
  tsconfig: path.join(rootDir, 'tsconfig.electron.json'),
  sourcemap: false,
  minify: false,
  logLevel: 'info',
  legalComments: 'none',
};

async function buildElectron() {
  const outMain = path.join(rootDir, 'dist-electron', 'main');
  const outPreload = path.join(rootDir, 'dist-electron', 'preload');
  await mkdir(outMain, { recursive: true });
  await mkdir(outPreload, { recursive: true });

  await Promise.all([
    esbuild.build({
      ...sharedConfig,
      entryPoints: [path.join(rootDir, 'electron', 'main', 'index.ts')],
      outfile: path.join(outMain, 'index.cjs'),
      external: ['electron', 'better-sqlite3'],
    }),
    esbuild.build({
      ...sharedConfig,
      entryPoints: [path.join(rootDir, 'electron', 'preload', 'index.ts')],
      outfile: path.join(outPreload, 'index.cjs'),
      external: ['electron'],
    }),
  ]);
}

buildElectron().catch((error) => {
  console.error('[build:electron] Build failed:', error);
  process.exitCode = 1;
});
