import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import electronPath from 'electron';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

async function runBuildElectron() {
  await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(__dirname, 'build-electron.mjs')], {
      cwd: rootDir,
      stdio: 'inherit',
    });
    child.on('exit', (code) => {
      if (code === 0) resolve();
      else reject(new Error(`build-electron exited with code ${code ?? 'unknown'}`));
    });
    child.on('error', reject);
  });
}

async function startDevElectron() {
  await runBuildElectron();

  const viteServer = await createServer({
    root: rootDir,
    server: {
      host: '127.0.0.1',
      port: 5173,
      strictPort: false,
    },
  });

  await viteServer.listen();
  const address = viteServer.httpServer?.address();
  const port = typeof address === 'object' && address ? address.port : 5173;
  const devServerUrl = `http://127.0.0.1:${port}`;

  console.log(`[dev:electron] Renderer dev server ready at ${devServerUrl}`);

  const env = {
    ...process.env,
    KYJI_DEV_SERVER_URL: devServerUrl,
    NODE_ENV: 'development',
  };

  const electronBinary = String(electronPath);
  const electronProcess = spawn(electronBinary, ['.'], {
    cwd: rootDir,
    stdio: 'inherit',
    env,
  });

  const shutdown = async (exitCode = 0) => {
    if (!electronProcess.killed) {
      electronProcess.kill('SIGTERM');
    }
    await viteServer.close();
    process.exit(exitCode);
  };

  electronProcess.on('exit', (code) => {
    void shutdown(code ?? 0);
  });

  process.on('SIGINT', () => {
    void shutdown(0);
  });

  process.on('SIGTERM', () => {
    void shutdown(0);
  });
}

startDevElectron().catch((error) => {
  console.error('[dev:electron] Failed to start Electron development workflow:', error);
  process.exit(1);
});
