import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PRODUCTION_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'none'",
].join('; ');

export function injectProductionCspMeta(html: string): string {
  const eol = html.includes('\r\n') ? '\r\n' : '\n';
  const metaTag = `    <meta http-equiv="Content-Security-Policy" content="${PRODUCTION_CSP}" />${eol}`;
  const headPattern = /<head(?:\s[^>]*)?>\r?\n/i;
  if (!headPattern.test(html)) {
    throw new Error('Cannot inject production CSP meta tag: <head> tag not found in index.html.');
  }
  return html.replace(headPattern, (match) => `${match}${metaTag}`);
}

function injectProductionCsp(): Plugin {
  return {
    name: 'kyji-inject-production-csp',
    apply: 'build',
    transformIndexHtml(html) {
      return injectProductionCspMeta(html);
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss(), injectProductionCsp()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
      '@shared': path.resolve(__dirname, 'src/shared'),
    },
  },
  server: {
    host: '0.0.0.0',
    port: 3000,
    strictPort: false,
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
  },
  clearScreen: false,
});
