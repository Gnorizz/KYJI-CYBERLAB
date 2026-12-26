import type { Session } from 'electron';

export interface CspOptions {
  isDev: boolean;
  devServerOrigin?: string;
}

const MANAGED_SECURITY_HEADERS = new Set([
  'content-security-policy',
  'content-security-policy-report-only',
  'x-content-type-options',
  'referrer-policy',
]);

export function normalizeDevServerOrigin(rawOrigin?: string): string | null {
  if (!rawOrigin) return null;
  const trimmed = rawOrigin.trim();
  if (trimmed.length === 0 || /[\0\r\n;,\s]/.test(trimmed)) {
    throw new Error('Invalid dev server origin: contains forbidden control or directive characters.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid dev server origin URL: "${trimmed}".`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid dev server origin protocol: "${parsed.protocol}".`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('Invalid dev server origin: must not include credentials, query, or hash.');
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error('Invalid dev server origin: must be an origin without a path.');
  }
  return parsed.origin;
}

export function buildContentSecurityPolicy(options: CspOptions): string {
  const safeOrigin = options.isDev ? normalizeDevServerOrigin(options.devServerOrigin) : null;
  const policy =
    options.isDev && safeOrigin
      ? [
          "default-src 'self'",
          `script-src 'self' 'unsafe-inline' ${safeOrigin}`,
          "style-src 'self' 'unsafe-inline'",
          "img-src 'self' data:",
          "font-src 'self'",
          `connect-src 'self' ${safeOrigin} ${safeOrigin.replace(/^http/i, 'ws')}`,
          "object-src 'none'",
          "base-uri 'self'",
          "frame-ancestors 'none'",
          "form-action 'none'",
        ].join('; ')
      : [
          "default-src 'self'",
          "script-src 'self'",
          "style-src 'self' 'unsafe-inline'",
          "img-src 'self' data:",
          "font-src 'self'",
          "connect-src 'self'",
          "object-src 'none'",
          "base-uri 'self'",
          "frame-ancestors 'none'",
          "form-action 'none'",
        ].join('; ');

  if (/[\0\r\n]/.test(policy)) {
    throw new Error('Generated Content-Security-Policy contains forbidden control characters.');
  }
  return policy;
}

export function attachCspHeaders(electronSession: Session, options: CspOptions): string {
  const cspHeader = buildContentSecurityPolicy(options);

  electronSession.webRequest.onHeadersReceived((details, callback) => {
    const headers: Record<string, string | string[]> = {};
    for (const [key, value] of Object.entries(details.responseHeaders ?? {})) {
      if (!MANAGED_SECURITY_HEADERS.has(key.toLowerCase())) {
        headers[key] = value;
      }
    }
    headers['Content-Security-Policy'] = [cspHeader];
    headers['X-Content-Type-Options'] = ['nosniff'];
    headers['Referrer-Policy'] = ['no-referrer'];
    callback({ responseHeaders: headers });
  });

  return cspHeader;
}
