import type { Session } from 'electron';

export interface CspOptions {
  isDev: boolean;
  devServerOrigin?: string;
}

export function buildContentSecurityPolicy(options: CspOptions): string {
  if (options.isDev && options.devServerOrigin) {
    const wsOrigin = options.devServerOrigin.replace(/^http/i, 'ws');
    return [
      "default-src 'self'",
      `script-src 'self' 'unsafe-inline' ${options.devServerOrigin}`,
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "font-src 'self'",
      `connect-src 'self' ${options.devServerOrigin} ${wsOrigin}`,
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
      "form-action 'none'",
    ].join('; ');
  }

  return [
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
}

export function attachCspHeaders(electronSession: Session, options: CspOptions): string {
  const cspHeader = buildContentSecurityPolicy(options);

  electronSession.webRequest.onHeadersReceived((details, callback) => {
    const headers: Record<string, string | string[]> = {
      ...details.responseHeaders,
      'Content-Security-Policy': [cspHeader],
      'X-Content-Type-Options': ['nosniff'],
      'Referrer-Policy': ['no-referrer'],
    };
    callback({ responseHeaders: headers });
  });

  return cspHeader;
}
