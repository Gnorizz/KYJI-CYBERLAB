import type { WebContents } from 'electron';

export interface NavigationPolicyOptions {
  allowedDevOrigin?: string;
  onBlockedNavigation?: (targetUrl: string, reason: string) => void;
}

export function isAllowedAppUrl(targetUrl: string, allowedDevOrigin?: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return false;
  }

  if (parsed.protocol === 'file:') {
    return true;
  }

  if (allowedDevOrigin) {
    try {
      const allowed = new URL(allowedDevOrigin);
      const isLoopback =
        allowed.hostname === '127.0.0.1' || allowed.hostname === 'localhost';
      if (isLoopback && parsed.origin === allowed.origin && parsed.protocol === 'http:') {
        return true;
      }
    } catch {
      return false;
    }
  }

  return false;
}

export function attachNavigationRestrictions(
  contents: WebContents,
  options: NavigationPolicyOptions,
): void {
  contents.on('will-navigate', (event, targetUrl) => {
    if (!isAllowedAppUrl(targetUrl, options.allowedDevOrigin)) {
      event.preventDefault();
      options.onBlockedNavigation?.(targetUrl, 'navigation-disallowed');
    }
  });

  contents.on('will-redirect', (event, targetUrl) => {
    if (!isAllowedAppUrl(targetUrl, options.allowedDevOrigin)) {
      event.preventDefault();
      options.onBlockedNavigation?.(targetUrl, 'redirect-disallowed');
    }
  });

  contents.setWindowOpenHandler(({ url }) => {
    options.onBlockedNavigation?.(url, 'window-open-disallowed');
    return { action: 'deny' };
  });

  contents.on('will-attach-webview', (event, _webPreferences, params) => {
    event.preventDefault();
    options.onBlockedNavigation?.(params.src ?? 'unknown', 'webview-disallowed');
  });
}
