import type { KyjiDesktopApi } from '@shared/contracts/ipc';

export type DesktopBridgeStatus =
  | { readonly available: true; readonly api: KyjiDesktopApi }
  | { readonly available: false; readonly reason: string };

/**
 * Inspects whether the renderer is hosted inside Electron with a valid preload bridge.
 *
 * Truthfulness invariant:
 * Never substitutes mock desktop responses when opened in a regular browser preview.
 */
export function getDesktopBridge(): DesktopBridgeStatus {
  if (typeof window === 'undefined') {
    return {
      available: false,
      reason: 'Renderer window environment is not available.',
    };
  }

  const candidate = window.kyjiAPI;
  if (!candidate || candidate.isElectron !== true) {
    return {
      available: false,
      reason:
        'Desktop IPC bridge is unavailable because KYJI CYBERLAB is open in a standard browser preview rather than the Electron desktop runtime.',
    };
  }

  return {
    available: true,
    api: candidate,
  };
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || Number.isNaN(bytes)) return 'Unavailable';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatTimestamp(iso: string | null): string {
  if (!iso) return 'None';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Invalid date';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}
