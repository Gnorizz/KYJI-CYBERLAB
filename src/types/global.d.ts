import type { KyjiDesktopApi } from '@shared/contracts/ipc';

declare global {
  interface Window {
    kyjiAPI?: KyjiDesktopApi;
  }
}

export {};
