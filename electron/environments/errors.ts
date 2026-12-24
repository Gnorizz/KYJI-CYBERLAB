import type { IpcErrorCode } from '@shared/contracts/errors';

export class EnvironmentError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'EnvironmentError';
    this.code = code;
  }
}
