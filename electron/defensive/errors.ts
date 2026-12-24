import type { IpcErrorCode } from '@shared/contracts/errors';

export class DefensiveError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'DefensiveError';
    this.code = code;
  }
}
