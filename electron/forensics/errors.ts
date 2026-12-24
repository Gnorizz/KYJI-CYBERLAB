import type { IpcErrorCode } from '@shared/contracts/errors';

export class ForensicError extends Error {
  readonly code: IpcErrorCode;
  readonly details?: string;

  constructor(code: IpcErrorCode, message: string, details?: string) {
    super(message);
    this.name = 'ForensicError';
    this.code = code;
    this.details = details;
  }
}
