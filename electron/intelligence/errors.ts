import type { IpcErrorCode } from '@shared/contracts/errors';

export class AiError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'AiError';
    this.code = code;
  }
}
