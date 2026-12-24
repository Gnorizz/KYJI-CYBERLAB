import type { IpcErrorCode } from '@shared/contracts/errors';

export class AcademyError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'AcademyError';
    this.code = code;
  }
}
