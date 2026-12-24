import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface SenderLike {
  readonly id: number;
}

export interface SenderFrameLike {
  readonly url: string;
  readonly routingId?: number;
  readonly parent?: SenderFrameLike | null;
}

export interface IpcEventLike {
  readonly sender: SenderLike;
  readonly senderFrame: SenderFrameLike | null;
}

export interface ExpectedWindowTrust {
  readonly expectedWebContentsId: number;
  readonly expectedFilePath?: string;
  readonly expectedDevOrigin?: string;
}

export type SenderValidationResult =
  | { valid: true }
  | { valid: false; reason: string };

function normalizeFilePath(fileUrl: string): string | null {
  try {
    const parsed = new URL(fileUrl);
    if (parsed.protocol !== 'file:') return null;
    return path.resolve(fileURLToPath(parsed)).toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Independently verifies the IPC caller identity for every privileged handler.
 * Fails closed when any identity, frame, or URL trust check cannot be established.
 */
export function validateIpcSender(
  event: IpcEventLike,
  trust: ExpectedWindowTrust | null,
): SenderValidationResult {
  if (!trust) {
    return { valid: false, reason: 'trusted-window-not-registered' };
  }

  if (!event || !event.sender || typeof event.sender.id !== 'number') {
    return { valid: false, reason: 'missing-sender-identity' };
  }

  if (event.sender.id !== trust.expectedWebContentsId) {
    return { valid: false, reason: 'unexpected-webcontents-id' };
  }

  const frame = event.senderFrame;
  if (!frame || typeof frame.url !== 'string' || frame.url.length === 0) {
    return { valid: false, reason: 'missing-sender-frame' };
  }

  // Only the top-level main frame may invoke privileged IPC handlers.
  if (frame.parent !== undefined && frame.parent !== null) {
    return { valid: false, reason: 'subframe-caller-rejected' };
  }

  let parsed: URL;
  try {
    parsed = new URL(frame.url);
  } catch {
    return { valid: false, reason: 'malformed-frame-url' };
  }

  if (trust.expectedDevOrigin) {
    try {
      const expected = new URL(trust.expectedDevOrigin);
      const isLoopback = expected.hostname === '127.0.0.1' || expected.hostname === 'localhost';
      if (isLoopback && parsed.protocol === 'http:' && parsed.origin === expected.origin) {
        return { valid: true };
      }
    } catch {
      return { valid: false, reason: 'invalid-expected-dev-origin' };
    }
  }

  if (trust.expectedFilePath) {
    const frameFilePath = normalizeFilePath(frame.url);
    const expectedResolved = path.resolve(trust.expectedFilePath).toLowerCase();
    if (frameFilePath !== null && frameFilePath === expectedResolved) {
      return { valid: true };
    }
  }

  return { valid: false, reason: 'untrusted-frame-origin' };
}
