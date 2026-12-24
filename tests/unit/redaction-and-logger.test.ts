import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { redactString, sanitizeLogContext } from '@electron/security/redaction';
import { LoggerService } from '@electron/services/logger.service';
import { createTempWorkspace, type TempWorkspace } from '../fixtures/temp-dir';

describe('Secret redaction & structured logger', () => {
  const workspaces: TempWorkspace[] = [];

  afterEach(() => {
    while (workspaces.length > 0) {
      workspaces.pop()?.cleanup();
    }
  });

  it('redacts common API keys, bearer tokens, private keys, and credential key-value pairs', () => {
    expect(redactString('key AIzaSyDummyTestKey1234567890abcdefg')).not.toContain('AIzaSy');
    expect(redactString('token sk-1234567890abcdefghij')).not.toContain('sk-1234567890');
    expect(redactString('gh ghp_1234567890abcdefghijklmnop')).not.toContain('ghp_1234567890');
    expect(redactString('Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig')).not.toContain(
      'eyJhbGciOiJIUzI1NiJ9',
    );
    expect(redactString('password=supersecretvalue')).not.toContain('supersecretvalue');

    const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----';
    expect(redactString(pem)).toBe('[REDACTED]');
  });

  it('sanitizes nested objects, credential-named keys, errors, and circular references', () => {
    const circular: Record<string, unknown> = { ok: true, apiKey: 'must-hide' };
    circular['self'] = circular;
    circular['nested'] = { password: 'hidden-password', count: 3, err: new Error('sk-1234567890abcdefghij') };

    const sanitized = sanitizeLogContext(circular);
    expect(sanitized?.['apiKey']).toBe('[REDACTED]');
    expect(sanitized?.['self']).toBe('[CIRCULAR]');
    const nested = sanitized?.['nested'] as Record<string, unknown>;
    expect(nested['password']).toBe('[REDACTED]');
    expect(nested['count']).toBe(3);
    expect(String((nested['err'] as Record<string, unknown>)['message'])).not.toContain(
      'sk-1234567890',
    );
  });

  it('writes bounded JSONL logs, respects severity filter, and rotates oversized files', () => {
    const ws = createTempWorkspace();
    workspaces.push(ws);
    const logPath = path.join(ws.dir, 'logs', 'app.jsonl');

    const logger = new LoggerService({
      logFilePath: logPath,
      minLevel: 'info',
      maxRecentEntries: 3,
      maxFileBytes: 400,
      writeToFile: true,
    });

    expect(logger.debug('test', 'ignored', 'debug message')).toBeNull();
    logger.info('test', 'ev1', 'first message', { context: { token: 'should-not-appear' } });
    logger.warn('test', 'ev2', 'second message');
    logger.error('test', 'ev3', 'third message', { errorCode: 'DATABASE_ERROR' });
    logger.info('test', 'ev4', 'fourth message');

    const recent = logger.listRecent();
    expect(recent).toHaveLength(3);
    expect(recent[0]?.event).toBe('ev4');

    const warningsAndUp = logger.listRecent({ minLevel: 'warn' });
    expect(warningsAndUp.every((e) => e.level === 'warn' || e.level === 'error')).toBe(true);

    const fileContent = readFileSync(logPath, 'utf8');
    expect(fileContent).not.toContain('should-not-appear');
    expect(existsSync(`${logPath}.1`)).toBe(true);
  });
});
