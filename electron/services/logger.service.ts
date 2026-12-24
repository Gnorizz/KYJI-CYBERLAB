import { appendFileSync, existsSync, mkdirSync, renameSync, statSync } from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import type { LogEntry, LogsQuery } from '@shared/contracts/app';
import type { LogLevel } from '@shared/contracts/settings';
import { redactString, sanitizeLogContext } from '../security/redaction';

const LEVEL_PRIORITY: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

export interface LoggerOptions {
  readonly logFilePath: string;
  readonly minLevel: LogLevel;
  readonly maxRecentEntries?: number;
  readonly maxFileBytes?: number;
  readonly writeToFile?: boolean;
}

export interface LogMetadata {
  readonly context?: Record<string, unknown>;
  readonly errorCode?: string;
}

/**
 * Structured diagnostic application logger.
 *
 * NOTE: This logger is intended for operational debugging only.
 * It redacts secrets and sensitive keys, writes bounded JSONL files,
 * and MUST NOT be represented as a tamper-proof forensic audit system.
 */
export class LoggerService {
  private readonly logFilePath: string;
  private readonly maxRecentEntries: number;
  private readonly maxFileBytes: number;
  private readonly writeToFile: boolean;
  private minLevel: LogLevel;
  private fileActive = false;
  private readonly recentBuffer: LogEntry[] = [];

  constructor(options: LoggerOptions) {
    this.logFilePath = path.resolve(options.logFilePath);
    this.minLevel = options.minLevel;
    this.maxRecentEntries = options.maxRecentEntries ?? 200;
    this.maxFileBytes = options.maxFileBytes ?? 5 * 1024 * 1024;
    this.writeToFile = options.writeToFile ?? true;

    if (this.writeToFile) {
      this.ensureLogDirectory();
    }
  }

  private ensureLogDirectory(): void {
    try {
      const dir = path.dirname(this.logFilePath);
      mkdirSync(dir, { recursive: true });
      this.fileActive = true;
    } catch {
      this.fileActive = false;
    }
  }

  private rotateIfNeeded(): void {
    if (!this.writeToFile || !this.fileActive) return;
    try {
      if (!existsSync(this.logFilePath)) return;
      const stats = statSync(this.logFilePath);
      if (stats.size >= this.maxFileBytes) {
        const rotatedPath = `${this.logFilePath}.1`;
        renameSync(this.logFilePath, rotatedPath);
      }
    } catch {
      // Never crash the app due to log rotation issues.
    }
  }

  setMinLevel(level: LogLevel): void {
    this.minLevel = level;
  }

  getMinLevel(): LogLevel {
    return this.minLevel;
  }

  isFileLoggingActive(): boolean {
    return this.writeToFile && this.fileActive;
  }

  log(level: LogLevel, source: string, event: string, message: string, meta?: LogMetadata): LogEntry | null {
    if (LEVEL_PRIORITY[level] < LEVEL_PRIORITY[this.minLevel]) {
      return null;
    }

    const entry: LogEntry = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      level,
      source: redactString(source),
      event: redactString(event),
      message: redactString(message),
      ...(meta?.context ? { context: sanitizeLogContext(meta.context) } : {}),
      ...(meta?.errorCode ? { errorCode: redactString(meta.errorCode) } : {}),
    };

    this.recentBuffer.push(entry);
    if (this.recentBuffer.length > this.maxRecentEntries) {
      this.recentBuffer.splice(0, this.recentBuffer.length - this.maxRecentEntries);
    }

    if (this.writeToFile && this.fileActive) {
      try {
        this.rotateIfNeeded();
        appendFileSync(this.logFilePath, `${JSON.stringify(entry)}\n`, { encoding: 'utf8' });
      } catch {
        this.fileActive = false;
      }
    }

    return entry;
  }

  debug(source: string, event: string, message: string, meta?: LogMetadata): LogEntry | null {
    return this.log('debug', source, event, message, meta);
  }

  info(source: string, event: string, message: string, meta?: LogMetadata): LogEntry | null {
    return this.log('info', source, event, message, meta);
  }

  warn(source: string, event: string, message: string, meta?: LogMetadata): LogEntry | null {
    return this.log('warn', source, event, message, meta);
  }

  error(source: string, event: string, message: string, meta?: LogMetadata): LogEntry | null {
    return this.log('error', source, event, message, meta);
  }

  listRecent(query?: LogsQuery): LogEntry[] {
    const minPriority = query?.minLevel ? LEVEL_PRIORITY[query.minLevel] : 0;
    const limit = query?.limit ?? 100;
    const filtered = this.recentBuffer.filter((item) => LEVEL_PRIORITY[item.level] >= minPriority);
    return filtered.slice(-limit).reverse();
  }
}
