import type { ResourcePolicy } from '@shared/contracts/execution';

export interface ActiveJobHandle {
  readonly jobId: string;
  readonly abortController: AbortController;
  readonly startedAt: number;
  readonly resourcePolicy: ResourcePolicy;
  timeoutHandle: ReturnType<typeof setTimeout> | null;
  outputBuffer: string[];
  outputBytes: number;
  outputTruncated: boolean;
  eventsCount: number;
  cancellationRequested: boolean;
  timedOut: boolean;
}

export interface SupervisorOptions {
  readonly maxConcurrentJobs?: number;
}

export class ConcurrencyLimitError extends Error {
  readonly code = 'RESOURCE_LIMIT_EXCEEDED' as const;

  constructor(limit: number) {
    super(`Broker concurrency limit reached (${limit} active jobs).`);
    this.name = 'ConcurrencyLimitError';
  }
}

/**
 * In-process supervision layer for broker-owned jobs.
 *
 * Security & honesty invariants:
 * - Supervises ONLY jobs explicitly registered by the ExecutionBroker.
 * - Does NOT kill arbitrary Windows/OS processes and NEVER uses PowerShell/CMD.
 * - Enforces bounded output/event buffers, concurrency ceilings, explicit timeouts,
 *   and idempotent cancellation via AbortController.
 * - Explicitly distinguishes broker-level policy enforcement from external
 *   provider-enforced CPU/RAM/PID limits (Phase 3+).
 */
export class JobSupervisor {
  readonly maxConcurrentJobs: number;
  private readonly activeJobs = new Map<string, ActiveJobHandle>();

  constructor(options: SupervisorOptions = {}) {
    this.maxConcurrentJobs = Math.max(options.maxConcurrentJobs ?? 2, 1);
  }

  getActiveCount(): number {
    return this.activeJobs.size;
  }

  hasJob(jobId: string): boolean {
    return this.activeJobs.has(jobId);
  }

  registerJob(
    jobId: string,
    resourcePolicy: ResourcePolicy,
    onTimeout: (jobId: string) => void,
  ): ActiveJobHandle {
    if (this.activeJobs.size >= this.maxConcurrentJobs) {
      throw new ConcurrencyLimitError(this.maxConcurrentJobs);
    }

    const abortController = new AbortController();
    const handle: ActiveJobHandle = {
      jobId,
      abortController,
      startedAt: Date.now(),
      resourcePolicy,
      timeoutHandle: null,
      outputBuffer: [],
      outputBytes: 0,
      outputTruncated: false,
      eventsCount: 0,
      cancellationRequested: false,
      timedOut: false,
    };

    handle.timeoutHandle = setTimeout(() => {
      if (handle.timedOut || handle.cancellationRequested) return;
      handle.timedOut = true;
      abortController.abort(new Error('Job exceeded configured timeout.'));
      onTimeout(jobId);
    }, resourcePolicy.timeoutMs);

    // Ensure timer does not keep test runners alive unnecessarily.
    if (typeof handle.timeoutHandle.unref === 'function') {
      handle.timeoutHandle.unref();
    }

    this.activeJobs.set(jobId, handle);
    return handle;
  }

  appendOutput(jobId: string, chunk: string): void {
    const handle = this.activeJobs.get(jobId);
    if (!handle) return;

    handle.eventsCount += 1;
    if (handle.eventsCount > handle.resourcePolicy.maxEvents) {
      handle.outputTruncated = true;
      return;
    }

    const chunkBytes = Buffer.byteLength(chunk, 'utf8');
    if (handle.outputBytes + chunkBytes > handle.resourcePolicy.maxOutputBytes) {
      handle.outputTruncated = true;
      const remaining = Math.max(0, handle.resourcePolicy.maxOutputBytes - handle.outputBytes);
      if (remaining > 0) {
        handle.outputBuffer.push(chunk.slice(0, remaining));
        handle.outputBytes += remaining;
      }
      return;
    }

    handle.outputBuffer.push(chunk);
    handle.outputBytes += chunkBytes;
  }

  getBufferedOutput(jobId: string): { output: string; truncated: boolean } {
    const handle = this.activeJobs.get(jobId);
    if (!handle) return { output: '', truncated: false };
    return {
      output: handle.outputBuffer.join(''),
      truncated: handle.outputTruncated,
    };
  }

  /**
   * Idempotent cancellation signal for an owned active job.
   */
  requestCancellation(jobId: string, reason = 'Cancelled by user.'): boolean {
    const handle = this.activeJobs.get(jobId);
    if (!handle) return false;
    if (handle.cancellationRequested) return true;

    handle.cancellationRequested = true;
    if (handle.timeoutHandle) {
      clearTimeout(handle.timeoutHandle);
      handle.timeoutHandle = null;
    }
    handle.abortController.abort(new Error(reason));
    return true;
  }

  releaseJob(jobId: string): ActiveJobHandle | null {
    const handle = this.activeJobs.get(jobId);
    if (!handle) return null;
    if (handle.timeoutHandle) {
      clearTimeout(handle.timeoutHandle);
      handle.timeoutHandle = null;
    }
    this.activeJobs.delete(jobId);
    return handle;
  }

  /**
   * Requests graceful cancellation of all active broker-owned jobs on shutdown.
   */
  cancelAllOnShutdown(): string[] {
    const ids = [...this.activeJobs.keys()];
    for (const id of ids) {
      this.requestCancellation(id, 'Application shutting down.');
    }
    return ids;
  }
}
