import type { JobState } from '@shared/contracts/execution';

export class IllegalJobTransitionError extends Error {
  readonly from: JobState;
  readonly to: JobState;

  constructor(from: JobState, to: JobState) {
    super(`Illegal job state transition: "${from}" -> "${to}".`);
    this.name = 'IllegalJobTransitionError';
    this.from = from;
    this.to = to;
  }
}

/**
 * Explicit legal state transitions for the Execution Broker job lifecycle.
 *
 * Rejected, cancelled, timed_out, completed, and failed jobs cannot revert
 * to running. `cleanup_required` can only transition to `cancelled`, `failed`,
 * or `completed` once cleanup verification is recorded honestly.
 */
export const ALLOWED_JOB_TRANSITIONS: Readonly<Record<JobState, readonly JobState[]>> = {
  proposed: ['awaiting_approval', 'authorised', 'rejected'],
  awaiting_approval: ['authorised', 'rejected', 'cancelled', 'timed_out'],
  rejected: [],
  authorised: ['queued', 'cancelled', 'timed_out', 'failed'],
  queued: ['running', 'cancelling', 'cancelled', 'timed_out', 'failed', 'cleanup_required'],
  running: ['cancelling', 'completed', 'failed', 'timed_out', 'cleanup_required'],
  cancelling: ['cancelled', 'timed_out', 'failed', 'cleanup_required'],
  cancelled: [],
  timed_out: [],
  completed: [],
  failed: [],
  cleanup_required: ['cancelled', 'failed', 'completed'],
};

export const TERMINAL_JOB_STATES: ReadonlySet<JobState> = new Set([
  'rejected',
  'cancelled',
  'timed_out',
  'completed',
  'failed',
]);

export const ACTIVE_JOB_STATES: ReadonlySet<JobState> = new Set([
  'authorised',
  'queued',
  'running',
  'cancelling',
]);

export function canTransitionJob(from: JobState, to: JobState): boolean {
  return ALLOWED_JOB_TRANSITIONS[from].includes(to);
}

export function assertValidJobTransition(from: JobState, to: JobState): void {
  if (!canTransitionJob(from, to)) {
    throw new IllegalJobTransitionError(from, to);
  }
}

export function isTerminalJobState(state: JobState): boolean {
  return TERMINAL_JOB_STATES.has(state);
}
