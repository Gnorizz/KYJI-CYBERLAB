import type {
  AdapterCleanupResult,
  AdapterExecutionContext,
  AdapterExecutionResult,
  ExecutionAdapter,
  ProviderReadiness,
} from '@electron/execution/adapter';

export interface MockAdapterBehavior {
  available?: boolean;
  isolationVerified?: boolean;
  enforcesResourceLimits?: boolean;
  readinessReason?: string;
  executeFn?: (ctx: AdapterExecutionContext) => Promise<AdapterExecutionResult>;
  cleanupFn?: (jobId: string) => Promise<AdapterCleanupResult>;
}

/**
 * Deterministic test-only ExecutionAdapter used solely in automated tests.
 * Never imported by production code.
 */
export class MockTestExecutionAdapter implements ExecutionAdapter {
  readonly providerId = 'test-mock-provider';
  readonly label = 'Deterministic Test Adapter (test-only)';

  executeCallCount = 0;
  cleanupCallCount = 0;
  readonly executedJobIds: string[] = [];
  behavior: MockAdapterBehavior;

  constructor(behavior: MockAdapterBehavior = {}) {
    this.behavior = behavior;
  }

  async checkReadiness(): Promise<ProviderReadiness> {
    return {
      providerId: this.providerId,
      available: this.behavior.available ?? true,
      isolationVerified: this.behavior.isolationVerified ?? true,
      enforcesResourceLimits: this.behavior.enforcesResourceLimits ?? false,
      label: this.label,
      reason: this.behavior.readinessReason,
    };
  }

  async execute(context: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    this.executeCallCount += 1;
    this.executedJobIds.push(context.jobId);
    if (this.behavior.executeFn) {
      return this.behavior.executeFn(context);
    }
    context.onOutput('mock-output-chunk');
    return {
      success: true,
      executionTruth: 'simulated',
      exitCode: 0,
    };
  }

  async cleanup(jobId: string): Promise<AdapterCleanupResult> {
    this.cleanupCallCount += 1;
    if (this.behavior.cleanupFn) {
      return this.behavior.cleanupFn(jobId);
    }
    return {
      verified: true,
      detail: `Mock cleanup verified for job "${jobId}".`,
    };
  }
}
