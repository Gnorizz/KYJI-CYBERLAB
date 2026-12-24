import type {
  LabIdentity,
  OperationCategory,
  ResourcePolicy,
  TargetIdentity,
} from '@shared/contracts/execution';

export interface ProviderReadiness {
  readonly providerId: string;
  readonly available: boolean;
  readonly isolationVerified: boolean;
  readonly enforcesResourceLimits: boolean;
  readonly label: string;
  readonly reason?: string;
}

export interface AdapterExecutionContext {
  readonly jobId: string;
  readonly lab: LabIdentity;
  readonly target: TargetIdentity;
  readonly operation: OperationCategory;
  readonly parameters: Record<string, unknown>;
  readonly resourcePolicy: ResourcePolicy;
  readonly signal: AbortSignal;
  readonly onOutput: (chunk: string) => void;
}

export interface AdapterExecutionResult {
  readonly success: boolean;
  readonly executionTruth: 'real' | 'simulated' | 'not-executed';
  readonly exitCode: number | null;
  readonly failureReason?: string;
  readonly cleanupRequired?: boolean;
  readonly cleanupDetail?: string;
}

export interface AdapterCleanupResult {
  readonly verified: boolean;
  readonly detail: string;
}

/**
 * Narrow execution-adapter interface to be implemented by Phase 3+ lab providers
 * (e.g., Docker). The ExecutionBroker is the sole caller allowed to invoke adapters.
 */
export interface ExecutionAdapter {
  readonly providerId: string;
  readonly label: string;
  checkReadiness(lab: LabIdentity, target: TargetIdentity): Promise<ProviderReadiness>;
  execute(context: AdapterExecutionContext): Promise<AdapterExecutionResult>;
  cleanup(jobId: string): Promise<AdapterCleanupResult>;
}

/**
 * Default production adapter for Phase 2.
 * Fails closed: no real lab provider exists yet, and NO host execution fallback is allowed.
 */
export class UnavailableExecutionAdapter implements ExecutionAdapter {
  readonly providerId = 'none-configured';
  readonly label = 'No execution provider configured (scheduled for Phase 3)';

  async checkReadiness(): Promise<ProviderReadiness> {
    return {
      providerId: this.providerId,
      available: false,
      isolationVerified: false,
      enforcesResourceLimits: false,
      label: this.label,
      reason: 'No isolated laboratory provider is configured in Phase 2. Host execution fallback is prohibited.',
    };
  }

  async execute(): Promise<AdapterExecutionResult> {
    return {
      success: false,
      executionTruth: 'not-executed',
      exitCode: null,
      failureReason: 'Execution rejected: no isolated laboratory provider is available.',
    };
  }

  async cleanup(): Promise<AdapterCleanupResult> {
    return {
      verified: true,
      detail: 'No external provider resources were owned by Phase 2.',
    };
  }
}
