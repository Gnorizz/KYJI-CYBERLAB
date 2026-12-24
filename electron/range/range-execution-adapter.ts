import type { LabIdentity, TargetIdentity } from '@shared/contracts/execution';
import type {
  AdapterCleanupResult,
  AdapterExecutionContext,
  AdapterExecutionResult,
  ExecutionAdapter,
  ProviderReadiness,
} from '../execution/adapter';
import type { LabProvider } from './provider';

export type LifecycleDispatchFn = (
  ctx: AdapterExecutionContext,
) => Promise<AdapterExecutionResult>;

export type LifecycleCleanupFn = (jobId: string) => Promise<AdapterCleanupResult>;

/**
 * ExecutionAdapter bridging Phase 2's ExecutionBroker to Phase 3's LabProvider.
 *
 * Security invariants:
 * - Serves `operation === 'lab-lifecycle'` ONLY.
 * - Fails closed (`available: false`, `not-executed`) for every other operation category
 *   (scanning, enumeration, web assessment, terminal commands, etc. belong to Phase 5+).
 * - Never falls back to arbitrary host execution.
 */
export class RangeLifecycleExecutionAdapter implements ExecutionAdapter {
  readonly providerId: string;
  readonly label: string;

  private readonly labProvider: LabProvider;
  private lifecycleDispatcher: LifecycleDispatchFn | null = null;
  private lifecycleCleanup: LifecycleCleanupFn | null = null;

  constructor(labProvider: LabProvider) {
    this.labProvider = labProvider;
    this.providerId = labProvider.providerId;
    this.label = `${labProvider.displayName} (lifecycle only; tool execution deferred to Phase 5)`;
  }

  /**
   * Bound once by RangeManagerService during main-process composition.
   */
  bindLifecycleHandler(dispatch: LifecycleDispatchFn, cleanup: LifecycleCleanupFn): void {
    this.lifecycleDispatcher = dispatch;
    this.lifecycleCleanup = cleanup;
  }

  async checkReadiness(lab: LabIdentity, _target: TargetIdentity): Promise<ProviderReadiness> {
    if (lab.providerId !== this.labProvider.providerId) {
      return {
        providerId: this.providerId,
        available: false,
        isolationVerified: false,
        enforcesResourceLimits: false,
        label: this.label,
        reason: `Lab provider "${lab.providerId}" does not match configured adapter "${this.providerId}".`,
      };
    }

    const status = await this.labProvider.inspectStatus();
    if (status.availability !== 'available' || !status.daemonRunning) {
      return {
        providerId: this.providerId,
        available: false,
        isolationVerified: false,
        enforcesResourceLimits: false,
        label: this.label,
        reason: status.message,
      };
    }

    const caps = status.capabilities;
    const isolationVerified =
      caps.internalIsolatedNetworks === 'enforced' &&
      caps.capDropAll === 'enforced' &&
      caps.noNewPrivileges === 'enforced';
    const enforcesResourceLimits =
      caps.cpuLimits === 'enforced' &&
      caps.memoryLimits === 'enforced' &&
      caps.pidLimits === 'enforced';

    return {
      providerId: this.providerId,
      available: true,
      isolationVerified,
      enforcesResourceLimits,
      label: this.label,
      reason: isolationVerified
        ? enforcesResourceLimits
          ? undefined
          : 'Provider cannot enforce CPU, memory, and PID resource limits.'
        : 'Provider failed required isolation capability verification.',
    };
  }

  async execute(context: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    if (context.operation !== 'lab-lifecycle') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Operation "${context.operation}" is not enabled in Phase 3 (deferred to Phase 5+). Host execution fallback is prohibited.`,
      };
    }

    if (!this.lifecycleDispatcher) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Range lifecycle dispatcher is not initialized.',
      };
    }

    return this.lifecycleDispatcher(context);
  }

  async cleanup(jobId: string): Promise<AdapterCleanupResult> {
    if (this.lifecycleCleanup) {
      return this.lifecycleCleanup(jobId);
    }
    return {
      verified: true,
      detail: 'No transient lifecycle resources held outside tracked lab records.',
    };
  }
}
