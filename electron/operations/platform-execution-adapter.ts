import type { LabIdentity, OperationCategory, TargetIdentity } from '@shared/contracts/execution';
import type {
  AdapterCleanupResult,
  AdapterExecutionContext,
  AdapterExecutionResult,
  ExecutionAdapter,
  ProviderReadiness,
} from '../execution/adapter';
import type { RangeLifecycleExecutionAdapter } from '../range/range-execution-adapter';

export type OperationalDispatchFn = (
  ctx: AdapterExecutionContext,
) => Promise<AdapterExecutionResult>;

export type OperationalCleanupFn = (jobId: string) => Promise<AdapterCleanupResult>;

const OPERATIONAL_CATEGORIES = new Set<OperationCategory>([
  'network-discovery',
  'enumeration',
  'web-assessment',
  'inspect',
  'health-check',
  'defensive-query',
]);

/**
 * Composite ExecutionAdapter unifying Phase 3 lab lifecycle, Phase 5 bounded
 * operational tools, Phase 5.1 broker-gated diagnostic sessions, and Phase 6
 * bounded defensive telemetry collection & response workflows behind Phase 2's
 * single ExecutionBroker boundary.
 *
 * Security invariants:
 * - `lab-lifecycle` delegates to `RangeLifecycleExecutionAdapter`.
 * - Broker-gated diagnostic session actions (`sessionAction: 'open-session' | 'command'`
 *   under `operation === 'inspect'`) delegate strictly to `LabSessionService`.
 * - Broker-gated defensive actions (`defensiveAction: 'collect-telemetry' | 'response-action'`)
 *   delegate strictly to `DefensiveCollectionService` / `DefensiveResponseService`.
 * - All other allowed Phase 5 operational categories dispatch to `OperationsManagerService`.
 * - Deferred categories (`evidence-read`) fail closed (`not-executed`).
 * - ZERO host execution fallback.
 */
export class PlatformExecutionAdapter implements ExecutionAdapter {
  readonly providerId: string;
  readonly label: string;

  private readonly lifecycleAdapter: RangeLifecycleExecutionAdapter;
  private opsDispatcher: OperationalDispatchFn | null = null;
  private opsCleanup: OperationalCleanupFn | null = null;
  private sessionDispatcher: OperationalDispatchFn | null = null;
  private sessionCleanup: OperationalCleanupFn | null = null;
  private defensiveCollectionDispatcher: OperationalDispatchFn | null = null;
  private defensiveCollectionCleanup: OperationalCleanupFn | null = null;
  private defensiveResponseDispatcher: OperationalDispatchFn | null = null;
  private defensiveResponseCleanup: OperationalCleanupFn | null = null;
  private envDispatcher: OperationalDispatchFn | null = null;
  private envCleanup: OperationalCleanupFn | null = null;
  private forensicDispatcher: OperationalDispatchFn | null = null;
  private forensicCleanup: OperationalCleanupFn | null = null;

  constructor(lifecycleAdapter: RangeLifecycleExecutionAdapter) {
    this.lifecycleAdapter = lifecycleAdapter;
    this.providerId = lifecycleAdapter.providerId;
    this.label = `${lifecycleAdapter.providerId} (lifecycle + Phase 5/6/7/8 bounded operations)`;
  }

  bindOperationalHandler(dispatch: OperationalDispatchFn, cleanup: OperationalCleanupFn): void {
    this.opsDispatcher = dispatch;
    this.opsCleanup = cleanup;
  }

  bindSessionHandler(dispatch: OperationalDispatchFn, cleanup: OperationalCleanupFn): void {
    this.sessionDispatcher = dispatch;
    this.sessionCleanup = cleanup;
  }

  bindDefensiveCollectionHandler(
    dispatch: OperationalDispatchFn,
    cleanup: OperationalCleanupFn,
  ): void {
    this.defensiveCollectionDispatcher = dispatch;
    this.defensiveCollectionCleanup = cleanup;
  }

  bindDefensiveResponseHandler(
    dispatch: OperationalDispatchFn,
    cleanup: OperationalCleanupFn,
  ): void {
    this.defensiveResponseDispatcher = dispatch;
    this.defensiveResponseCleanup = cleanup;
  }

  bindEnvironmentHandler(dispatch: OperationalDispatchFn, cleanup: OperationalCleanupFn): void {
    this.envDispatcher = dispatch;
    this.envCleanup = cleanup;
  }

  bindForensicAcquisitionHandler(
    dispatch: OperationalDispatchFn,
    cleanup: OperationalCleanupFn,
  ): void {
    this.forensicDispatcher = dispatch;
    this.forensicCleanup = cleanup;
  }

  async checkReadiness(lab: LabIdentity, target: TargetIdentity): Promise<ProviderReadiness> {
    return this.lifecycleAdapter.checkReadiness(lab, target);
  }

  async execute(context: AdapterExecutionContext): Promise<AdapterExecutionResult> {
    if (context.operation === 'lab-lifecycle') {
      if (context.parameters['environmentAction'] !== undefined) {
        if (!this.envDispatcher) {
          return {
            success: false,
            executionTruth: 'not-executed',
            exitCode: null,
            failureReason: 'Environment lifecycle dispatcher is not initialized.',
          };
        }
        return this.envDispatcher(context);
      }
      return this.lifecycleAdapter.execute(context);
    }

    if (context.operation === 'evidence-read') {
      if (context.parameters['forensicAction'] !== 'acquire-evidence' || !this.forensicDispatcher) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: 'Forensic acquisition handler is not configured for this request.',
        };
      }
      return this.forensicDispatcher(context);
    }

    if (!OPERATIONAL_CATEGORIES.has(context.operation)) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: `Operation category "${context.operation}" is not enabled. Host execution fallback is prohibited.`,
      };
    }

    const defensiveAction = context.parameters['defensiveAction'];
    if (defensiveAction !== undefined) {
      if (defensiveAction === 'collect-telemetry') {
        if (context.operation !== 'defensive-query') {
          return {
            success: false,
            executionTruth: 'not-executed',
            exitCode: null,
            failureReason: 'Defensive telemetry collection requires "defensive-query" operation.',
          };
        }
        if (!this.defensiveCollectionDispatcher) {
          return {
            success: false,
            executionTruth: 'not-executed',
            exitCode: null,
            failureReason: 'Defensive collection dispatcher is not initialized.',
          };
        }
        return this.defensiveCollectionDispatcher(context);
      }

      if (defensiveAction === 'response-action') {
        if (context.operation !== 'defensive-query' && context.operation !== 'inspect') {
          return {
            success: false,
            executionTruth: 'not-executed',
            exitCode: null,
            failureReason: 'Invalid operation category for defensive response workflow.',
          };
        }
        if (!this.defensiveResponseDispatcher) {
          return {
            success: false,
            executionTruth: 'not-executed',
            exitCode: null,
            failureReason: 'Defensive response dispatcher is not initialized.',
          };
        }
        return this.defensiveResponseDispatcher(context);
      }

      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Invalid or unauthorised defensive action descriptor.',
      };
    }

    if (context.operation === 'defensive-query') {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Defensive query requires explicit defensiveAction descriptor.',
      };
    }

    const sessionAction = context.parameters['sessionAction'];
    if (sessionAction !== undefined) {
      if (
        context.operation !== 'inspect' ||
        (sessionAction !== 'open-session' && sessionAction !== 'command')
      ) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: 'Invalid or unauthorised diagnostic session action descriptor.',
        };
      }
      if (!this.sessionDispatcher) {
        return {
          success: false,
          executionTruth: 'not-executed',
          exitCode: null,
          failureReason: 'Diagnostic session dispatcher is not initialized.',
        };
      }
      return this.sessionDispatcher(context);
    }

    if (!this.opsDispatcher) {
      return {
        success: false,
        executionTruth: 'not-executed',
        exitCode: null,
        failureReason: 'Operational tool dispatcher is not initialized.',
      };
    }

    return this.opsDispatcher(context);
  }

  async cleanup(jobId: string): Promise<AdapterCleanupResult> {
    const lifecycleResult = await this.lifecycleAdapter.cleanup(jobId);
    if (!lifecycleResult.verified) return lifecycleResult;
    if (this.opsCleanup) {
      const opsResult = await this.opsCleanup(jobId);
      if (!opsResult.verified) return opsResult;
    }
    if (this.sessionCleanup) {
      const sessResult = await this.sessionCleanup(jobId);
      if (!sessResult.verified) return sessResult;
    }
    if (this.defensiveCollectionCleanup) {
      const colResult = await this.defensiveCollectionCleanup(jobId);
      if (!colResult.verified) return colResult;
    }
    if (this.defensiveResponseCleanup) {
      const respResult = await this.defensiveResponseCleanup(jobId);
      if (!respResult.verified) return respResult;
    }
    if (this.forensicCleanup) {
      const forensicResult = await this.forensicCleanup(jobId);
      if (!forensicResult.verified) return forensicResult;
    }
    if (this.envCleanup) {
      return this.envCleanup(jobId);
    }
    return lifecycleResult;
  }
}
