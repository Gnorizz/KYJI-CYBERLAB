import type { ToolCapabilityReport, ToolId } from '@shared/contracts/operations';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import {
  verifyContainerIsolatedAttachment,
  verifyOwnershipLabels,
} from '../range/policy';
import type { LabProvider } from '../range/provider';
import type { DatabaseService } from '../services/database.service';
import type { ToolRegistry } from './tool-registry';

export interface CapabilityCheckDependencies {
  readonly registry: ToolRegistry;
  readonly provider: LabProvider;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly database: DatabaseService;
}

function extractMissingBinaryFromError(errorMessage: string | null): string | null {
  if (!errorMessage) return null;
  const match = errorMessage.match(/Required in-container tool "([^"]+)" is missing/i);
  return match?.[1] ?? null;
}

/**
 * Honestly evaluates operational tool readiness without executing unbrokered probes.
 *
 * Security invariants (Phase 5.1):
 * - Executes ZERO in-container commands (`runScopedOperation` is never called here).
 * - Verifies provider capabilities, lab running state, live network internal isolation
 *   and ownership, live container ownership and single-network attachment, and active
 *   `ScopePolicyService` authorization.
 * - Never claims `available` from a generic `sh` probe; reports `unknown` until a
 *   broker-gated execution observes the per-tool runtime binary (`ping`, `nc`, `curl`,
 *   `dig` / `nslookup`) or reports `dependency-missing` if a prior run at the current
 *   topology/target revision observed a missing binary.
 */
export class ToolCapabilityService {
  private readonly registry: ToolRegistry;
  private readonly provider: LabProvider;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly database: DatabaseService;

  constructor(deps: CapabilityCheckDependencies) {
    this.registry = deps.registry;
    this.provider = deps.provider;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.database = deps.database;
  }

  async checkAll(input?: { labId?: string; targetId?: string }): Promise<ToolCapabilityReport[]> {
    const tools = this.registry.listPublicDefinitions();
    const reports: ToolCapabilityReport[] = [];
    for (const tool of tools) {
      reports.push(await this.checkTool(tool.id, input));
    }
    return reports;
  }

  async checkTool(
    toolId: ToolId,
    input?: { labId?: string; targetId?: string },
  ): Promise<ToolCapabilityReport> {
    const checkedAt = new Date().toISOString();
    const labId = input?.labId ?? null;
    const targetId = input?.targetId ?? null;
    const tool = this.registry.getTool(toolId);

    if (!tool) {
      return {
        toolId,
        availability: 'unavailable',
        reason: `Tool "${toolId}" is not registered.`,
        missingDependency: null,
        manualGuidance: null,
        checkedAt,
        labId,
        targetId,
      };
    }

    // 1. Provider support & reachability
    if (typeof this.provider.runScopedOperation !== 'function') {
      return {
        toolId,
        availability: 'provider-unsupported',
        reason: `Provider "${this.provider.displayName}" does not support scoped container operations.`,
        missingDependency: 'runScopedOperation',
        manualGuidance: 'Select a provider that supports isolated in-container operations.',
        checkedAt,
        labId,
        targetId,
      };
    }

    const providerStatus = await this.provider.inspectStatus().catch(() => null);
    if (!providerStatus || providerStatus.availability !== 'available') {
      return {
        toolId,
        availability: 'unavailable',
        reason: providerStatus?.message ?? 'Lab provider is unavailable or cannot be verified.',
        missingDependency: providerStatus?.availability === 'unavailable' ? 'docker' : null,
        manualGuidance:
          providerStatus?.guidance ??
          'Install and start Docker Desktop/Engine manually if you want live lab operations. KYJI never installs dependencies automatically.',
        checkedAt,
        labId,
        targetId,
      };
    }

    if (providerStatus.capabilities.internalIsolatedNetworks !== 'enforced') {
      return {
        toolId,
        availability: 'isolation-unverified',
        reason: 'Provider cannot confirm internal isolated network enforcement.',
        missingDependency: null,
        manualGuidance: 'Ensure the lab provider supports internal isolated networks before running tools.',
        checkedAt,
        labId,
        targetId,
      };
    }

    // 2. If no lab selected yet, provider itself is ready.
    if (!labId) {
      return {
        toolId,
        availability: 'lab-stopped',
        reason: 'Provider is ready. Select a running, owned lab and target to check tool readiness.',
        missingDependency: null,
        manualGuidance: 'Create, provision, and start a lab in Lab Manager first.',
        checkedAt,
        labId: null,
        targetId: null,
      };
    }

    const lab = this.identity.getLab(labId);
    if (!lab) {
      return {
        toolId,
        availability: 'unavailable',
        reason: `Lab "${labId}" does not exist.`,
        missingDependency: null,
        manualGuidance: 'Select an existing managed lab.',
        checkedAt,
        labId,
        targetId,
      };
    }

    if (lab.lifecycleState !== 'running') {
      return {
        toolId,
        availability: 'lab-stopped',
        reason: `Lab "${lab.name}" is in state "${lab.lifecycleState}". Tools require a running isolated lab.`,
        missingDependency: null,
        manualGuidance: 'Start this lab in Lab Manager before executing operational tools.',
        checkedAt,
        labId,
        targetId,
      };
    }

    // 3. Verify internal network isolation from DB AND live provider network inspection.
    const db = this.database.getConnection();
    const netRow = db
      .prepare('SELECT provider_network_id, name, isolation_mode, enforcement_status, state FROM lab_networks WHERE lab_id = ?')
      .get(labId) as
      | {
          provider_network_id: string | null;
          name: string;
          isolation_mode: string;
          enforcement_status: string;
          state: string;
        }
      | undefined;

    if (!netRow || netRow.isolation_mode !== 'isolated-internal' || netRow.state !== 'active') {
      return {
        toolId,
        availability: 'isolation-unverified',
        reason: 'Lab internal isolated network is missing or inactive.',
        missingDependency: null,
        manualGuidance: 'Run Reconcile in Lab Manager to verify network isolation.',
        checkedAt,
        labId,
        targetId,
      };
    }

    const liveNetwork = await this.provider
      .inspectNetwork(netRow.provider_network_id ?? netRow.name)
      .catch(() => null);
    if (
      !liveNetwork ||
      !liveNetwork.internal ||
      !verifyOwnershipLabels(liveNetwork.labels, { labId: lab.id, resourceType: 'network' })
    ) {
      return {
        toolId,
        availability: 'isolation-unverified',
        reason: 'Live provider inspection could not verify an owned internal isolated lab network.',
        missingDependency: null,
        manualGuidance: 'Run Reconcile in Lab Manager to verify live network isolation.',
        checkedAt,
        labId,
        targetId,
      };
    }

    if (!targetId) {
      return {
        toolId,
        availability: 'target-stopped',
        reason: 'Select a target inside the running lab to verify scope and container readiness.',
        missingDependency: null,
        manualGuidance: 'Select a running lab target.',
        checkedAt,
        labId,
        targetId: null,
      };
    }

    const target = this.identity.getTarget(targetId);
    if (!target || target.labId !== labId) {
      return {
        toolId,
        availability: 'policy-blocked',
        reason: 'Selected target does not belong to the selected lab.',
        missingDependency: null,
        manualGuidance: 'Select a target registered under the chosen lab.',
        checkedAt,
        labId,
        targetId,
      };
    }

    if (!target.providerRef || target.lifecycleState !== 'ready') {
      return {
        toolId,
        availability: 'target-stopped',
        reason: `Target "${target.name}" is not ready for operations (state: ${target.lifecycleState}).`,
        missingDependency: null,
        manualGuidance: 'Ensure the target container is provisioned and running.',
        checkedAt,
        labId,
        targetId,
      };
    }

    // 4. Verify live container state, ownership labels, and strict single isolated network attachment.
    const inspected = await this.provider.inspectTarget(target.providerRef).catch(() => null);
    if (!inspected || inspected.state !== 'running') {
      return {
        toolId,
        availability: 'target-stopped',
        reason: `Container for "${target.name}" is not running (reported: ${inspected?.state ?? 'missing'}).`,
        missingDependency: null,
        manualGuidance: 'Start or reconcile the lab container in Lab Manager.',
        checkedAt,
        labId,
        targetId,
      };
    }

    if (
      !verifyOwnershipLabels(inspected.labels, {
        labId: lab.id,
        targetId: target.id,
        resourceType: 'container',
      })
    ) {
      return {
        toolId,
        availability: 'isolation-unverified',
        reason: `Container "${target.name}" failed KYJI ownership label verification.`,
        missingDependency: null,
        manualGuidance: 'Run Reconcile in Lab Manager before running tools.',
        checkedAt,
        labId,
        targetId,
      };
    }

    const attachmentCheck = verifyContainerIsolatedAttachment(inspected, liveNetwork, lab.id);
    if (!attachmentCheck.ok) {
      return {
        toolId,
        availability: 'isolation-unverified',
        reason: attachmentCheck.reason,
        missingDependency: null,
        manualGuidance: 'Verify the target container is attached exclusively to its isolated lab network.',
        checkedAt,
        labId,
        targetId,
      };
    }

    // 5. Evaluate full active ScopePolicyService rules for this target and operation category.
    const policyDecision = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: tool.operationCategory,
      expectedTopologyRevision: lab.topologyRevision,
      expectedTargetIdentityRevision: target.identityRevision,
    });
    if (!policyDecision.allowed) {
      return {
        toolId,
        availability: 'policy-blocked',
        reason: policyDecision.explanation,
        missingDependency: null,
        manualGuidance: 'Verify the lab scope policy is active, unexpired, and allows this target/operation.',
        checkedAt,
        labId,
        targetId,
      };
    }

    // 6. Report observed binary availability from prior brokered runs at this exact revision,
    //    or report 'unknown' honestly without running any unbrokered container command.
    const reqList =
      tool.binaryRequirementMode === 'any'
        ? tool.requiredRuntimeTools.join(' or ')
        : tool.requiredRuntimeTools.join(', ');

    const latestRun = db
      .prepare(`
        SELECT status, error_message
          FROM operational_runs
         WHERE lab_id = ?
           AND target_id = ?
           AND tool_id = ?
           AND topology_revision = ?
           AND target_identity_revision = ?
         ORDER BY created_at DESC
         LIMIT 1
      `)
      .get(
        lab.id,
        target.id,
        tool.id,
        lab.topologyRevision,
        target.identityRevision,
      ) as { status: string; error_message: string | null } | undefined;

    if (latestRun?.status === 'unavailable') {
      const missingBin = extractMissingBinaryFromError(latestRun.error_message) ?? reqList;
      return {
        toolId,
        availability: 'dependency-missing',
        reason: `Prior brokered run reported missing in-container runtime binary (${missingBin}).`,
        missingDependency: missingBin,
        manualGuidance: `Use a lab container image that includes ${reqList}. KYJI never installs container packages automatically.`,
        checkedAt,
        labId,
        targetId,
      };
    }

    if (latestRun && (latestRun.status === 'completed' || latestRun.status === 'inconclusive')) {
      return {
        toolId,
        availability: 'available',
        reason: `Tool "${tool.displayName}" (${reqList}) was verified by a prior broker-gated run against "${target.name}".`,
        missingDependency: null,
        manualGuidance: null,
        checkedAt,
        labId,
        targetId,
      };
    }

    return {
      toolId,
      availability: 'unknown',
      reason: `Control plane, isolation, and scope are verified. Runtime binary availability (${reqList}) inside "${target.name}" is unverified until a broker-gated run executes.`,
      missingDependency: null,
      manualGuidance: `Requires "${reqList}" inside the target container. Submit a broker-gated run when ready; if missing, KYJI will report dependency-missing without installing packages.`,
      checkedAt,
      labId,
      targetId,
    };
  }
}
