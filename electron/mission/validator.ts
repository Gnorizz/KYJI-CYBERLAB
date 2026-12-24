import { createHash } from 'node:crypto';
import type {
  ChallengeSubmissionPayload,
  EvidenceTrustClass,
  MissionObjectiveDef,
  ValidationCondition,
  ValidationVerdict,
} from '@shared/contracts/mission';
import type { ManagedLabDetail } from '@shared/contracts/range';

export interface ValidationEvaluationResult {
  readonly verdict: ValidationVerdict;
  readonly validatorType: string;
  readonly validatorVersion: string;
  readonly trustLevel: EvidenceTrustClass;
  readonly reason: string;
  readonly inputDigest: string;
}

const TRUST_RANK: Readonly<Record<EvidenceTrustClass, number>> = {
  'user-submission': 1,
  'controlled-fixture': 2,
  'validation-record': 2,
  'tool-observation': 3,
  'defensive-observation': 3,
  'trusted-lab-metadata': 3,
  'provider-fact': 4,
};

export interface OperationEvidenceSnapshot {
  readonly runId: string;
  readonly toolId: string;
  readonly status: string;
  readonly evidenceCount: number;
  readonly discoveredHostsCount: number;
  readonly observedServicesCount: number;
}

export interface DefensiveStateSnapshot {
  readonly eventsCount: number;
  readonly alerts: readonly { ruleId: string; status: string }[];
  readonly investigations: readonly { id: string; status: string; findingCount: number }[];
  readonly completedResponseActions: readonly string[];
}

export interface ForensicCaseSnapshot {
  readonly caseCount: number;
  readonly totalEvidenceCount: number;
  readonly verifiedIntegrityCount: number;
  readonly iocMatchCount: number;
  readonly findingCount: number;
  readonly reportCount: number;
}

export interface EnvironmentTopologySnapshot {
  readonly environmentCount: number;
  readonly verifiedTopologyCount: number;
  readonly activeNetworkCount: number;
  readonly runningTargetCount: number;
}

function computeInputDigest(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex');
}

function evaluateCondition(
  condition: ValidationCondition,
  submission: ChallengeSubmissionPayload,
  labDetail: ManagedLabDetail | null,
  opSnapshots: readonly OperationEvidenceSnapshot[],
  defensiveSnapshot: DefensiveStateSnapshot | null,
  forensicSnapshot: ForensicCaseSnapshot | null,
  environmentSnapshot: EnvironmentTopologySnapshot | null,
): { verdict: ValidationVerdict; reason: string } {
  switch (condition.kind) {
    case 'exact-choice': {
      const selected =
        'selectedOptionId' in submission ? submission.selectedOptionId : undefined;
      if (!selected) {
        return { verdict: 'invalid-evidence', reason: 'Missing selected option for single-choice challenge.' };
      }
      if (selected === condition.expectedOptionId) {
        return { verdict: 'verified', reason: 'Submitted option matches expected solution.' };
      }
      return { verdict: 'rejected', reason: 'Submitted option does not match expected solution.' };
    }

    case 'multi-choice-set': {
      const selected =
        'selectedOptionIds' in submission ? submission.selectedOptionIds : undefined;
      if (!selected || selected.length === 0) {
        return { verdict: 'invalid-evidence', reason: 'Select one or more options to validate.' };
      }
      const submittedSet = new Set(selected);
      const expectedSet = new Set(condition.expectedOptionIds);
      const sameSize = submittedSet.size === expectedSet.size;
      const allMatch = [...expectedSet].every((id) => submittedSet.has(id));
      if (sameSize && allMatch) {
        return { verdict: 'verified', reason: 'All required options matched accurately.' };
      }
      return {
        verdict: 'rejected',
        reason: 'Selected option set does not match the exact required findings.',
      };
    }

    case 'structured-kv': {
      const values = 'values' in submission ? submission.values : undefined;
      if (!values) {
        return { verdict: 'invalid-evidence', reason: 'Structured field values are required.' };
      }
      for (const [key, rule] of Object.entries(condition.expected)) {
        const raw = values[key];
        if (raw === undefined || raw === null || String(raw).trim() === '') {
          return { verdict: 'inconclusive', reason: `Missing required field "${key}".` };
        }
        if (rule.match === 'exact') {
          if (String(raw).trim() !== String(rule.value ?? '').trim()) {
            return { verdict: 'rejected', reason: `Field "${key}" did not match the expected value.` };
          }
        } else if (rule.match === 'case-insensitive') {
          if (String(raw).trim().toLowerCase() !== String(rule.value ?? '').trim().toLowerCase()) {
            return { verdict: 'rejected', reason: `Field "${key}" did not match the expected value.` };
          }
        } else if (rule.match === 'number-exact') {
          const num = Number(raw);
          if (!Number.isFinite(num) || num !== Number(rule.value)) {
            return { verdict: 'rejected', reason: `Numeric field "${key}" did not match expected value.` };
          }
        } else if (rule.match === 'number-range') {
          const num = Number(raw);
          const min = rule.min ?? Number.NEGATIVE_INFINITY;
          const max = rule.max ?? Number.POSITIVE_INFINITY;
          if (!Number.isFinite(num) || num < min || num > max) {
            return { verdict: 'rejected', reason: `Numeric field "${key}" is outside expected range.` };
          }
        }
      }
      return { verdict: 'verified', reason: 'All structured fields matched validation rules.' };
    }

    case 'text-token-match': {
      const answer = submission.interactionType === 'text-answer' ? submission.answer : undefined;
      if (!answer || answer.trim().length === 0) {
        return { verdict: 'invalid-evidence', reason: 'Text response is required.' };
      }
      const haystack = condition.caseSensitive ? answer : answer.toLowerCase();
      for (const token of condition.requiredTokens) {
        const needle = condition.caseSensitive ? token : token.toLowerCase();
        if (!haystack.includes(needle)) {
          return {
            verdict: 'rejected',
            reason: 'Response is missing one or more required technical concepts.',
          };
        }
      }
      return { verdict: 'verified', reason: 'Response satisfied required concept checks.' };
    }

    case 'trusted-lab-hardening-check': {
      if (!labDetail) {
        return {
          verdict: 'unavailable',
          reason: 'No managed lab is currently associated with this mission instance.',
        };
      }
      if (!labDetail.network) {
        return {
          verdict: 'rejected',
          reason: 'Lab does not define an isolated network record.',
        };
      }
      if (condition.requireInternalNetwork) {
        if (labDetail.network.isolationMode !== 'isolated-internal' || labDetail.network.allowInternet) {
          return {
            verdict: 'rejected',
            reason: 'Lab network must be internal-isolated with outbound internet disabled.',
          };
        }
      }
      if (condition.requireLoopbackPortsOnly) {
        for (const p of labDetail.network.publishedPorts) {
          if (p.hostIp !== '127.0.0.1' && p.hostIp !== '::1') {
            return {
              verdict: 'rejected',
              reason: `Published port binds to "${p.hostIp}" instead of loopback only.`,
            };
          }
        }
      }
      if (condition.requireRunningState && labDetail.lifecycleState !== 'running') {
        return {
          verdict: 'inconclusive',
          reason: `Lab is currently "${labDetail.lifecycleState}"; start and verify it first.`,
        };
      }
      if (labDetail.targets.length === 0) {
        return { verdict: 'unavailable', reason: 'Lab contains no registered targets.' };
      }
      for (const target of labDetail.targets) {
        if (condition.requireCapDropAll && !target.hardening.capDropAll) {
          return { verdict: 'rejected', reason: `Target "${target.name}" does not enforce capDropAll.` };
        }
        if (condition.requireNoNewPrivileges && !target.hardening.noNewPrivileges) {
          return {
            verdict: 'rejected',
            reason: `Target "${target.name}" does not enforce noNewPrivileges.`,
          };
        }
        if (condition.requireReadOnlyRootFs && !target.hardening.readOnlyRootFs) {
          return {
            verdict: 'rejected',
            reason: `Target "${target.name}" does not enforce a read-only root filesystem.`,
          };
        }
      }
      return {
        verdict: 'verified',
        reason: `Verified isolated network (${labDetail.network.subnetCidr}) and hardening invariants on ${labDetail.targets.length} target(s).`,
      };
    }

    case 'trusted-operation-evidence-check': {
      const requestedRunId =
        submission.interactionType === 'tool-operation-check' ? submission.runId : undefined;
      const candidates = opSnapshots.filter(
        (s) =>
          s.toolId === condition.requiredToolId &&
          (!requestedRunId || s.runId === requestedRunId),
      );
      if (candidates.length === 0) {
        return {
          verdict: 'inconclusive',
          reason: `No persisted "${condition.requiredToolId}" operational run found for this mission lab yet.`,
        };
      }
      const match = candidates.find((c) => {
        if (condition.requireCompletedStatus && c.status !== 'completed') return false;
        if (condition.requireEvidenceRecord && c.evidenceCount < 1) return false;
        if (
          condition.minDiscoveredHosts !== undefined &&
          c.discoveredHostsCount < condition.minDiscoveredHosts
        ) {
          return false;
        }
        if (
          condition.minObservedServices !== undefined &&
          c.observedServicesCount < condition.minObservedServices
        ) {
          return false;
        }
        return true;
      });
      if (!match) {
        return {
          verdict: 'rejected',
          reason: `Persisted "${condition.requiredToolId}" run(s) did not satisfy completion, evidence, or discovery count requirements.`,
        };
      }
      return {
        verdict: 'verified',
        reason: `Verified persisted "${match.toolId}" run "${match.runId}" with ${match.evidenceCount} redacted evidence record(s).`,
      };
    }

    case 'trusted-defensive-state-check': {
      if (!defensiveSnapshot) {
        return {
          verdict: 'unavailable',
          reason: 'No persisted Defensive Security telemetry state is available for validation.',
        };
      }
      if (
        condition.requireMinEvents !== undefined &&
        defensiveSnapshot.eventsCount < condition.requireMinEvents
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Requires at least ${condition.requireMinEvents} normalized security event(s) in scope (found ${defensiveSnapshot.eventsCount}).`,
        };
      }
      if (condition.requiredRuleId) {
        const matchingRuleAlerts = defensiveSnapshot.alerts.filter(
          (a) => a.ruleId === condition.requiredRuleId,
        );
        if (matchingRuleAlerts.length === 0) {
          return {
            verdict: 'inconclusive',
            reason: `No alert generated by rule "${condition.requiredRuleId}" found in scope yet.`,
          };
        }
        if (
          condition.requireAlertStatusIn &&
          !matchingRuleAlerts.some((a) => condition.requireAlertStatusIn!.includes(a.status as never))
        ) {
          return {
            verdict: 'rejected',
            reason: `Alert for rule "${condition.requiredRuleId}" must be transitioned to one of: ${condition.requireAlertStatusIn.join(', ')}.`,
          };
        }
      } else if (
        condition.requireAlertStatusIn &&
        !defensiveSnapshot.alerts.some((a) =>
          condition.requireAlertStatusIn!.includes(a.status as never),
        )
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Requires an alert in status: ${condition.requireAlertStatusIn.join(', ')}.`,
        };
      }
      if (condition.requireInvestigationExists && defensiveSnapshot.investigations.length === 0) {
        return {
          verdict: 'inconclusive',
          reason: 'Create an investigation in Defensive Security linking the incident first.',
        };
      }
      if (condition.requireMinInvestigationFindings !== undefined) {
        const hasEnoughFindings = defensiveSnapshot.investigations.some(
          (inv) => inv.findingCount >= condition.requireMinInvestigationFindings!,
        );
        if (!hasEnoughFindings) {
          return {
            verdict: 'inconclusive',
            reason: `Record at least ${condition.requireMinInvestigationFindings} analyst/observed finding(s) in the investigation.`,
          };
        }
      }
      if (
        condition.requireResponseActionCompleted &&
        !defensiveSnapshot.completedResponseActions.includes(
          condition.requireResponseActionCompleted,
        )
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Complete an approved "${condition.requireResponseActionCompleted}" response workflow action first.`,
        };
      }

      return {
        verdict: 'verified',
        reason: `Verified defensive SQLite state (${defensiveSnapshot.eventsCount} event(s), ${defensiveSnapshot.alerts.length} alert(s), ${defensiveSnapshot.investigations.length} investigation(s)).`,
      };
    }

    case 'trusted-forensic-case-check': {
      if (!forensicSnapshot || forensicSnapshot.caseCount === 0) {
        return {
          verdict: 'unavailable',
          reason: 'No persisted forensic case state is available in Digital Forensics yet.',
        };
      }
      if (
        condition.requireMinEvidence !== undefined &&
        forensicSnapshot.totalEvidenceCount < condition.requireMinEvidence
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Requires at least ${condition.requireMinEvidence} preserved forensic evidence record(s) (found ${forensicSnapshot.totalEvidenceCount}).`,
        };
      }
      if (condition.requireVerifiedIntegrity && forensicSnapshot.verifiedIntegrityCount < 1) {
        return {
          verdict: 'inconclusive',
          reason: 'Verify evidence SHA-256 integrity inside the forensic case first.',
        };
      }
      if (
        condition.requireMinIocMatches !== undefined &&
        forensicSnapshot.iocMatchCount < condition.requireMinIocMatches
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Requires at least ${condition.requireMinIocMatches} persisted IOC match(es) in the case (found ${forensicSnapshot.iocMatchCount}).`,
        };
      }
      if (
        condition.requireMinFindings !== undefined &&
        forensicSnapshot.findingCount < condition.requireMinFindings
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Record at least ${condition.requireMinFindings} forensic finding(s) in the case (found ${forensicSnapshot.findingCount}).`,
        };
      }
      if (condition.requireGeneratedReport && forensicSnapshot.reportCount < 1) {
        return {
          verdict: 'inconclusive',
          reason: 'Generate an immutable forensic report snapshot for the case first.',
        };
      }
      return {
        verdict: 'verified',
        reason: `Verified forensic case SQLite state (${forensicSnapshot.totalEvidenceCount} evidence, ${forensicSnapshot.iocMatchCount} IOC matches, ${forensicSnapshot.findingCount} findings, ${forensicSnapshot.reportCount} report(s)).`,
      };
    }

    case 'trusted-environment-topology-check': {
      if (!environmentSnapshot || environmentSnapshot.environmentCount === 0) {
        return {
          verdict: 'unavailable',
          reason: 'No persisted Phase 7 multi-host environment is associated or available yet.',
        };
      }
      if (
        condition.requireMinNetworks !== undefined &&
        environmentSnapshot.activeNetworkCount < condition.requireMinNetworks
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Requires at least ${condition.requireMinNetworks} active isolated network segment(s) (found ${environmentSnapshot.activeNetworkCount}).`,
        };
      }
      if (
        condition.requireMinRunningTargets !== undefined &&
        environmentSnapshot.runningTargetCount < condition.requireMinRunningTargets
      ) {
        return {
          verdict: 'inconclusive',
          reason: `Requires at least ${condition.requireMinRunningTargets} running target container(s) (found ${environmentSnapshot.runningTargetCount}).`,
        };
      }
      if (condition.requireVerifiedTopology && environmentSnapshot.verifiedTopologyCount < 1) {
        return {
          verdict: 'inconclusive',
          reason: 'Verify multi-host environment topology status via Environments workspace first.',
        };
      }
      return {
        verdict: 'verified',
        reason: `Verified multi-host environment SQLite state (${environmentSnapshot.activeNetworkCount} active segment(s), ${environmentSnapshot.runningTargetCount} running target(s)).`,
      };
    }
  }
}

/**
 * Deterministic main-process objective validator.
 * Never trusts renderer completion claims or AI outputs.
 */
export function evaluateObjectiveSubmission(input: {
  objective: MissionObjectiveDef;
  submission: ChallengeSubmissionPayload;
  sourceTrustClass: EvidenceTrustClass;
  labDetail: ManagedLabDetail | null;
  operationEvidence?: readonly OperationEvidenceSnapshot[];
  defensiveState?: DefensiveStateSnapshot | null;
  forensicState?: ForensicCaseSnapshot | null;
  environmentState?: EnvironmentTopologySnapshot | null;
}): ValidationEvaluationResult {
  const { objective, submission, sourceTrustClass, labDetail } = input;
  const opSnapshots = input.operationEvidence ?? [];
  const defensiveSnapshot = input.defensiveState ?? null;
  const forensicSnapshot = input.forensicState ?? null;
  const environmentSnapshot = input.environmentState ?? null;
  const rule = objective.validation;

  const inputDigest = computeInputDigest({
    objectiveId: objective.id,
    validatorVersion: rule.validatorVersion,
    submission,
    labState: labDetail
      ? {
          id: labDetail.id,
          lifecycleState: labDetail.lifecycleState,
          verificationStatus: labDetail.verificationStatus,
          subnet: labDetail.network?.subnetCidr ?? null,
        }
      : null,
  });

  // Ensure interaction type matches mission definition schema strictly.
  if (submission.interactionType !== objective.interaction.interactionType) {
    return {
      verdict: 'invalid-evidence',
      validatorType: rule.validatorType,
      validatorVersion: rule.validatorVersion,
      trustLevel: rule.trustLevel,
      reason: `Submission type "${submission.interactionType}" does not match expected "${objective.interaction.interactionType}".`,
      inputDigest,
    };
  }

  // Trust-level check: user-supplied data cannot satisfy a validator that requires trusted lab metadata.
  if (TRUST_RANK[sourceTrustClass] < TRUST_RANK[rule.trustLevel]) {
    return {
      verdict: 'invalid-evidence',
      validatorType: rule.validatorType,
      validatorVersion: rule.validatorVersion,
      trustLevel: rule.trustLevel,
      reason: `Evidence trust level "${sourceTrustClass}" does not meet required "${rule.trustLevel}".`,
      inputDigest,
    };
  }

  const reasons: string[] = [];
  for (const cond of rule.conditions) {
    const res = evaluateCondition(
      cond,
      submission,
      labDetail,
      opSnapshots,
      defensiveSnapshot,
      forensicSnapshot,
      environmentSnapshot,
    );
    if (res.verdict !== 'verified') {
      return {
        verdict: res.verdict,
        validatorType: rule.validatorType,
        validatorVersion: rule.validatorVersion,
        trustLevel: rule.trustLevel,
        reason: res.reason,
        inputDigest,
      };
    }
    reasons.push(res.reason);
  }

  return {
    verdict: 'verified',
    validatorType: rule.validatorType,
    validatorVersion: rule.validatorVersion,
    trustLevel: rule.trustLevel,
    reason: reasons.join(' '),
    inputDigest,
  };
}
