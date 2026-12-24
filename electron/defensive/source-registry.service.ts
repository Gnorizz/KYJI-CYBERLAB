import type {
  CheckSourcesInput,
  DefensiveSourceDefinition,
  DefensiveSourceStatus,
  DefensiveSourceType,
} from '@shared/contracts/defensive';
import type { IdentityService } from '../execution/identity.service';
import type { ScopePolicyService } from '../execution/scope-policy.service';
import {
  verifyContainerIsolatedAttachment,
  verifyOwnershipLabels,
} from '../range/policy';
import type { LabProvider } from '../range/provider';
import type { DatabaseService } from '../services/database.service';

export interface DefensiveSourceSpec {
  readonly definition: DefensiveSourceDefinition;
  readonly buildContainerArgv?: (maxLines: number) => readonly string[];
}

const SOURCE_SPECS: readonly DefensiveSourceSpec[] = [
  {
    definition: {
      sourceType: 'linux-auth-log',
      displayName: 'Linux Auth Log (/var/log/auth.log)',
      description: 'Reads bounded tail lines from Linux authentication logs inside an isolated container target.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['authentication', 'privilege-escalation'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'for f in /var/log/auth.log /var/log/secure; do if [ -r "$f" ]; then echo "KYJI_SRC|$f"; tail -n "$1" "$f"; exit 0; fi; done; echo "KYJI_SOURCE_MISSING|/var/log/auth.log"; exit 0',
      'kyji-collect-auth',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'ssh-auth-events',
      displayName: 'SSH Authentication Events',
      description: 'Collects recent sshd / authentication lines from container auth logs or syslog.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['authentication'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'for f in /var/log/auth.log /var/log/secure /var/log/messages; do if [ -r "$f" ]; then echo "KYJI_SRC|$f"; grep -E "sshd|Failed password|Accepted password|Accepted publickey|Invalid user" "$f" | tail -n "$1"; exit 0; fi; done; echo "KYJI_SOURCE_MISSING|/var/log/auth.log"; exit 0',
      'kyji-collect-ssh',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'linux-syslog',
      displayName: 'Linux Syslog / System Messages',
      description: 'Reads bounded recent system log entries from /var/log/syslog or /var/log/messages.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['service-state', 'privilege-escalation', 'other'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'for f in /var/log/syslog /var/log/messages; do if [ -r "$f" ]; then echo "KYJI_SRC|$f"; tail -n "$1" "$f"; exit 0; fi; done; echo "KYJI_SOURCE_MISSING|/var/log/syslog"; exit 0',
      'kyji-collect-syslog',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'process-snapshot',
      displayName: 'Container Process Snapshot',
      description: 'Captures a read-only snapshot of running processes inside the target container.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['process-activity'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'if command -v ps >/dev/null 2>&1; then echo "KYJI_SRC|ps"; (ps -eo pid=,user=,comm=,args= 2>/dev/null || ps -w 2>/dev/null || ps) | head -n "$1"; else echo "KYJI_SOURCE_MISSING|ps"; fi',
      'kyji-collect-ps',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'network-connections',
      displayName: 'Container Network Connections & Listeners',
      description: 'Inspects active sockets and listening ports inside the isolated target container.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['network-connection', 'service-state'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'if command -v ss >/dev/null 2>&1; then echo "KYJI_SRC|ss"; ss -tunap 2>/dev/null | head -n "$1"; elif command -v netstat >/dev/null 2>&1; then echo "KYJI_SRC|netstat"; netstat -tunap 2>/dev/null | head -n "$1"; elif [ -r /proc/net/tcp ]; then echo "KYJI_SRC|/proc/net/tcp"; head -n "$1" /proc/net/tcp; else echo "KYJI_SOURCE_MISSING|ss/netstat"; fi',
      'kyji-collect-net',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'dns-activity',
      displayName: 'Lab DNS Query Logs',
      description: 'Reads bounded DNS resolver / dnsmasq / query logs if present inside the target container.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['dns-query'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'for f in /var/log/dnsmasq.log /var/log/named/query.log /var/log/dns.log; do if [ -r "$f" ]; then echo "KYJI_SRC|$f"; tail -n "$1" "$f"; exit 0; fi; done; echo "KYJI_SOURCE_MISSING|/var/log/dnsmasq.log"; exit 0',
      'kyji-collect-dns',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'http-access-log',
      displayName: 'HTTP Access Logs',
      description: 'Reads bounded web server access logs (nginx, apache2, httpd) inside the target container.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['http-request', 'web-attack-indicator'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'for f in /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log; do if [ -r "$f" ]; then echo "KYJI_SRC|$f"; tail -n "$1" "$f"; exit 0; fi; done; echo "KYJI_SOURCE_MISSING|/var/log/nginx/access.log"; exit 0',
      'kyji-collect-http',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'webapp-security-log',
      displayName: 'Web App Security / Error Logs',
      description: 'Reads bounded web application security and error logs inside the target container.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['web-attack-indicator', 'http-request'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'for f in /var/log/nginx/error.log /var/log/apache2/error.log /var/log/webapp-security.log; do if [ -r "$f" ]; then echo "KYJI_SRC|$f"; tail -n "$1" "$f"; exit 0; fi; done; echo "KYJI_SOURCE_MISSING|/var/log/nginx/error.log"; exit 0',
      'kyji-collect-webapp',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'service-logs',
      displayName: 'Target Container Service Logs',
      description: 'Collects recent stdout/stderr or /var/log/messages service logs for the target container.',
      scopeKind: 'container-target',
      supportedInPhase6: true,
      requiresRunningTarget: true,
      producedCategories: ['service-state', 'other'],
    },
    buildContainerArgv: (maxLines) => [
      'sh',
      '-c',
      'for f in /var/log/service.log /var/log/supervisor/supervisord.log /var/log/messages; do if [ -r "$f" ]; then echo "KYJI_SRC|$f"; tail -n "$1" "$f"; exit 0; fi; done; echo "KYJI_SOURCE_MISSING|/var/log/service.log"; exit 0',
      'kyji-collect-svc',
      String(maxLines),
    ],
  },
  {
    definition: {
      sourceType: 'kyji-operational-telemetry',
      displayName: 'KYJI Operational & Audit Telemetry',
      description: 'Normalizes persisted KYJI operational tool runs, lab session events, and security audit records from local SQLite.',
      scopeKind: 'kyji-local-sqlite',
      supportedInPhase6: true,
      requiresRunningTarget: false,
      producedCategories: ['operational-telemetry', 'audit-event'],
    },
  },
  {
    definition: {
      sourceType: 'windows-event-log',
      displayName: 'Windows Event Log (Future VM Targets)',
      description: 'Reserved extension point for future isolated Windows VM targets. Never reads host Windows logs.',
      scopeKind: 'unsupported-os',
      supportedInPhase6: false,
      requiresRunningTarget: true,
      producedCategories: ['authentication', 'process-activity'],
    },
  },
];

export interface SourceCapabilityDependencies {
  readonly database: DatabaseService;
  readonly identity: IdentityService;
  readonly scopePolicy: ScopePolicyService;
  readonly provider: LabProvider;
}

/**
 * Evaluates registered telemetry source availability honestly without executing
 * unbrokered commands or probing the user's Windows host OS.
 */
export class DefensiveSourceRegistryService {
  private readonly database: DatabaseService;
  private readonly identity: IdentityService;
  private readonly scopePolicy: ScopePolicyService;
  private readonly provider: LabProvider;
  private readonly byType = new Map<DefensiveSourceType, DefensiveSourceSpec>();

  constructor(deps: SourceCapabilityDependencies) {
    this.database = deps.database;
    this.identity = deps.identity;
    this.scopePolicy = deps.scopePolicy;
    this.provider = deps.provider;
    for (const spec of SOURCE_SPECS) {
      this.byType.set(spec.definition.sourceType, spec);
    }
  }

  listDefinitions(): DefensiveSourceDefinition[] {
    return SOURCE_SPECS.map((s) => s.definition);
  }

  getSpec(sourceType: DefensiveSourceType): DefensiveSourceSpec | undefined {
    return this.byType.get(sourceType);
  }

  async checkSources(input?: CheckSourcesInput): Promise<DefensiveSourceStatus[]> {
    const checkedAt = new Date().toISOString();
    const labId = input?.labId ?? null;
    const targetId = input?.targetId ?? null;
    const db = this.database.getConnection();

    const statsRows = db
      .prepare(
        `SELECT source_type, MAX(ingested_at) AS last_at, COUNT(*) AS cnt
           FROM security_events
          WHERE (? IS NULL OR lab_id = ?)
          GROUP BY source_type`,
      )
      .all(labId, labId) as Array<{ source_type: DefensiveSourceType; last_at: string | null; cnt: number }>;
    const statsBySource = new Map(statsRows.map((r) => [r.source_type, r]));

    // Pre-check shared environment state once for container-target sources.
    const containerCheck = await this.evaluateContainerContext(labId, targetId);

    const reports: DefensiveSourceStatus[] = [];
    for (const spec of SOURCE_SPECS) {
      const def = spec.definition;
      const stats = statsBySource.get(def.sourceType);
      const lastCollectedAt = stats?.last_at ?? null;
      const collectedEventCount = stats?.cnt ?? 0;

      if (def.scopeKind === 'unsupported-os' || !def.supportedInPhase6) {
        reports.push({
          sourceType: def.sourceType,
          displayName: def.displayName,
          availability: 'unsupported',
          supportedInPhase6: false,
          reason:
            'Windows Event Log collection requires an isolated Windows VM lab target (Phase 7+ VM support). KYJI CYBERLAB never collects logs from the Windows host OS.',
          missingDependency: 'windows-vm-provider',
          manualGuidance: 'Use Linux/Docker lab sources, KYJI operational telemetry, or controlled fixture packs in Phase 6.',
          lastCollectedAt,
          collectedEventCount,
          labId,
          targetId,
          checkedAt,
        });
        continue;
      }

      if (def.scopeKind === 'kyji-local-sqlite') {
        if (labId) {
          const lab = this.identity.getLab(labId);
          if (!lab) {
            reports.push({
              sourceType: def.sourceType,
              displayName: def.displayName,
              availability: 'unavailable',
              supportedInPhase6: true,
              reason: `Lab "${labId}" does not exist.`,
              missingDependency: null,
              manualGuidance: 'Select an existing managed lab or omit lab filter.',
              lastCollectedAt,
              collectedEventCount,
              labId,
              targetId,
              checkedAt,
            });
            continue;
          }
          const targets = this.identity.listTargetsForLab(labId);
          const resolvedTargetId = targetId ?? targets[0]?.id ?? null;
          if (resolvedTargetId) {
            const policyDecision = this.scopePolicy.evaluate({
              labId: lab.id,
              targetId: resolvedTargetId,
              operation: 'defensive-query',
              expectedTopologyRevision: lab.topologyRevision,
            });
            if (!policyDecision.allowed) {
              reports.push({
                sourceType: def.sourceType,
                displayName: def.displayName,
                availability: 'policy-blocked',
                supportedInPhase6: true,
                reason: policyDecision.explanation,
                missingDependency: null,
                manualGuidance: 'Ensure lab scope allows "defensive-query" operations.',
                lastCollectedAt,
                collectedEventCount,
                labId,
                targetId: resolvedTargetId,
                checkedAt,
              });
              continue;
            }
          }
        }
        reports.push({
          sourceType: def.sourceType,
          displayName: def.displayName,
          availability: 'available',
          supportedInPhase6: true,
          reason: 'Ready to normalize persisted KYJI operational runs, session events, and security audit entries from local SQLite.',
          missingDependency: null,
          manualGuidance: null,
          lastCollectedAt,
          collectedEventCount,
          labId,
          targetId,
          checkedAt,
        });
        continue;
      }

      // Container-target source
      if (!containerCheck.ok) {
        reports.push({
          sourceType: def.sourceType,
          displayName: def.displayName,
          availability: containerCheck.availability,
          supportedInPhase6: true,
          reason: containerCheck.reason,
          missingDependency: containerCheck.missingDependency,
          manualGuidance: containerCheck.manualGuidance,
          lastCollectedAt,
          collectedEventCount,
          labId,
          targetId,
          checkedAt,
        });
        continue;
      }

      // Check last collection run to report missing file/tool honestly without unbrokered exec
      const lastRun = db
        .prepare(
          `SELECT status, failure_reason
             FROM defensive_collection_runs
            WHERE lab_id = ? AND target_id = ? AND source_type = ?
            ORDER BY started_at DESC
            LIMIT 1`,
        )
        .get(labId, targetId, def.sourceType) as
        | { status: string; failure_reason: string | null }
        | undefined;

      if (lastRun?.status === 'unavailable') {
        reports.push({
          sourceType: def.sourceType,
          displayName: def.displayName,
          availability: 'unavailable',
          supportedInPhase6: true,
          reason: lastRun.failure_reason ?? `Source "${def.sourceType}" was not found inside the target container on last check.`,
          missingDependency: def.sourceType,
          manualGuidance: 'Ensure the target container image generates this log or utility; KYJI never installs packages automatically.',
          lastCollectedAt,
          collectedEventCount,
          labId,
          targetId,
          checkedAt,
        });
        continue;
      }

      if (lastRun?.status === 'completed') {
        reports.push({
          sourceType: def.sourceType,
          displayName: def.displayName,
          availability: 'available',
          supportedInPhase6: true,
          reason: `Verified by prior brokered collection on target container.`,
          missingDependency: null,
          manualGuidance: null,
          lastCollectedAt,
          collectedEventCount,
          labId,
          targetId,
          checkedAt,
        });
        continue;
      }

      reports.push({
        sourceType: def.sourceType,
        displayName: def.displayName,
        availability: 'unknown',
        supportedInPhase6: true,
        reason: 'Container, isolation, and scope are verified. Log file/tool presence inside container is unverified until a brokered collection runs.',
        missingDependency: null,
        manualGuidance: 'Trigger collection to ingest bounded lines from this source inside the isolated container.',
        lastCollectedAt,
        collectedEventCount,
        labId,
        targetId,
        checkedAt,
      });
    }

    return reports;
  }

  private async evaluateContainerContext(
    labId: string | null,
    targetId: string | null,
  ): Promise<
    | { ok: true }
    | {
        ok: false;
        availability: DefensiveSourceStatus['availability'];
        reason: string;
        missingDependency: string | null;
        manualGuidance: string;
      }
  > {
    if (typeof this.provider.runScopedOperation !== 'function') {
      return {
        ok: false,
        availability: 'unsupported',
        reason: `Provider "${this.provider.displayName}" does not support scoped container operations.`,
        missingDependency: 'runScopedOperation',
        manualGuidance: 'Select a provider supporting isolated scoped execution.',
      };
    }

    const providerStatus = await this.provider.inspectStatus().catch(() => null);
    if (!providerStatus || providerStatus.availability !== 'available') {
      return {
        ok: false,
        availability: 'unavailable',
        reason: providerStatus?.message ?? 'Docker provider is unavailable.',
        missingDependency: 'docker',
        manualGuidance:
          providerStatus?.guidance ??
          'Start Docker Desktop/Engine manually for live container collection, or use KYJI telemetry / fixture packs.',
      };
    }

    if (providerStatus.capabilities.internalIsolatedNetworks !== 'enforced') {
      return {
        ok: false,
        availability: 'isolation-unverified',
        reason: 'Provider cannot confirm internal isolated network enforcement.',
        missingDependency: null,
        manualGuidance: 'Verify Docker internal networking capability.',
      };
    }

    if (!labId) {
      return {
        ok: false,
        availability: 'lab-stopped',
        reason: 'Select a running managed lab and target to inspect container log sources.',
        missingDependency: null,
        manualGuidance: 'Start an isolated lab in Lab Manager and select it here.',
      };
    }

    const lab = this.identity.getLab(labId);
    if (!lab) {
      return {
        ok: false,
        availability: 'unavailable',
        reason: `Lab "${labId}" not found.`,
        missingDependency: null,
        manualGuidance: 'Select a valid managed lab.',
      };
    }

    if (lab.lifecycleState !== 'running') {
      return {
        ok: false,
        availability: 'lab-stopped',
        reason: `Lab "${lab.name}" is in state "${lab.lifecycleState}". Live collection requires a running isolated lab.`,
        missingDependency: null,
        manualGuidance: 'Start this lab in Lab Manager before collecting live container logs.',
      };
    }

    const db = this.database.getConnection();
    const netRow = db
      .prepare('SELECT provider_network_id, name, isolation_mode, state FROM lab_networks WHERE lab_id = ?')
      .get(labId) as
      | { provider_network_id: string | null; name: string; isolation_mode: string; state: string }
      | undefined;

    if (!netRow || netRow.isolation_mode !== 'isolated-internal' || netRow.state !== 'active') {
      return {
        ok: false,
        availability: 'isolation-unverified',
        reason: 'Lab internal isolated network is missing or inactive.',
        missingDependency: null,
        manualGuidance: 'Run Reconcile in Lab Manager to verify network isolation.',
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
        ok: false,
        availability: 'isolation-unverified',
        reason: 'Live provider inspection could not verify an owned internal isolated lab network.',
        missingDependency: null,
        manualGuidance: 'Run Reconcile in Lab Manager to verify network isolation.',
      };
    }

    if (!targetId) {
      return {
        ok: false,
        availability: 'target-stopped',
        reason: 'Select a target inside the running lab to verify log source readiness.',
        missingDependency: null,
        manualGuidance: 'Select a running lab target.',
      };
    }

    const target = this.identity.getTarget(targetId);
    if (!target || target.labId !== labId) {
      return {
        ok: false,
        availability: 'policy-blocked',
        reason: 'Selected target does not belong to the selected lab.',
        missingDependency: null,
        manualGuidance: 'Choose a target owned by the selected lab.',
      };
    }

    if (!target.providerRef || target.lifecycleState !== 'ready') {
      return {
        ok: false,
        availability: 'target-stopped',
        reason: `Target "${target.name}" is in state "${target.lifecycleState}".`,
        missingDependency: null,
        manualGuidance: 'Start the target in Lab Manager.',
      };
    }

    const inspected = await this.provider.inspectTarget(target.providerRef).catch(() => null);
    if (!inspected || inspected.state !== 'running') {
      return {
        ok: false,
        availability: 'target-stopped',
        reason: `Container "${target.name}" is not running (reported: ${inspected?.state ?? 'missing'}).`,
        missingDependency: null,
        manualGuidance: 'Start or reconcile the container in Lab Manager.',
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
        ok: false,
        availability: 'isolation-unverified',
        reason: `Container "${target.name}" failed KYJI ownership label verification.`,
        missingDependency: null,
        manualGuidance: 'Run Reconcile in Lab Manager.',
      };
    }

    const attachmentCheck = verifyContainerIsolatedAttachment(inspected, liveNetwork, lab.id);
    if (!attachmentCheck.ok) {
      return {
        ok: false,
        availability: 'isolation-unverified',
        reason: attachmentCheck.reason,
        missingDependency: null,
        manualGuidance: 'Ensure container is attached strictly to its single isolated lab network.',
      };
    }

    const policyDecision = this.scopePolicy.evaluate({
      labId: lab.id,
      targetId: target.id,
      operation: 'defensive-query',
      expectedTopologyRevision: lab.topologyRevision,
      expectedTargetIdentityRevision: target.identityRevision,
    });
    if (!policyDecision.allowed) {
      return {
        ok: false,
        availability: 'policy-blocked',
        reason: policyDecision.explanation,
        missingDependency: null,
        manualGuidance: 'Enable "defensive-query" in the lab scope policy before collecting container telemetry.',
      };
    }

    return { ok: true };
  }
}
