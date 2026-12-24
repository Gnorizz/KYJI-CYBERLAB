import type { z } from 'zod';
import type { OperationCategory, RiskLevel } from '@shared/contracts/execution';
import {
  DnsInspectionParamsSchema,
  HttpInspectionParamsSchema,
  NetworkDiscoveryParamsSchema,
  ServiceEnumerationParamsSchema,
  WebSecurityCheckParamsSchema,
  type ToolCategory,
  type ToolDefinitionPublic,
  type ToolId,
} from '@shared/contracts/operations';

export interface TrustedToolDefinition<TParams = Record<string, unknown>> {
  readonly id: ToolId;
  readonly displayName: string;
  readonly category: ToolCategory;
  readonly operationCategory: OperationCategory;
  readonly description: string;
  readonly targetTypes: readonly string[];
  readonly requiredPermissions: readonly string[];
  readonly requiredCapabilities: readonly string[];
  readonly requiredRuntimeTools: readonly string[];
  readonly binaryRequirementMode: 'all' | 'any';
  readonly requiresApproval: true;
  readonly supportsCancellation: true;
  readonly defaultRiskLevel: RiskLevel;
  readonly maxTimeoutMs: number;
  readonly maxOutputBytes: number;
  readonly safetyNotes: readonly string[];
  readonly paramsSchema: z.ZodType<TParams>;
}

const TOOL_DEFINITIONS: readonly TrustedToolDefinition[] = [
  {
    id: 'network-discovery',
    displayName: 'Network Discovery',
    category: 'discovery',
    operationCategory: 'network-discovery',
    description:
      'Bounded host reachability check strictly inside the selected lab’s isolated internal subnet.',
    targetTypes: ['container', 'service', 'endpoint'],
    requiredPermissions: ['network-discovery'],
    requiredCapabilities: ['internalIsolatedNetworks', 'scopedContainerExec'],
    requiredRuntimeTools: ['ping'],
    binaryRequirementMode: 'all',
    requiresApproval: true,
    supportsCancellation: true,
    defaultRiskLevel: 'medium',
    maxTimeoutMs: 20_000,
    maxOutputBytes: 32_768,
    safetyNotes: [
      'Strictly restricted to the lab’s explicit private subnet CIDR (max 32 hosts).',
      'Never scans public IP addresses or the Windows host LAN.',
      'Executes inside an owned, running lab container; never falls back to host network.',
    ],
    paramsSchema: NetworkDiscoveryParamsSchema as z.ZodType<Record<string, unknown>>,
  },
  {
    id: 'service-enumeration',
    displayName: 'Service Enumeration',
    category: 'enumeration',
    operationCategory: 'enumeration',
    description:
      'Bounded TCP connectivity and optional protocol banner inspection on explicitly allowlisted target ports.',
    targetTypes: ['container', 'service', 'endpoint'],
    requiredPermissions: ['enumeration'],
    requiredCapabilities: ['internalIsolatedNetworks', 'scopedContainerExec'],
    requiredRuntimeTools: ['nc'],
    binaryRequirementMode: 'all',
    requiresApproval: true,
    supportsCancellation: true,
    defaultRiskLevel: 'medium',
    maxTimeoutMs: 20_000,
    maxOutputBytes: 32_768,
    safetyNotes: [
      'Restricted strictly to explicitly allowlisted ports (max 16 ports per run).',
      'No exploit probes, brute forcing, or credential attacks.',
      'Banner output is redacted and bounded before persistence.',
    ],
    paramsSchema: ServiceEnumerationParamsSchema as z.ZodType<Record<string, unknown>>,
  },
  {
    id: 'http-inspection',
    displayName: 'HTTP Inspection',
    category: 'http',
    operationCategory: 'web-assessment',
    description:
      'Inspects HTTP/HTTPS status, headers, security headers, and bounded response metadata on an authorised lab target.',
    targetTypes: ['container', 'service', 'endpoint'],
    requiredPermissions: ['web-assessment'],
    requiredCapabilities: ['internalIsolatedNetworks', 'scopedContainerExec'],
    requiredRuntimeTools: ['curl'],
    binaryRequirementMode: 'all',
    requiresApproval: true,
    supportsCancellation: true,
    defaultRiskLevel: 'high',
    maxTimeoutMs: 15_000,
    maxOutputBytes: 32_768,
    safetyNotes: [
      'Only GET and HEAD methods are permitted.',
      'Out-of-scope redirects are detected and blocked.',
      'Response size is strictly capped (max 32 KB) and secrets are redacted.',
    ],
    paramsSchema: HttpInspectionParamsSchema as z.ZodType<Record<string, unknown>>,
  },
  {
    id: 'dns-inspection',
    displayName: 'DNS Inspection',
    category: 'dns',
    operationCategory: 'inspect',
    description:
      'Queries an explicitly approved in-lab DNS target for bounded record types without using external resolvers.',
    targetTypes: ['container', 'service', 'endpoint'],
    requiredPermissions: ['inspect'],
    requiredCapabilities: ['internalIsolatedNetworks', 'scopedContainerExec'],
    requiredRuntimeTools: ['dig', 'nslookup'],
    binaryRequirementMode: 'any',
    requiresApproval: true,
    supportsCancellation: true,
    defaultRiskLevel: 'low',
    maxTimeoutMs: 12_000,
    maxOutputBytes: 16_384,
    safetyNotes: [
      'Queries only the selected lab target IP as resolver; never contacts public DNS servers.',
      'Wildcard query names and zone transfers are prohibited.',
      'Reports missing DNS tools or absent answers honestly.',
    ],
    paramsSchema: DnsInspectionParamsSchema as z.ZodType<Record<string, unknown>>,
  },
  {
    id: 'web-security-check',
    displayName: 'Safe Web Security Checks',
    category: 'web-security',
    operationCategory: 'web-assessment',
    description:
      'Non-destructive HTTP security header, cookie attribute, and basic TLS metadata checks against an authorised lab target.',
    targetTypes: ['container', 'service', 'endpoint'],
    requiredPermissions: ['web-assessment'],
    requiredCapabilities: ['internalIsolatedNetworks', 'scopedContainerExec'],
    requiredRuntimeTools: ['curl'],
    binaryRequirementMode: 'all',
    requiresApproval: true,
    supportsCancellation: true,
    defaultRiskLevel: 'high',
    maxTimeoutMs: 18_000,
    maxOutputBytes: 32_768,
    safetyNotes: [
      'Non-destructive read-only inspection only; no SQLi, XSS, fuzzing, or credential tests.',
      'Findings distinguish confirmed, potential, inconclusive, and unavailable verdicts.',
      'No unrestricted crawling or out-of-scope redirects.',
    ],
    paramsSchema: WebSecurityCheckParamsSchema as z.ZodType<Record<string, unknown>>,
  },
];

/**
 * Trusted main-process registry of Phase 5 operational tools.
 *
 * Security invariant:
 * - Tools are statically defined in trusted main-process code only.
 * - The renderer cannot register, modify, or invoke arbitrary tools or binaries.
 */
export class ToolRegistry {
  private readonly byId = new Map<ToolId, TrustedToolDefinition>();

  constructor() {
    for (const def of TOOL_DEFINITIONS) {
      this.byId.set(def.id, def);
    }
  }

  getTool(id: ToolId): TrustedToolDefinition | null {
    return this.byId.get(id) ?? null;
  }

  hasTool(id: string): id is ToolId {
    return this.byId.has(id as ToolId);
  }

  listPublicDefinitions(): ToolDefinitionPublic[] {
    return TOOL_DEFINITIONS.map((def) => ({
      id: def.id,
      displayName: def.displayName,
      category: def.category,
      operationCategory: def.operationCategory,
      description: def.description,
      targetTypes: [...def.targetTypes],
      requiredPermissions: [...def.requiredPermissions],
      requiredCapabilities: [...def.requiredCapabilities],
      requiredRuntimeTools: [...def.requiredRuntimeTools],
      binaryRequirementMode: def.binaryRequirementMode,
      requiresApproval: def.requiresApproval,
      supportsCancellation: def.supportsCancellation,
      defaultRiskLevel: def.defaultRiskLevel,
      maxTimeoutMs: def.maxTimeoutMs,
      maxOutputBytes: def.maxOutputBytes,
      safetyNotes: [...def.safetyNotes],
    }));
  }

  validateParameters(
    id: ToolId,
    rawParams: Record<string, unknown>,
  ): { ok: true; data: Record<string, unknown> } | { ok: false; error: string } {
    const def = this.getTool(id);
    if (!def) {
      return { ok: false, error: `Unknown tool "${id}".` };
    }
    const parsed = def.paramsSchema.safeParse(rawParams);
    if (!parsed.success) {
      return {
        ok: false,
        error: parsed.error.issues
          .map((i) => `${i.path.join('.') || 'params'}: ${i.message}`)
          .join('; '),
      };
    }
    return { ok: true, data: parsed.data };
  }
}
