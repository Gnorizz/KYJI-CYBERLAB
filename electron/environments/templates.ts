import { createHash } from 'node:crypto';
import {
  ENVIRONMENT_HARD_CEILINGS,
  EnvironmentTemplateSchema,
  type EnvironmentResourceEstimate,
  type EnvironmentResourceLimits,
  type EnvironmentTemplate,
  type TemplateReadinessItem,
  type TemplateReadinessReport,
} from '@shared/contracts/environments';
import { validateImageReference } from '../range/policy';
import type { LabProvider } from '../range/provider';
import { EnvironmentError } from './errors';

type RawTemplateDef = Omit<EnvironmentTemplate, 'contentSha256'>;

function computeTemplateSha256(raw: RawTemplateDef): string {
  const canonical = JSON.stringify(raw);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function freezeTemplate(raw: RawTemplateDef): EnvironmentTemplate {
  const withHash: EnvironmentTemplate = {
    ...raw,
    contentSha256: computeTemplateSha256(raw),
  };
  return EnvironmentTemplateSchema.parse(withHash);
}

const RAW_STARTER_TEMPLATES: readonly RawTemplateDef[] = [
  {
    id: 'tpl-basic-web-app',
    version: '1.0.0',
    name: 'Basic Web App Lab',
    description:
      'Isolated two-host web server and client workstation on a single internal segment for introductory HTTP and service inspection workflows.',
    category: 'web',
    providerKind: 'docker',
    networks: [
      {
        segmentKey: 'dmz',
        displayName: 'Web DMZ Segment',
        subnetCidr: '172.28.10.0/24',
        purpose: 'dmz',
        description: 'Internal Docker bridge segment connecting client and web server with zero internet egress.',
      },
    ],
    targets: [
      {
        targetKey: 'web-01',
        displayName: 'Web Server',
        targetType: 'web-app',
        role: 'web-server',
        imageReference: 'kyji-local/linux-web:1.0.0',
        primarySegmentKey: 'dmz',
        primaryIp: '172.28.10.10',
        allowedPorts: [80, 443, 8080],
        resourceLimits: { cpuCores: 0.5, memoryMb: 256, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'client-01',
        displayName: 'Lab Client',
        targetType: 'linux-host',
        role: 'client',
        imageReference: 'kyji-local/linux-client:1.0.0',
        primarySegmentKey: 'dmz',
        primaryIp: '172.28.10.20',
        allowedPorts: [],
        resourceLimits: { cpuCores: 0.5, memoryMb: 256, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
    ],
    commRules: [
      {
        fromSegmentKey: 'dmz',
        toSegmentKey: 'dmz',
        protocol: 'tcp',
        ports: [80, 443, 8080],
        direction: 'allow-intent',
        description: 'Intended HTTP/HTTPS inspection traffic between client and web server inside the DMZ segment.',
      },
    ],
    limits: {
      maxTargets: 2,
      maxNetworks: 1,
      maxTotalCpuCores: 1.0,
      maxTotalMemoryMb: 512,
      maxTotalPids: 256,
      operationTimeoutMs: 45_000,
    },
    isolationNotes:
      'Docker --internal bridge blocks outbound internet access. Port-level communication rules are documented intent only and are not enforced as an OS firewall.',
  },
  {
    id: 'tpl-three-tier-web',
    version: '1.0.0',
    name: 'Three-Tier Web Architecture',
    description:
      'Segmented web, application, and database lab where the app server acts as the single explicitly authorized multi-homed bridge between DMZ and data tier.',
    category: 'web',
    providerKind: 'docker',
    networks: [
      {
        segmentKey: 'dmz',
        displayName: 'DMZ Segment',
        subnetCidr: '172.28.20.0/24',
        purpose: 'dmz',
        description: 'Front-end internal segment hosting the web proxy and application ingress interface.',
      },
      {
        segmentKey: 'data-tier',
        displayName: 'Data Tier Segment',
        subnetCidr: '172.28.21.0/24',
        purpose: 'data-tier',
        description: 'Restricted internal database segment unreachable directly from the DMZ web server.',
      },
    ],
    targets: [
      {
        targetKey: 'web-01',
        displayName: 'Web Frontend',
        targetType: 'web-app',
        role: 'web-server',
        imageReference: 'kyji-local/linux-web:1.0.0',
        primarySegmentKey: 'dmz',
        primaryIp: '172.28.20.10',
        allowedPorts: [80, 443],
        resourceLimits: { cpuCores: 0.5, memoryMb: 256, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'app-01',
        displayName: 'Application Server',
        targetType: 'network-service',
        role: 'app-server',
        imageReference: 'kyji-local/linux-app:1.0.0',
        primarySegmentKey: 'dmz',
        primaryIp: '172.28.20.20',
        secondarySegmentKey: 'data-tier',
        secondaryIp: '172.28.21.20',
        multiHomedAuthorized: true,
        allowedPorts: [8080],
        resourceLimits: { cpuCores: 0.5, memoryMb: 384, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'db-01',
        displayName: 'Database Server',
        targetType: 'linux-host',
        role: 'database',
        imageReference: 'kyji-local/linux-db:1.0.0',
        primarySegmentKey: 'data-tier',
        primaryIp: '172.28.21.30',
        allowedPorts: [5432],
        resourceLimits: { cpuCores: 0.5, memoryMb: 384, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: false,
      },
    ],
    commRules: [
      {
        fromSegmentKey: 'dmz',
        toSegmentKey: 'data-tier',
        protocol: 'tcp',
        ports: [5432],
        direction: 'deny-segment',
        description: 'Direct web-to-database access is blocked by separate internal Docker segments.',
      },
      {
        fromSegmentKey: 'dmz',
        toSegmentKey: 'dmz',
        protocol: 'tcp',
        ports: [8080],
        direction: 'allow-intent',
        description: 'Intended web-to-application API communication within DMZ.',
      },
    ],
    limits: {
      maxTargets: 3,
      maxNetworks: 2,
      maxTotalCpuCores: 1.5,
      maxTotalMemoryMb: 1024,
      maxTotalPids: 384,
      operationTimeoutMs: 60_000,
    },
    isolationNotes:
      'Docker segment isolation separates DMZ and data tier. Only app-01 carries explicit multi-homing authorization (max 2 internal same-lab segments).',
  },
  {
    id: 'tpl-segmented-enterprise',
    version: '1.0.0',
    name: 'Segmented Enterprise Range',
    description:
      'Four-host multi-segment enterprise simulation with workstation, gateway, internal application server, and isolated data tier.',
    category: 'enterprise',
    providerKind: 'docker',
    networks: [
      {
        segmentKey: 'workstation',
        displayName: 'Workstation Segment',
        subnetCidr: '172.28.30.0/24',
        purpose: 'lab-workstation',
        description: 'Isolated operator/client segment.',
      },
      {
        segmentKey: 'internal-app',
        displayName: 'Internal App Segment',
        subnetCidr: '172.28.31.0/24',
        purpose: 'internal-app',
        description: 'Internal business service segment.',
      },
      {
        segmentKey: 'data-tier',
        displayName: 'Restricted Data Segment',
        subnetCidr: '172.28.32.0/24',
        purpose: 'data-tier',
        description: 'Isolated data storage segment.',
      },
    ],
    targets: [
      {
        targetKey: 'ws-01',
        displayName: 'Analyst Workstation',
        targetType: 'linux-host',
        role: 'attacker-workstation',
        imageReference: 'kyji-local/linux-workstation:1.0.0',
        primarySegmentKey: 'workstation',
        primaryIp: '172.28.30.10',
        allowedPorts: [],
        resourceLimits: { cpuCores: 0.5, memoryMb: 384, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'gw-01',
        displayName: 'Segment Gateway',
        targetType: 'network-service',
        role: 'gateway',
        imageReference: 'kyji-local/linux-gateway:1.0.0',
        primarySegmentKey: 'workstation',
        primaryIp: '172.28.30.2',
        secondarySegmentKey: 'internal-app',
        secondaryIp: '172.28.31.2',
        multiHomedAuthorized: true,
        allowedPorts: [22, 80, 443],
        resourceLimits: { cpuCores: 0.25, memoryMb: 192, pidsLimit: 64, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'app-01',
        displayName: 'Internal Service Host',
        targetType: 'network-service',
        role: 'app-server',
        imageReference: 'kyji-local/linux-app:1.0.0',
        primarySegmentKey: 'internal-app',
        primaryIp: '172.28.31.10',
        allowedPorts: [8080],
        resourceLimits: { cpuCores: 0.5, memoryMb: 384, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'db-01',
        displayName: 'Core Database Host',
        targetType: 'linux-host',
        role: 'database',
        imageReference: 'kyji-local/linux-db:1.0.0',
        primarySegmentKey: 'data-tier',
        primaryIp: '172.28.32.10',
        allowedPorts: [5432],
        resourceLimits: { cpuCores: 0.5, memoryMb: 384, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: false,
      },
    ],
    commRules: [
      {
        fromSegmentKey: 'workstation',
        toSegmentKey: 'data-tier',
        protocol: 'any',
        ports: [],
        direction: 'deny-segment',
        description: 'Workstation segment has no direct attachment to the restricted data tier.',
      },
      {
        fromSegmentKey: 'workstation',
        toSegmentKey: 'internal-app',
        protocol: 'tcp',
        ports: [8080],
        direction: 'allow-intent',
        description: 'Intended gateway-mediated access to internal application services.',
      },
    ],
    limits: {
      maxTargets: 4,
      maxNetworks: 3,
      maxTotalCpuCores: 2.0,
      maxTotalMemoryMb: 1536,
      maxTotalPids: 512,
      operationTimeoutMs: 60_000,
    },
    isolationNotes:
      'Three separate internal Docker segments enforce L2/L3 isolation. Gateway forwarding and L4 port rules are not automatically configured or claimed as enforced.',
  },
  {
    id: 'tpl-dns-investigation',
    version: '1.0.0',
    name: 'DNS & Service Investigation Lab',
    description:
      'Dedicated internal DNS server, web target, and client host for name resolution auditing and scoped service discovery.',
    category: 'dns',
    providerKind: 'docker',
    networks: [
      {
        segmentKey: 'dns-services',
        displayName: 'DNS Services Segment',
        subnetCidr: '172.28.40.0/24',
        purpose: 'dns-services',
        description: 'Internal isolated DNS and service resolution segment.',
      },
    ],
    targets: [
      {
        targetKey: 'dns-01',
        displayName: 'Internal DNS Server',
        targetType: 'linux-host',
        role: 'dns-server',
        imageReference: 'kyji-local/linux-dns:1.0.0',
        primarySegmentKey: 'dns-services',
        primaryIp: '172.28.40.53',
        allowedPorts: [53],
        resourceLimits: { cpuCores: 0.25, memoryMb: 192, pidsLimit: 64, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'web-01',
        displayName: 'Internal Web Target',
        targetType: 'web-app',
        role: 'vulnerable-target',
        imageReference: 'kyji-local/linux-web:1.0.0',
        primarySegmentKey: 'dns-services',
        primaryIp: '172.28.40.80',
        allowedPorts: [80],
        resourceLimits: { cpuCores: 0.5, memoryMb: 256, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'client-01',
        displayName: 'Investigation Client',
        targetType: 'linux-host',
        role: 'client',
        imageReference: 'kyji-local/linux-client:1.0.0',
        primarySegmentKey: 'dns-services',
        primaryIp: '172.28.40.20',
        allowedPorts: [],
        resourceLimits: { cpuCores: 0.5, memoryMb: 256, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
    ],
    commRules: [
      {
        fromSegmentKey: 'dns-services',
        toSegmentKey: 'dns-services',
        protocol: 'udp',
        ports: [53],
        direction: 'allow-intent',
        description: 'Intended internal DNS lookup flow between client and internal DNS server.',
      },
    ],
    limits: {
      maxTargets: 3,
      maxNetworks: 1,
      maxTotalCpuCores: 1.5,
      maxTotalMemoryMb: 768,
      maxTotalPids: 384,
      operationTimeoutMs: 45_000,
    },
    isolationNotes:
      'All name resolution remains strictly within the isolated segment; external internet DNS forwarding is prohibited.',
  },
  {
    id: 'tpl-defensive-monitoring',
    version: '1.0.0',
    name: 'Defensive Monitoring Lab',
    description:
      'Multi-host blue-team lab combining a monitored web host, database target, and multi-homed monitoring collector connected to both internal segments.',
    category: 'defensive',
    providerKind: 'docker',
    networks: [
      {
        segmentKey: 'services',
        displayName: 'Monitored Services Segment',
        subnetCidr: '172.28.50.0/24',
        purpose: 'internal-app',
        description: 'Internal segment hosting monitored application services.',
      },
      {
        segmentKey: 'telemetry',
        displayName: 'Monitoring Segment',
        subnetCidr: '172.28.51.0/24',
        purpose: 'monitoring',
        description: 'Dedicated internal telemetry collection segment.',
      },
    ],
    targets: [
      {
        targetKey: 'mon-01',
        displayName: 'Monitoring Collector',
        targetType: 'linux-host',
        role: 'monitoring',
        imageReference: 'kyji-local/linux-monitor:1.0.0',
        primarySegmentKey: 'telemetry',
        primaryIp: '172.28.51.10',
        secondarySegmentKey: 'services',
        secondaryIp: '172.28.50.10',
        multiHomedAuthorized: true,
        allowedPorts: [514, 9200],
        resourceLimits: { cpuCores: 0.75, memoryMb: 512, pidsLimit: 192, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: false,
      },
      {
        targetKey: 'web-01',
        displayName: 'Monitored Web Host',
        targetType: 'web-app',
        role: 'web-server',
        imageReference: 'kyji-local/linux-web:1.0.0',
        primarySegmentKey: 'services',
        primaryIp: '172.28.50.20',
        allowedPorts: [80, 443],
        resourceLimits: { cpuCores: 0.5, memoryMb: 256, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'target-01',
        displayName: 'Monitored Linux Target',
        targetType: 'linux-host',
        role: 'vulnerable-target',
        imageReference: 'kyji-local/linux-client:1.0.0',
        primarySegmentKey: 'services',
        primaryIp: '172.28.50.30',
        allowedPorts: [22],
        resourceLimits: { cpuCores: 0.5, memoryMb: 256, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
    ],
    commRules: [
      {
        fromSegmentKey: 'services',
        toSegmentKey: 'telemetry',
        protocol: 'tcp',
        ports: [514],
        direction: 'allow-intent',
        description: 'Intended bounded telemetry collection via the authorized multi-homed monitoring host.',
      },
    ],
    limits: {
      maxTargets: 3,
      maxNetworks: 2,
      maxTotalCpuCores: 2.0,
      maxTotalMemoryMb: 1280,
      maxTotalPids: 512,
      operationTimeoutMs: 60_000,
    },
    isolationNotes:
      'Pairs with Phase 6 Defensive Security bounded collection workflows. Does not deploy full SIEM/EDR agents automatically.',
  },
  {
    id: 'tpl-multi-auth-lab',
    version: '1.0.0',
    name: 'Multi-Host Auth & Access Lab',
    description:
      'Five-host identity and lateral-movement defense lab spanning workstation, application, DNS, and isolated backend database segments.',
    category: 'authentication',
    providerKind: 'docker',
    networks: [
      {
        segmentKey: 'clients',
        displayName: 'Client Segment',
        subnetCidr: '172.28.60.0/24',
        purpose: 'lab-workstation',
        description: 'Client and analyst workstation segment.',
      },
      {
        segmentKey: 'identity',
        displayName: 'Identity & App Segment',
        subnetCidr: '172.28.61.0/24',
        purpose: 'internal-app',
        description: 'Internal authentication and API services segment.',
      },
      {
        segmentKey: 'backend',
        displayName: 'Backend Segment',
        subnetCidr: '172.28.62.0/24',
        purpose: 'data-tier',
        description: 'Isolated backend data store segment.',
      },
    ],
    targets: [
      {
        targetKey: 'ws-01',
        displayName: 'Workstation',
        targetType: 'linux-host',
        role: 'attacker-workstation',
        imageReference: 'kyji-local/linux-workstation:1.0.0',
        primarySegmentKey: 'clients',
        primaryIp: '172.28.60.10',
        allowedPorts: [],
        resourceLimits: { cpuCores: 0.5, memoryMb: 384, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'gw-01',
        displayName: 'Edge Gateway',
        targetType: 'network-service',
        role: 'gateway',
        imageReference: 'kyji-local/linux-gateway:1.0.0',
        primarySegmentKey: 'clients',
        primaryIp: '172.28.60.2',
        secondarySegmentKey: 'identity',
        secondaryIp: '172.28.61.2',
        multiHomedAuthorized: true,
        allowedPorts: [443],
        resourceLimits: { cpuCores: 0.25, memoryMb: 256, pidsLimit: 64, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'dns-01',
        displayName: 'Directory DNS Host',
        targetType: 'linux-host',
        role: 'dns-server',
        imageReference: 'kyji-local/linux-dns:1.0.0',
        primarySegmentKey: 'identity',
        primaryIp: '172.28.61.53',
        allowedPorts: [53],
        resourceLimits: { cpuCores: 0.25, memoryMb: 256, pidsLimit: 64, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'app-01',
        displayName: 'Auth API Service',
        targetType: 'network-service',
        role: 'app-server',
        imageReference: 'kyji-local/linux-app:1.0.0',
        primarySegmentKey: 'identity',
        primaryIp: '172.28.61.20',
        secondarySegmentKey: 'backend',
        secondaryIp: '172.28.62.20',
        multiHomedAuthorized: true,
        allowedPorts: [8443],
        resourceLimits: { cpuCores: 0.5, memoryMb: 512, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: true,
      },
      {
        targetKey: 'db-01',
        displayName: 'Credential Store DB',
        targetType: 'linux-host',
        role: 'database',
        imageReference: 'kyji-local/linux-db:1.0.0',
        primarySegmentKey: 'backend',
        primaryIp: '172.28.62.30',
        allowedPorts: [5432],
        resourceLimits: { cpuCores: 0.5, memoryMb: 768, pidsLimit: 128, operationTimeoutMs: 30_000, storageMb: null },
        readOnlyRootFs: false,
      },
    ],
    commRules: [
      {
        fromSegmentKey: 'clients',
        toSegmentKey: 'backend',
        protocol: 'any',
        ports: [],
        direction: 'deny-segment',
        description: 'Clients cannot directly reach backend database segment.',
      },
    ],
    limits: {
      maxTargets: 5,
      maxNetworks: 3,
      maxTotalCpuCores: 2.5,
      maxTotalMemoryMb: 2560,
      maxTotalPids: 640,
      operationTimeoutMs: 90_000,
    },
    isolationNotes:
      'Exceeds modest-hardware advisory thresholds (5 targets / 2176 MB target memory). Review host capacity before provisioning.',
  },
];

export const STARTER_ENVIRONMENT_TEMPLATES: readonly EnvironmentTemplate[] = Object.freeze(
  RAW_STARTER_TEMPLATES.map(freezeTemplate),
);

export function listEnvironmentTemplates(): EnvironmentTemplate[] {
  return STARTER_ENVIRONMENT_TEMPLATES.map((t) => ({ ...t }));
}

export function getEnvironmentTemplate(templateId: string): EnvironmentTemplate {
  const found = STARTER_ENVIRONMENT_TEMPLATES.find((t) => t.id === templateId);
  if (!found) {
    throw new EnvironmentError(
      'ENV_TEMPLATE_NOT_FOUND',
      `Environment template "${templateId}" was not found.`,
    );
  }
  return found;
}

export function estimateEnvironmentResources(params: {
  networkCount: number;
  targets: readonly { resourceLimits: { cpuCores: number; memoryMb: number; pidsLimit: number } }[];
  limits?: EnvironmentResourceLimits;
}): EnvironmentResourceEstimate {
  let totalCpuCores = 0;
  let totalMemoryMb = 0;
  let totalPids = 0;

  for (const target of params.targets) {
    totalCpuCores += target.resourceLimits.cpuCores;
    totalMemoryMb += target.resourceLimits.memoryMb;
    totalPids += target.resourceLimits.pidsLimit;
  }

  totalCpuCores = Math.round(totalCpuCores * 100) / 100;
  const warnings: string[] = [];
  const ceilingCpu = params.limits?.maxTotalCpuCores ?? ENVIRONMENT_HARD_CEILINGS.maxTotalCpuCores;
  const ceilingMem = params.limits?.maxTotalMemoryMb ?? ENVIRONMENT_HARD_CEILINGS.maxTotalMemoryMb;
  const ceilingPids = params.limits?.maxTotalPids ?? ENVIRONMENT_HARD_CEILINGS.maxTotalPids;
  const ceilingTargets = params.limits?.maxTargets ?? ENVIRONMENT_HARD_CEILINGS.maxTargetsPerEnvironment;
  const ceilingNetworks = params.limits?.maxNetworks ?? ENVIRONMENT_HARD_CEILINGS.maxNetworksPerEnvironment;

  const withinCeilings =
    params.targets.length <= ceilingTargets &&
    params.networkCount <= ceilingNetworks &&
    totalCpuCores <= ceilingCpu + 1e-9 &&
    totalMemoryMb <= ceilingMem &&
    totalPids <= ceilingPids;

  if (!withinCeilings) {
    warnings.push(
      `Resource allocation exceeds configured ceilings (${totalCpuCores} CPU, ${totalMemoryMb} MB RAM, ${totalPids} PIDs, ${params.targets.length} targets, ${params.networkCount} segments).`,
    );
  }
  if (totalMemoryMb > ENVIRONMENT_HARD_CEILINGS.modestHardwareWarnMemoryMb) {
    warnings.push(
      `Modest-hardware advisory: estimated RAM (${totalMemoryMb} MB) exceeds ${ENVIRONMENT_HARD_CEILINGS.modestHardwareWarnMemoryMb} MB. Consider a smaller template on 8 GB systems.`,
    );
  }
  if (params.targets.length > ENVIRONMENT_HARD_CEILINGS.modestHardwareWarnTargets) {
    warnings.push(
      `Modest-hardware advisory: ${params.targets.length} simultaneous containers may cause contention on low-core laptops.`,
    );
  }

  return {
    targetCount: params.targets.length,
    networkCount: params.networkCount,
    totalCpuCores,
    totalMemoryMb,
    totalPids,
    withinCeilings,
    warnings,
  };
}

/**
 * Checks template readiness strictly WITHOUT auto-pulling any container images.
 */
export async function checkTemplateReadiness(
  templateId: string,
  provider: LabProvider,
): Promise<TemplateReadinessReport> {
  const template = getEnvironmentTemplate(templateId);
  const resourceEstimate = estimateEnvironmentResources({
    networkCount: template.networks.length,
    targets: template.targets,
    limits: template.limits,
  });

  const status = await provider.inspectStatus();
  const blockers: string[] = [];
  const missingImages: string[] = [];
  const imageChecks: TemplateReadinessItem[] = [];

  if (!resourceEstimate.withinCeilings) {
    blockers.push('Template exceeds environment resource ceilings.');
  }

  if (status.availability !== 'available') {
    blockers.push(`Provider "${provider.displayName}" is ${status.availability}: ${status.message}`);
    for (const target of template.targets) {
      imageChecks.push({
        targetKey: target.targetKey,
        imageReference: target.imageReference,
        presentLocally: null,
        detail: 'Skipped local image check because Docker provider is unavailable.',
      });
    }
  } else {
    for (const target of template.targets) {
      try {
        validateImageReference(target.imageReference);
        const inspection = await provider.inspectLocalImage(target.imageReference);
        if (!inspection.presentLocally) {
          missingImages.push(target.imageReference);
          imageChecks.push({
            targetKey: target.targetKey,
            imageReference: target.imageReference,
            presentLocally: false,
            detail:
              inspection.error ??
              'Image not found locally. KYJI CYBERLAB never auto-pulls images.',
          });
        } else {
          imageChecks.push({
            targetKey: target.targetKey,
            imageReference: target.imageReference,
            presentLocally: true,
            detail: inspection.digest
              ? `Available locally (${inspection.digest.slice(0, 19)}).`
              : 'Available locally.',
          });
        }
      } catch (err) {
        missingImages.push(target.imageReference);
        imageChecks.push({
          targetKey: target.targetKey,
          imageReference: target.imageReference,
          presentLocally: false,
          detail: err instanceof Error ? err.message : 'Image inspection failed.',
        });
      }
    }
    if (missingImages.length > 0) {
      blockers.push(
        `${missingImages.length} required image(s) missing locally. Import or build approved images manually — auto-pull is disabled.`,
      );
    }
  }

  return {
    templateId: template.id,
    providerAvailability: status.availability,
    readyToProvision: blockers.length === 0,
    resourceEstimate,
    missingImages: [...new Set(missingImages)],
    imageChecks,
    blockers,
    checkedAt: new Date().toISOString(),
  };
}
