import type { MissionDefinition } from '@shared/contracts/mission';
import { computeMissionContentHash } from './definition-validator';

function definePhase9Mission(body: Omit<MissionDefinition, 'contentSha256'>): MissionDefinition {
  return {
    ...body,
    contentSha256: computeMissionContentHash(body),
  };
}

/**
 * Fourteen Phase 9 validated, strictly data-only missions expanding the starter
 * catalogue from 20 to 34 missions across all 17 categories, 4 difficulty tiers
 * (including `expert`), all 4 operational perspectives, and 4 connected
 * Adversary–Defender campaigns.
 */
export const PHASE9_MISSIONS: readonly MissionDefinition[] = [
  /* ------------------------------------------------------------------------ */
  /* 21. Linux Hardening & Least-Privilege Audit (linux-security)             */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-linux-hardening-audit',
    version: '1.0.0',
    title: 'Linux Host Hardening & Capability Audit',
    shortDescription:
      'Audit systemd unit sandboxing, SUID binaries, and non-root execution controls on a production Linux application host.',
    scenarioNarrative:
      'Meridian BioSystems is migrating a genomics pipeline API onto an internal Linux host. Review the exported system configuration snapshot to pinpoint the excessive SUID binary, enforce systemd service isolation, and record the compliant least-privilege service account.',
    category: 'linux-security',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Identify unnecessary SUID root binaries that create local privilege escalation paths.',
      'Apply systemd hardening directives (NoNewPrivileges, ProtectSystem, CapabilityBoundingSet).',
      'Verify dedicated non-root UID assignment for internal network daemons.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-linux-suid',
        title: 'Flag Risky SUID Escalation Vector',
        description: 'Review the host binary permission inventory and select the dangerous SUID misconfiguration.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt: 'Which binary permission entry introduces an immediate local privilege-escalation path?',
          fixture: {
            label: 'Linux Host Security Posture Snapshot (bio-api-01)',
            disclaimer: 'Controlled Phase 9 training dataset — offline host hardening baseline.',
            format: 'config-text',
            content: [
              'host: bio-api-01.internal',
              'service_user: svc-genomics (uid=984, shell=/usr/sbin/nologin)',
              'suid_scan:',
              '  -rwsr-xr-x root:root /usr/bin/passwd',
              '  -rwsr-xr-x root:root /usr/bin/python3.12',
              '  -rwxr-xr-x root:root /usr/bin/systemctl',
              'systemd_unit: NoNewPrivileges=no, ProtectSystem=false, PrivateTmp=yes',
            ].join('\n'),
          },
          options: [
            { id: 'opt-passwd', label: '/usr/bin/passwd owned by root with standard SUID bit' },
            { id: 'opt-python-suid', label: '/usr/bin/python3.12 carrying SUID root permissions (-rwsr-xr-x)' },
            { id: 'opt-privtmp', label: 'PrivateTmp=yes in the service unit file' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-python-suid' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-linux-suid',
            evidenceType: 'challenge-submission',
            description: 'Identified SUID Python interpreter privilege escalation hazard.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-linux-systemd',
        title: 'Remediate Systemd Unit Sandboxing',
        description: 'Enter the exact systemd directives and service account required to harden bio-api.service.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-linux-suid'],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Specify the hardened systemd directives and service account name from the baseline.',
          fields: [
            { key: 'noNewPrivileges', label: 'NoNewPrivileges setting', inputKind: 'text', placeholder: 'yes' },
            { key: 'protectSystem', label: 'ProtectSystem setting', inputKind: 'text', placeholder: 'strict' },
            { key: 'serviceUser', label: 'Service account', inputKind: 'text', placeholder: 'svc-...' },
          ],
        },
        validation: {
          validatorType: 'structured-data-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'structured-kv',
              expected: {
                noNewPrivileges: { match: 'case-insensitive', value: 'yes' },
                protectSystem: { match: 'case-insensitive', value: 'strict' },
                serviceUser: { match: 'exact', value: 'svc-genomics' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-linux-systemd',
            evidenceType: 'challenge-submission',
            description: 'Recorded compliant systemd sandboxing configuration.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-linux-1',
        objectiveId: 'obj-linux-suid',
        level: 1,
        title: 'Interpreter SUID risk',
        content: 'Any general-purpose scripting runtime with SUID root allows an unprivileged caller to spawn a root shell.',
        scorePenalty: 5,
      },
      {
        id: 'hint-linux-2',
        objectiveId: 'obj-linux-systemd',
        level: 1,
        title: 'Strict systemd defaults',
        content: 'Use NoNewPrivileges=yes and ProtectSystem=strict alongside svc-genomics.',
        scorePenalty: 10,
      },
    ],
    scoringRules: {
      maxScore: 110,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 20,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Systems Team',
    source: 'kyji-bundled',
    perspective: 'defender',
    organisationName: 'Meridian BioSystems',
  }),

  /* ------------------------------------------------------------------------ */
  /* 22. Active Directory & VM Boundary Audit (active-directory)              */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-windows-ad-trust-audit',
    version: '1.0.0',
    title: 'Active Directory Delegation & VM Boundary Audit',
    shortDescription:
      'Audit unconstrained Kerberos delegation and verify Hyper-V / VirtualBox VM host isolation requirements for Windows AD labs.',
    scenarioNarrative:
      'Cairn Logistics operates an internal Windows Active Directory forest requiring domain controller segmentation testing. Audit the exported Kerberos delegation posture, pinpoint the Tier-0 escalation path, and confirm the correct hypervisor isolation policy (Windows AD domain controllers require Hyper-V or VirtualBox VMs locally rather than Linux Docker containers).',
    category: 'active-directory',
    difficulty: 'advanced',
    estimatedMinutes: 20,
    learningObjectives: [
      'Spot unconstrained Kerberos delegation risks on non-DC member servers.',
      'Differentiate Tier-0 domain controller identity paths from Tier-1 application hosts.',
      'Validate Hyper-V / VirtualBox VM requirements for genuine Windows Active Directory labs.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-ad-delegation',
        title: 'Identify Kerberos Delegation Exposure',
        description: 'Inspect the AD computer object export and select the risky delegation configuration.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt: 'Which Active Directory computer attribute permits capture of forwarding TGT credentials across the forest?',
          fixture: {
            label: 'AD Tiered Asset & Delegation Export (CAIRN.LOCAL)',
            disclaimer:
              'Controlled Phase 9 dataset. Windows AD domain controller labs require Hyper-V or VirtualBox VMs; Docker containers execute Linux targets only.',
            format: 'config-text',
            content: [
              'DC01.cairn.local | OU=Domain Controllers | Tier-0 | ProtectedUsers: enforced',
              'WEB-GW02.cairn.local | OU=MemberServers | TrustedForDelegation: TRUE (Unconstrained)',
              'SQL01.cairn.local | OU=Tier1Data | ConstrainedDelegation: MSSQLSvc/sql01:1433 only',
              'hypervisor_policy: Windows AD DC ranges require Hyper-V internal vSwitch or VirtualBox Host-Only/Internal VM isolation',
            ].join('\n'),
          },
          options: [
            { id: 'opt-protected-users', label: 'ProtectedUsers group enforced on DC01' },
            { id: 'opt-unconstrained', label: 'WEB-GW02 TrustedForDelegation: TRUE (Unconstrained Kerberos Delegation)' },
            { id: 'opt-constrained', label: 'SQL01 scoped constrained delegation to MSSQLSvc only' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-unconstrained' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-ad-delegation',
            evidenceType: 'challenge-submission',
            description: 'Flagged unconstrained Kerberos delegation exposure on Tier-1 server.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-ad-vm-boundary',
        title: 'Confirm Hypervisor Provisioning Requirement',
        description: 'Document why live Windows AD domain controller testing uses Hyper-V / VirtualBox rather than Linux Docker.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-ad-delegation'],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'text-answer',
          prompt: 'State which local virtualization providers support genuine Windows AD domain controller labs and why Linux Docker cannot emulate them natively.',
          maxTextLength: 320,
        },
        validation: {
          validatorType: 'text-response-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'text-token-match',
              requiredTokens: ['hyper-v', 'virtualbox', 'linux'],
              caseSensitive: false,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-ad-vm',
            evidenceType: 'challenge-submission',
            description: 'Recorded honest VM boundary documentation for Windows AD.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-ad-1',
        objectiveId: 'obj-ad-delegation',
        level: 1,
        title: 'TGT caching hazard',
        content: 'Unconstrained delegation caches incoming user TGTs in LSASS memory on any compromised member server.',
        scorePenalty: 5,
      },
      {
        id: 'hint-ad-2',
        objectiveId: 'obj-ad-vm-boundary',
        level: 1,
        title: 'Honest virtualization boundaries',
        content: 'Include Hyper-V, VirtualBox, and explain Docker executes Linux containers rather than Windows NT kernels.',
        scorePenalty: 10,
      },
    ],
    scoringRules: {
      maxScore: 120,
      passingScore: 80,
      minScoreFloor: 0,
      hintPenaltyCap: 20,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Identity & AD Team',
    source: 'kyji-bundled',
    perspective: 'defender',
    organisationName: 'Cairn Logistics',
  }),

  /* ------------------------------------------------------------------------ */
  /* 23. IAM Privilege Audit (identity-access)                                */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-iam-privilege-audit',
    version: '1.0.0',
    title: 'Identity Federation & Token Scope Audit',
    shortDescription:
      'Audit OAuth/OIDC client claims, wildcard scopes, and stale service principal credentials across enterprise SSO.',
    scenarioNarrative:
      'Solstice Health Systems integrated an internal billing service with corporate SSO. Review the client registration manifest and authentication trace to isolate every privilege violation before rotating compromised tokens.',
    category: 'identity-access',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Spot wildcard OIDC scopes and long-lived static secrets.',
      'Enforce short-lived access tokens paired with audience (`aud`) validation.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-iam-multicheck',
        title: 'Select All Identity Policy Violations',
        description: 'Inspect the OIDC client manifest and select every non-compliant setting.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 80,
        allowSkip: false,
        interaction: {
          interactionType: 'multi-choice',
          prompt: 'Which settings violate least-privilege OIDC federation policy?',
          fixture: {
            label: 'OIDC Client Registration (billing-portal-prod)',
            disclaimer: 'Controlled Phase 9 identity dataset.',
            format: 'config-text',
            content: [
              'client_id: billing-portal-prod',
              'allowed_scopes: ["openid", "profile", "admin:*"]',
              'validate_aud_claim: false',
              'pkce_required: true',
              'refresh_token_ttl_days: 365',
            ].join('\n'),
          },
          options: [
            { id: 'opt-wildcard-scope', label: 'allowed_scopes includes admin:*' },
            { id: 'opt-skip-aud', label: 'validate_aud_claim set to false' },
            { id: 'opt-pkce', label: 'pkce_required set to true' },
            { id: 'opt-long-refresh', label: 'refresh_token_ttl_days set to 365 without rotation' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'multi-choice-set',
              expectedOptionIds: ['opt-wildcard-scope', 'opt-skip-aud', 'opt-long-refresh'],
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-iam-findings',
            evidenceType: 'challenge-submission',
            description: 'Flagged wildcard scopes, missing audience verification, and year-long refresh tokens.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-iam-1',
        objectiveId: 'obj-iam-multicheck',
        level: 1,
        title: 'PKCE is defensive',
        content: 'PKCE protects authorization code exchanges; the other three entries weaken token scoping and lifetime controls.',
        scorePenalty: 10,
      },
    ],
    scoringRules: {
      maxScore: 90,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Identity & AD Team',
    source: 'kyji-bundled',
    perspective: 'defender',
    organisationName: 'Solstice Health Systems',
  }),

  /* ------------------------------------------------------------------------ */
  /* 24. CAMPAIGN 1 STAGE 1: Operation Ledger Breach — Adversary (docker-lab) */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-ledger-adv',
    version: '1.0.0',
    title: 'Campaign I · Ledger Breach (Stage 1: Adversary)',
    shortDescription:
      'Execute scoped network discovery and service enumeration against Northbridge Financial’s internal staging subnet.',
    scenarioNarrative:
      'As the authorized red-team operator assessing Northbridge Financial Operations, verify the isolated staging lab invariants, execute real network-discovery and service-enumeration tool runs via the Execution Broker, and confirm exposed endpoints to hand off telemetry into Stage 2.',
    category: 'offensive-security',
    difficulty: 'intermediate',
    estimatedMinutes: 20,
    learningObjectives: [
      'Validate isolated staging CIDR containment prior to active scanning.',
      'Execute broker-approved discovery and service enumeration inside a scoped Docker lab.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'operations'],
    prerequisites: [],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.31.10.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: false,
      publishedPorts: [],
      expectedEnvironmentState: 'running',
      targets: [
        {
          role: 'app-server',
          name: 'ledger-api-01',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '172.31.10.10',
          allowedPorts: [8080, 5432],
          resourceLimits: {
            memoryMb: 256,
            cpuCores: 0.5,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          readOnlyRootFs: false,
        },
      ],
    },
    objectives: [
      {
        id: 'obj-c1-adv-lab',
        title: 'Verify Scoped Staging Lab Isolation',
        description: 'Start the staging lab and verify network containment.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'lab-state-check',
          prompt: 'Verify the running isolated Docker lab state via main-process inspection.',
        },
        validation: {
          validatorType: 'lab-hardening-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'trusted-lab-metadata',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-lab-hardening-check',
              requireInternalNetwork: true,
              requireCapDropAll: true,
              requireNoNewPrivileges: true,
              requireReadOnlyRootFs: false,
              requireLoopbackPortsOnly: true,
              requireRunningState: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c1-adv-lab',
            evidenceType: 'lab-inspection',
            description: 'Trusted range metadata verifying internal subnet containment.',
            requiredTrustClass: 'trusted-lab-metadata',
          },
        ],
      },
      {
        id: 'obj-c1-adv-disc',
        title: 'Execute Network Discovery Run',
        description: 'Run network-discovery inside Offensive Security / Network Analysis against 172.31.10.10.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-c1-adv-lab'],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt: 'Confirm a persisted completed network-discovery operational run with evidence records.',
        },
        validation: {
          validatorType: 'operation-evidence-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'tool-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-operation-evidence-check',
              requiredToolId: 'network-discovery',
              requireCompletedStatus: true,
              requireEvidenceRecord: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c1-adv-disc',
            evidenceType: 'structured-observation',
            description: 'SHA-256 operational evidence from brokered discovery run.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-c1-adv-1',
        objectiveId: 'obj-c1-adv-disc',
        level: 1,
        title: 'Use Offensive Security workspace',
        content: 'Launch the Mission Lab in Lab Manager first, then open Offensive Security and submit an approved network-discovery job targeting the lab IP.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 15,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: true,
    },
    resetPolicy: 'preserve-history-clean-lab',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'adversary',
    campaignId: 'campaign-ledger-breach',
    campaignStage: 1,
    linkedFollowUpMissionId: 'mission-campaign-ledger-def',
    organisationName: 'Northbridge Financial Operations',
    intelligencePackage: {
      organisation: 'Northbridge Financial Operations',
      department: 'Settlement & Treasury Engineering',
      targetSystems: ['ledger-api-01 (172.31.10.10)'],
      networkSegments: ['172.31.10.0/24 staging-internal'],
      operationalConstraints: ['Internal bridge only; zero internet egress', 'Broker approval required for all scans'],
      briefRef: 'CMP-01-LEDGER',
    },
  }),

  /* ------------------------------------------------------------------------ */
  /* 25. CAMPAIGN 1 STAGE 2: Operation Ledger Breach — Defender               */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-ledger-def',
    version: '1.0.0',
    title: 'Campaign I · Ledger Breach (Stage 2: Defender)',
    shortDescription:
      'Correlate reconnaissance sweeps against Northbridge’s settlement API and classify the primary attack vector.',
    scenarioNarrative:
      'Following Stage 1 reconnaissance telemetry (or the controlled Stage 2 response dataset when run standalone), reconstruct the scan timeline across Northbridge’s settlement subnet, pinpoint the attacker source IP and targeted port, and recommend the precise network containment rule.',
    category: 'defensive-investigation',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Trace east-west port enumeration footprints back to a compromised bastion IP.',
      'Select surgical network ACL containment without breaking legitimate treasury traffic.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-c1-def-correlate',
        title: 'Extract Reconnaissance IOCs & Target Port',
        description: 'Inspect the Stage 2 event stream and record the scanning host and targeted application port.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the scanner source IP and targeted non-standard treasury API port.',
          fixture: {
            label: 'Stage 2 Telemetry Corroboration Dataset (CMP-01)',
            disclaimer:
              'Controlled Phase 9 Stage 2 dataset; pairs with live Stage 1 lab events in Campaign Overview when Stage 1 is completed.',
            format: 'json-lines',
            content: [
              '{"ts":"2026-06-11T08:01:02Z","src":"172.31.10.22","dst":"172.31.10.10","port":8080,"event":"syn_probe"}',
              '{"ts":"2026-06-11T08:01:04Z","src":"172.31.10.22","dst":"172.31.10.10","port":5432,"event":"syn_probe"}',
              '{"ts":"2026-06-11T08:01:18Z","src":"172.31.10.22","dst":"172.31.10.10","port":8080,"event":"http_debug_enum","path":"/actuator/env"}',
            ].join('\n'),
          },
          fields: [
            { key: 'scannerIp', label: 'Scanner source IP', inputKind: 'text', placeholder: '172.31.10.x' },
            { key: 'apiPort', label: 'Targeted API port', inputKind: 'number', placeholder: '8080' },
          ],
        },
        validation: {
          validatorType: 'structured-data-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'structured-kv',
              expected: {
                scannerIp: { match: 'exact', value: '172.31.10.22' },
                apiPort: { match: 'number-exact', value: 8080 },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c1-def-ioc',
            evidenceType: 'challenge-submission',
            description: 'Recorded attacker IP and abused management port.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-c1-def-contain',
        title: 'Choose Primary Containment Action',
        description: 'Select the lowest-collateral remediation step.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-c1-def-correlate'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt: 'Which action halts unauthorized Spring Boot Actuator enumeration immediately?',
          options: [
            { id: 'opt-disable-actuator', label: 'Disable /actuator/env exposure and isolate 172.31.10.22 at segment firewall' },
            { id: 'opt-drop-db', label: 'Delete the PostgreSQL database volume' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-disable-actuator' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c1-def-contain',
            evidenceType: 'challenge-submission',
            description: 'Verified bounded remediation selection.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-c1-def-1',
        objectiveId: 'obj-c1-def-correlate',
        level: 1,
        title: 'Trace the /actuator/env request',
        content: 'Check the third JSON line for the exact source IP and port.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 15,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'defender',
    campaignId: 'campaign-ledger-breach',
    campaignStage: 2,
    organisationName: 'Northbridge Financial Operations',
  }),

  /* ------------------------------------------------------------------------ */
  /* 26. CAMPAIGN 2 STAGE 1: Operation Broken Trust — Adversary (docker-lab)  */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-broken-trust-adv',
    version: '1.0.0',
    title: 'Campaign II · Broken Trust (Stage 1: Adversary)',
    shortDescription:
      'Inspect HTTP headers and web security posture on Kestrel Clearing House’s internal portal.',
    scenarioNarrative:
      'Assess the edge web application inside Kestrel Clearing House’s isolated range by running brokered HTTP inspection and web-security checks.',
    category: 'web-security',
    difficulty: 'advanced',
    estimatedMinutes: 25,
    learningObjectives: [
      'Execute scoped HTTP inspection and web security checks inside Docker isolation.',
      'Capture SHA-256 evidenced header gaps for downstream blue-team hardening.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'operations'],
    prerequisites: [],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.31.20.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: false,
      publishedPorts: [],
      expectedEnvironmentState: 'running',
      targets: [
        {
          role: 'web-server',
          name: 'kestrel-web-01',
          targetType: 'container',
          imageReference: 'nginx:1.27-alpine',
          ipAddress: '172.31.20.10',
          allowedPorts: [80],
          resourceLimits: {
            memoryMb: 256,
            cpuCores: 0.5,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          readOnlyRootFs: false,
        },
      ],
    },
    objectives: [
      {
        id: 'obj-c2-adv-lab',
        title: 'Verify Edge Web Lab Containment',
        description: 'Confirm Kestrel’s isolated staging network is running safely.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'lab-state-check',
          prompt: 'Verify running state and isolated subnet enforcement for the lab.',
        },
        validation: {
          validatorType: 'lab-hardening-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'trusted-lab-metadata',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-lab-hardening-check',
              requireInternalNetwork: true,
              requireCapDropAll: true,
              requireNoNewPrivileges: true,
              requireReadOnlyRootFs: false,
              requireLoopbackPortsOnly: true,
              requireRunningState: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c2-adv-lab',
            evidenceType: 'lab-inspection',
            description: 'Verified Kestrel isolated web lab state.',
            requiredTrustClass: 'trusted-lab-metadata',
          },
        ],
      },
      {
        id: 'obj-c2-adv-webcheck',
        title: 'Run Web Security Check',
        description: 'Run a broker-approved web-security-check against 172.31.20.10.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-c2-adv-lab'],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt: 'Verify completed web-security-check operational evidence.',
        },
        validation: {
          validatorType: 'operation-evidence-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'tool-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-operation-evidence-check',
              requiredToolId: 'web-security-check',
              requireCompletedStatus: true,
              requireEvidenceRecord: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c2-adv-web',
            evidenceType: 'structured-observation',
            description: 'Completed web security check record.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-c2-adv-1',
        objectiveId: 'obj-c2-adv-webcheck',
        level: 1,
        title: 'Target port 80 inside the lab',
        content: 'Run web-security-check against 172.31.20.10 on port 80 from Offensive Security after provisioning.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 15,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: true,
    },
    resetPolicy: 'preserve-history-clean-lab',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'adversary',
    campaignId: 'campaign-broken-trust',
    campaignStage: 1,
    linkedFollowUpMissionId: 'mission-campaign-broken-trust-def',
    organisationName: 'Kestrel Clearing House',
  }),

  /* ------------------------------------------------------------------------ */
  /* 27. CAMPAIGN 2 STAGE 2: Operation Broken Trust — Defender (windows-sec)  */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-broken-trust-def',
    version: '1.0.0',
    title: 'Campaign II · Broken Trust (Stage 2: Defender)',
    shortDescription:
      'Trace post-exploitation Windows service account abuse and WinRM lateral pivot following web edge exposure.',
    scenarioNarrative:
      'Web portal reconnaissance led to credential reuse against an internal Windows application server via WinRM. Analyze the Windows Security & PowerShell telemetry dataset to identify Event IDs confirming remote lateral execution and service persistence.',
    category: 'windows-security',
    difficulty: 'advanced',
    estimatedMinutes: 20,
    learningObjectives: [
      'Correlate Windows Event ID 4624 Type 3 network logons with Event ID 4104 ScriptBlock logging.',
      'Detect malicious Windows service installation via Event ID 7045.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-c2-def-win-events',
        title: 'Pinpoint Lateral & Persistence Event IDs',
        description: 'Inspect the Windows event extract and identify the logon type and service creation Event ID.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 70,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the Windows Event ID for new service installation and suspicious service binary path.',
          fixture: {
            label: 'Windows Security & System Event Extract (KESTREL-APP03)',
            disclaimer: 'Controlled Phase 9 Stage 2 Windows telemetry dataset (no live Windows kernel emulation).',
            format: 'config-text',
            content: [
              'EventID=4624 | LogonType=3 | Account=svc_portal | Source=172.31.20.10 | Process=wsmprovhost.exe',
              'EventID=4104 | ScriptBlock=Invoke-CimMethod Win32_Process | Account=svc_portal',
              'EventID=7045 | ServiceName=KestrelHealthSync | ImagePath=C:\\ProgramData\\tmp\\sync_agent.exe',
            ].join('\n'),
          },
          fields: [
            { key: 'serviceEventId', label: 'Service Creation Event ID', inputKind: 'number', placeholder: '7045' },
            { key: 'logonType', label: 'Network Logon Type', inputKind: 'number', placeholder: '3' },
            { key: 'accountName', label: 'Compromised Account', inputKind: 'text', placeholder: 'svc_...' },
          ],
        },
        validation: {
          validatorType: 'structured-data-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'structured-kv',
              expected: {
                serviceEventId: { match: 'number-exact', value: 7045 },
                logonType: { match: 'number-exact', value: 3 },
                accountName: { match: 'exact', value: 'svc_portal' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c2-def-win',
            evidenceType: 'challenge-submission',
            description: 'Identified Windows Event ID 7045, LogonType 3, and compromised account.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-c2-def-1',
        objectiveId: 'obj-c2-def-win-events',
        level: 1,
        title: 'Service Control Manager Event ID',
        content: 'EventID 7045 in the System log records new Windows services.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 80,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'defender',
    campaignId: 'campaign-broken-trust',
    campaignStage: 2,
    organisationName: 'Kestrel Clearing House',
  }),

  /* ------------------------------------------------------------------------ */
  /* 28. CAMPAIGN 3 STAGE 1: Corporate Shadow — Adversary (enterprise, expert)*/
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-corporate-shadow-adv',
    version: '1.0.0',
    title: 'Campaign III · Corporate Shadow (Stage 1: Adversary)',
    shortDescription:
      'Enumerate Halcyon Energy Grid’s segmented multi-host DMZ-to-App path and validate optional Phase 7 multi-host topology.',
    scenarioNarrative:
      'Halcyon Energy Grid’s regional telemetry cluster separates a reverse-proxy DMZ from internal application workers. Verify your controlled range, execute service enumeration, and optionally validate a linked Phase 7 multi-host environment topology.',
    category: 'enterprise-security',
    difficulty: 'expert',
    estimatedMinutes: 30,
    learningObjectives: [
      'Audit multi-segment enterprise DMZ boundaries prior to authorized testing.',
      'Execute service-enumeration inside a verified range and cross-check multi-host topology.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'operations', 'environments'],
    prerequisites: [],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.31.30.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: false,
      publishedPorts: [],
      expectedEnvironmentState: 'running',
      targets: [
        {
          role: 'gateway',
          name: 'halcyon-dmz-proxy',
          targetType: 'container',
          imageReference: 'nginx:1.27-alpine',
          ipAddress: '172.31.30.10',
          allowedPorts: [80, 443],
          resourceLimits: {
            memoryMb: 256,
            cpuCores: 0.5,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          readOnlyRootFs: false,
        },
        {
          role: 'app-server',
          name: 'halcyon-worker-01',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '172.31.30.20',
          allowedPorts: [8080],
          resourceLimits: {
            memoryMb: 256,
            cpuCores: 0.5,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          readOnlyRootFs: false,
        },
      ],
    },
    objectives: [
      {
        id: 'obj-c3-adv-lab',
        title: 'Verify Enterprise Lab Isolation',
        description: 'Ensure the Halcyon Energy Grid range runs in isolated internal mode.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'lab-state-check',
          prompt: 'Verify running isolated Docker lab metadata.',
        },
        validation: {
          validatorType: 'lab-hardening-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'trusted-lab-metadata',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-lab-hardening-check',
              requireInternalNetwork: true,
              requireCapDropAll: true,
              requireNoNewPrivileges: true,
              requireReadOnlyRootFs: false,
              requireLoopbackPortsOnly: true,
              requireRunningState: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c3-adv-lab',
            evidenceType: 'lab-inspection',
            description: 'Verified multi-target isolated lab posture.',
            requiredTrustClass: 'trusted-lab-metadata',
          },
        ],
      },
      {
        id: 'obj-c3-adv-enum',
        title: 'Execute Service Enumeration',
        description: 'Enumerate exposed services on halcyon-dmz-proxy (172.31.30.10).',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-c3-adv-lab'],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt: 'Confirm a persisted completed service-enumeration run with evidence.',
        },
        validation: {
          validatorType: 'operation-evidence-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'tool-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-operation-evidence-check',
              requiredToolId: 'service-enumeration',
              requireCompletedStatus: true,
              requireEvidenceRecord: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c3-adv-enum',
            evidenceType: 'structured-observation',
            description: 'Broker-verified service enumeration output.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
      {
        id: 'obj-c3-adv-topo',
        title: 'Verify Multi-Host Environment Topology (Optional Phase 7 Link)',
        description: 'Attach or verify a Phase 7 multi-host environment with at least 1 active network segment and 1 running target.',
        kind: 'secondary',
        order: 3,
        dependsOn: ['obj-c3-adv-lab'],
        points: 20,
        allowSkip: true,
        interaction: {
          interactionType: 'environment-topology-check',
          prompt: 'Verify persisted Phase 7 multi-host environment state in SQLite.',
        },
        validation: {
          validatorType: 'environment-topology-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'trusted-lab-metadata',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-environment-topology-check',
              requireMinNetworks: 1,
              requireMinRunningTargets: 1,
              requireVerifiedTopology: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [],
      },
    ],
    hints: [
      {
        id: 'hint-c3-adv-1',
        objectiveId: 'obj-c3-adv-enum',
        level: 1,
        title: 'Run service-enumeration via Offensive Security',
        content: 'Target 172.31.30.10 with service-enumeration once the lab targets are running.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 130,
      passingScore: 90,
      minScoreFloor: 0,
      hintPenaltyCap: 20,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: true,
    },
    resetPolicy: 'preserve-history-clean-lab',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'adversary',
    campaignId: 'campaign-corporate-shadow',
    campaignStage: 1,
    linkedFollowUpMissionId: 'mission-campaign-corporate-shadow-def',
    organisationName: 'Halcyon Energy Grid',
    environmentTemplateId: 'tpl-corporate-multihost-v1',
  }),

  /* ------------------------------------------------------------------------ */
  /* 29. CAMPAIGN 3 STAGE 2: Corporate Shadow — Defender (IR, expert)         */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-corporate-shadow-def',
    version: '1.0.0',
    title: 'Campaign III · Corporate Shadow (Stage 2: Defender)',
    shortDescription:
      'Execute post-compromise forensic correlation, preserve evidence SHA-256 chain of custody, and verify containment sequencing.',
    scenarioNarrative:
      'An intrusion into Halcyon Energy Grid bridged from the DMZ reverse proxy into internal worker telemetry. Analyze the preserved dual-timestamp evidence log, establish the root pivot point, and optionally cross-verify a live Phase 8 Digital Forensics case.',
    category: 'incident-response',
    difficulty: 'expert',
    estimatedMinutes: 30,
    learningObjectives: [
      'Separate confirmed proxy-pivot timestamps from ambiguous local syslogs.',
      'Cross-verify preserved SHA-256 evidence records, IOC matches, and forensic findings.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: ['forensics'],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-c3-def-pivot',
        title: 'Establish Pivot Sequence & Root Account',
        description: 'Inspect the dual-timestamp IR log and identify the bridged service account and target host.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 80,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the bridged target IP and leaked internal secret key identifier.',
          fixture: {
            label: 'Halcyon IR Timeline Extract (CMP-03)',
            disclaimer: 'Controlled Phase 9 Stage 2 IR dataset; augments Stage 1 persisted telemetry when run in sequence.',
            format: 'json-lines',
            content: [
              '{"ts_utc":"2026-07-03T14:10:01Z","host":"halcyon-dmz-proxy","msg":"upstream_ssrf -> http://172.31.30.20:8080/internal/keys"}',
              '{"ts_utc":"2026-07-03T14:10:03Z","host":"halcyon-worker-01","target_ip":"172.31.30.20","leaked_key":"HALCYON_TELEMETRY_SIGNING_V2"}',
              '{"ts_local":"Jul 03 14:11:09 halcyon-worker-01 (tz_unknown)","msg":"outbound_attempt blocked by allowInternet=false policy"}',
            ].join('\n'),
          },
          fields: [
            { key: 'targetIp', label: 'Internal worker target IP', inputKind: 'text', placeholder: '172.31.30.x' },
            { key: 'leakedKeyId', label: 'Exposed key identifier', inputKind: 'text', placeholder: 'HALCYON_...' },
          ],
        },
        validation: {
          validatorType: 'structured-data-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'structured-kv',
              expected: {
                targetIp: { match: 'exact', value: '172.31.30.20' },
                leakedKeyId: { match: 'exact', value: 'HALCYON_TELEMETRY_SIGNING_V2' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c3-def-pivot',
            evidenceType: 'challenge-submission',
            description: 'Verified SSRF pivot target and compromised key identifier.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-c3-def-forensic-case',
        title: 'Cross-Verify Digital Forensics Case Integrity (Optional Phase 8 Link)',
        description: 'Open Digital Forensics, preserve at least 1 evidence item with verified integrity, and record 1 finding.',
        kind: 'secondary',
        order: 2,
        dependsOn: [],
        points: 20,
        allowSkip: true,
        interaction: {
          interactionType: 'forensic-case-check',
          prompt: 'Verify persisted Digital Forensics case integrity and analyst findings in SQLite.',
        },
        validation: {
          validatorType: 'forensic-case-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'defensive-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-forensic-case-check',
              requireMinEvidence: 1,
              requireVerifiedIntegrity: true,
              requireMinFindings: 1,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [],
      },
    ],
    hints: [
      {
        id: 'hint-c3-def-1',
        objectiveId: 'obj-c3-def-pivot',
        level: 1,
        title: 'Inspect the SSRF upstream request',
        content: 'Look at line 2 of the JSON stream for `target_ip` and `leaked_key`.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 15,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'defender',
    campaignId: 'campaign-corporate-shadow',
    campaignStage: 2,
    organisationName: 'Halcyon Energy Grid',
    environmentTemplateId: 'tpl-corporate-multihost-v1',
  }),

  /* ------------------------------------------------------------------------ */
  /* 30. CAMPAIGN 4 STAGE 1: Operation Red Vault — Adversary (docker-lab)     */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-red-vault-adv',
    version: '1.0.0',
    title: 'Campaign IV · Red Vault (Stage 1: Adversary)',
    shortDescription:
      'Execute scoped DNS inspection against Vanguard Defence Holdings’ internal resolver.',
    scenarioNarrative:
      'Audit internal DNS resolution and service exposure within Vanguard Defence Holdings’ isolated vault network before handing discovery telemetry to Stage 2 defenders.',
    category: 'offensive-security',
    difficulty: 'expert',
    estimatedMinutes: 25,
    learningObjectives: [
      'Confirm hardened read-only rootfs and internal-only DNS resolver isolation.',
      'Execute broker-approved dns-inspection inside an isolated Docker segment.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'operations'],
    prerequisites: [],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.31.40.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: false,
      publishedPorts: [],
      expectedEnvironmentState: 'running',
      targets: [
        {
          role: 'dns-server',
          name: 'vault-dns-01',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '172.31.40.10',
          allowedPorts: [53],
          resourceLimits: {
            memoryMb: 256,
            cpuCores: 0.5,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          readOnlyRootFs: false,
        },
      ],
    },
    objectives: [
      {
        id: 'obj-c4-adv-lab',
        title: 'Verify Vault Lab Isolation',
        description: 'Confirm isolated bridge and least-privilege flags on vault-dns-01.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'lab-state-check',
          prompt: 'Verify running vault lab metadata.',
        },
        validation: {
          validatorType: 'lab-hardening-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'trusted-lab-metadata',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-lab-hardening-check',
              requireInternalNetwork: true,
              requireCapDropAll: true,
              requireNoNewPrivileges: true,
              requireReadOnlyRootFs: false,
              requireLoopbackPortsOnly: true,
              requireRunningState: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c4-adv-lab',
            evidenceType: 'lab-inspection',
            description: 'Verified Vault DNS isolated lab metadata.',
            requiredTrustClass: 'trusted-lab-metadata',
          },
        ],
      },
      {
        id: 'obj-c4-adv-dns',
        title: 'Execute DNS Inspection Run',
        description: 'Run dns-inspection against 172.31.40.10 inside Offensive Security / Network Analysis.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-c4-adv-lab'],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt: 'Verify persisted dns-inspection run completion and evidence.',
        },
        validation: {
          validatorType: 'operation-evidence-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'tool-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-operation-evidence-check',
              requiredToolId: 'dns-inspection',
              requireCompletedStatus: true,
              requireEvidenceRecord: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c4-adv-dns',
            evidenceType: 'structured-observation',
            description: 'Broker-recorded DNS inspection evidence.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-c4-adv-1',
        objectiveId: 'obj-c4-adv-dns',
        level: 1,
        title: 'Query local vault resolver',
        content: 'Run dns-inspection targeting 172.31.40.10 after starting the lab.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 15,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: true,
    },
    resetPolicy: 'preserve-history-clean-lab',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'adversary',
    campaignId: 'campaign-red-vault',
    campaignStage: 1,
    linkedFollowUpMissionId: 'mission-campaign-red-vault-def',
    organisationName: 'Vanguard Defence Holdings',
  }),

  /* ------------------------------------------------------------------------ */
  /* 31. CAMPAIGN 4 STAGE 2: Red Vault — Defender (security-fundamentals)     */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-campaign-red-vault-def',
    version: '1.0.0',
    title: 'Campaign IV · Red Vault (Stage 2: Defender)',
    shortDescription:
      'Audit cryptographic custody controls and synthesize Stage 1 exfiltration telemetry into foundational hardening controls.',
    scenarioNarrative:
      'Vanguard Defence Holdings’ audit requires closing the exfiltration and DNS split-horizon leaks uncovered during Stage 1. Verify the failing security control and record the SHA-256 verification principle.',
    category: 'security-fundamentals',
    difficulty: 'expert',
    estimatedMinutes: 20,
    learningObjectives: [
      'Enforce split-horizon DNS isolation on high-trust vault enclaves.',
      'Explain immutable evidence custody using cryptographic SHA-256 digests.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-c4-def-control',
        title: 'Diagnose Enclave DNS Leak',
        description: 'Inspect the vault resolver config and choose the root architectural flaw.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 70,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt: 'Which DNS configuration allowed external resolvers to learn internal vault hostnames?',
          fixture: {
            label: 'Vault Resolver Configuration (vault-dns-01)',
            disclaimer: 'Controlled Phase 9 Stage 2 dataset.',
            format: 'config-text',
            content: [
              'zone: enclave.vanguard.local',
              'allow_axfr: any',
              'forwarders: [8.8.8.8] # forwarded internal.enclave queries upstream when NXDOMAIN locally',
              'dnssec_validation: yes',
            ].join('\n'),
          },
          options: [
            { id: 'opt-dnssec', label: 'dnssec_validation enabled' },
            { id: 'opt-axfr-forward', label: 'Unrestricted AXFR zone transfers combined with forwarding internal domains upstream' },
            { id: 'opt-zone', label: 'Internal zone suffix enclave.vanguard.local' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-axfr-forward' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-c4-def-dns',
            evidenceType: 'challenge-submission',
            description: 'Diagnosed AXFR and internal query forwarding exposure.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-c4-def-1',
        objectiveId: 'obj-c4-def-control',
        level: 1,
        title: 'Check AXFR and forwarders',
        content: 'Unrestricted zone transfers (`allow_axfr: any`) expose every internal DNS record in one request.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 80,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Campaign Team',
    source: 'kyji-bundled',
    perspective: 'defender',
    campaignId: 'campaign-red-vault',
    campaignStage: 2,
    organisationName: 'Vanguard Defence Holdings',
  }),

  /* ------------------------------------------------------------------------ */
  /* 32. Cloud IAM & Cross-Account Trust Boundary (cloud-security)            */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-cloud-iam-trust-boundary',
    version: '1.0.0',
    title: 'Cloud Cross-Account IAM & Metadata Boundary Audit',
    shortDescription:
      'Detect confused-deputy assume-role trust gaps, IMDSv1 SSRF risks, and wildcard KMS decryption permissions.',
    scenarioNarrative:
      'Helios Cloud Platform hosts multi-tenant analytics workloads. Audit the exported IAM trust policy and instance metadata posture to uncover how an SSRF bug could escalate into cross-account key decryption.',
    category: 'cloud-security',
    difficulty: 'advanced',
    estimatedMinutes: 20,
    learningObjectives: [
      'Enforce ExternalId conditions in third-party cross-account IAM trust policies.',
      'Require IMDSv2 session tokens to mitigate SSRF metadata credential theft.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-cloud-iam-multicheck',
        title: 'Flag All Cloud Trust & Metadata Exposures',
        description: 'Review the exported cloud policy manifest and choose every high-risk misconfiguration.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 80,
        allowSkip: false,
        interaction: {
          interactionType: 'multi-choice',
          prompt: 'Select every misconfiguration enabling cross-account escalation or metadata theft.',
          fixture: {
            label: 'Cloud Workload IAM & Metadata Audit (Helios Analytics)',
            disclaimer: 'Controlled Phase 9 cloud posture dataset.',
            format: 'config-text',
            content: [
              'role: helios-analytics-ingest',
              'trust_policy_principal: "arn:aws:iam::998877665544:root"',
              'trust_policy_external_id: null (MISSING)',
              'kms_action: "kms:Decrypt" on Resource "*"',
              'ec2_metadata_http_tokens: "optional" (IMDSv1 enabled)',
              's3_block_public_access: true',
            ].join('\n'),
          },
          options: [
            { id: 'opt-no-ext-id', label: 'Missing ExternalId on cross-account assume-role trust policy' },
            { id: 'opt-kms-star', label: 'kms:Decrypt granted on Resource "*"' },
            { id: 'opt-imdsv1', label: 'ec2_metadata_http_tokens set to optional (IMDSv1 allowed)' },
            { id: 'opt-s3-block', label: 's3_block_public_access set to true' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'multi-choice-set',
              expectedOptionIds: ['opt-no-ext-id', 'opt-kms-star', 'opt-imdsv1'],
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-cloud-audit',
            evidenceType: 'challenge-submission',
            description: 'Flagged missing ExternalId, wildcard KMS decrypt, and IMDSv1 exposure.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-cloud-1',
        objectiveId: 'obj-cloud-iam-multicheck',
        level: 1,
        title: 'S3 public block is compliant',
        content: 'Enabling s3_block_public_access is secure; select the three trust/KMS/IMDS exposures.',
        scorePenalty: 10,
      },
    ],
    scoringRules: {
      maxScore: 90,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Cloud Security Team',
    source: 'kyji-bundled',
    perspective: 'architect',
    organisationName: 'Helios Cloud Platform',
  }),

  /* ------------------------------------------------------------------------ */
  /* 33. Threat Intelligence Campaign Pivoting (threat-intelligence)          */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-threat-intel-campaign-pivot',
    version: '1.0.0',
    title: 'Diamond Model Infrastructure & IOC Correlation',
    shortDescription:
      'Pivot across C2 domain artifacts, TLS certificate fingerprints, and actor TTPs to avoid false infrastructure attribution.',
    scenarioNarrative:
      'Three regional subsidiaries observed sporadic beacons over 14 days. Correlate the threat intelligence dataset below while carefully separating shared CDN edges from dedicated adversary staging infrastructure.',
    category: 'threat-intelligence',
    difficulty: 'advanced',
    estimatedMinutes: 20,
    learningObjectives: [
      'Avoid false positives on shared CDN IP addresses when building blocking IOCs.',
      'Pivot reliably via dedicated staging TLS SHA-256 fingerprints and unique ASN clusters.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-ti-pivot',
        title: 'Identify High-Confidence Staging Indicator',
        description: 'Inspect the IOC table and extract the dedicated staging domain and certificate fingerprint.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 70,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Provide the dedicated adversary staging domain and non-CDN TLS cert prefix.',
          fixture: {
            label: 'Threat Intel Pivot Extract (Signal-Cluster-09)',
            disclaimer: 'Controlled Phase 9 threat intelligence dataset.',
            format: 'table',
            content: [
              'indicator | classification | context',
              '203.0.113.50 | shared-cdn-edge | serves 1,400 benign SaaS domains (DO NOT IP-BLOCK)',
              'sync-telemetry-edge.example | dedicated-staging | resolves to AS64512 Dedicated VPS, TLS_SPKI=sha256/9f8e7d6c5b4a',
              'updates.vendor-cdn.example | benign-upstream | signed official OS update mirror',
            ].join('\n'),
          },
          fields: [
            { key: 'stagingDomain', label: 'Dedicated staging domain', inputKind: 'text', placeholder: 'sync-...' },
            { key: 'tlsSpki', label: 'TLS SPKI Fingerprint', inputKind: 'text', placeholder: 'sha256/...' },
          ],
        },
        validation: {
          validatorType: 'structured-data-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'structured-kv',
              expected: {
                stagingDomain: { match: 'case-insensitive', value: 'sync-telemetry-edge.example' },
                tlsSpki: { match: 'case-insensitive', value: 'sha256/9f8e7d6c5b4a' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-ti-pivot',
            evidenceType: 'challenge-submission',
            description: 'Isolated non-CDN dedicated staging IOCs.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-ti-1',
        objectiveId: 'obj-ti-pivot',
        level: 1,
        title: 'Filter out shared CDN edges',
        content: 'Use the second table row classified as `dedicated-staging`.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 80,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Threat Intelligence Team',
    source: 'kyji-bundled',
    perspective: 'purple',
    organisationName: 'Aegis Maritime Logistics',
  }),

  /* ------------------------------------------------------------------------ */
  /* 34. Vulnerability Exposure & Architectural Prioritization (sec-arch)     */
  /* ------------------------------------------------------------------------ */
  definePhase9Mission({
    id: 'mission-vuln-assessment-prioritization',
    version: '1.0.0',
    title: 'Enterprise Attack-Surface & Risk Prioritization',
    shortDescription:
      'Prioritize patching across multi-segment systems using reachability, compensating controls, and blast radius rather than raw CVSS scores.',
    scenarioNarrative:
      'Four CVEs landed simultaneously in Horizon Clearing’s emergency change window. Rank which finding poses P0 critical operational risk given real network reachability, authentication barriers, and compensating containment.',
    category: 'security-architecture',
    difficulty: 'expert',
    estimatedMinutes: 20,
    learningObjectives: [
      'Weigh reachability, unauthenticated exposure, and cross-segment pivoting above static CVSS base scores.',
      'Explain compensating isolation controls that reduce practical exploitability.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-arch-rank',
        title: 'Select True P0 Remediation Target',
        description: 'Inspect the four vulnerability dossiers and select the highest operational risk.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt: 'Which vulnerability requires immediate P0 emergency patching first?',
          fixture: {
            label: 'Emergency Vulnerability Change Matrix (Horizon Clearing)',
            disclaimer: 'Controlled Phase 9 architectural risk-triage dataset.',
            format: 'table',
            content: [
              'id | cvss | host | network_exposure | auth_required | compensating_controls',
              'VULN-A | 9.3 | offline-archive-02 | air-gapped VLAN, no ingress | local console root | physical vault lock',
              'VULN-B | 8.8 | dmz-api-gateway | DMZ reachable + dual-homed to internal-app | NONE (unauthenticated RCE) | none on route /v2/upload',
              'VULN-C | 7.5 | internal-metrics-01 | monitoring-only segment | mTLS client cert | read-only rootfs, cap-drop ALL',
            ].join('\n'),
          },
          options: [
            { id: 'opt-vuln-a', label: 'VULN-A (CVSS 9.3 on air-gapped console host)' },
            { id: 'opt-vuln-b', label: 'VULN-B (CVSS 8.8 unauthenticated RCE on exposed dual-homed DMZ gateway)' },
            { id: 'opt-vuln-c', label: 'VULN-C (CVSS 7.5 behind mTLS + read-only rootfs)' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-vuln-b' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-arch-rank',
            evidenceType: 'challenge-submission',
            description: 'Prioritized reachable cross-segment RCE over isolated high-CVSS score.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-arch-rationale',
        title: 'Justify Reachability & Blast-Radius Risk',
        description: 'Summarize why VULN-B outranks VULN-A despite a lower base CVSS score.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-arch-rank'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'text-answer',
          prompt: 'Explain the network reachability, authentication, and multi-homed pivot factors driving P0 urgency.',
          maxTextLength: 320,
        },
        validation: {
          validatorType: 'text-response-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'text-token-match',
              requiredTokens: ['dmz', 'unauthenticated', 'internal'],
              caseSensitive: false,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-arch-rationale',
            evidenceType: 'challenge-submission',
            description: 'Recorded risk prioritization reasoning.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-arch-1',
        objectiveId: 'obj-arch-rank',
        level: 1,
        title: 'Look at network reachability',
        content: 'An unauthenticated RCE exposed in the DMZ that is dual-homed to internal-app provides a direct cross-segment pivot.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
      passingScore: 70,
      minScoreFloor: 0,
      hintPenaltyCap: 15,
      evidenceQualityBonus: 10,
      requireAllPrimaryObjectives: true,
    },
    completionCriteria: {
      requireAllPrimaryObjectives: true,
      minSecondaryObjectives: 0,
      requirePassingScore: true,
      requireVerifiedLabState: false,
    },
    resetPolicy: 'preserve-history-only',
    author: 'KYJI CYBERLAB Architecture Team',
    source: 'kyji-bundled',
    perspective: 'purple',
    organisationName: 'Horizon Clearing',
  }),
];
