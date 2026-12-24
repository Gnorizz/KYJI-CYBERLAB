import type { MissionDefinition } from '@shared/contracts/mission';
import { computeMissionContentHash } from './definition-validator';
import { PHASE9_MISSIONS } from './phase9-missions';

/**
 * Helper that computes the real SHA-256 content integrity hash for a bundled
 * data-only mission definition.
 */
function defineMission(body: Omit<MissionDefinition, 'contentSha256'>): MissionDefinition {
  return {
    ...body,
    contentSha256: computeMissionContentHash(body),
  };
}

/**
 * Six validated Phase 4 starter missions:
 * - Five `fixture-only` missions using explicitly labelled, bounded controlled challenge data.
 * - One `docker-lab` mission integrating with Phase 3 RangeManagerService without auto-pulling
 *   images or auto-provisioning containers.
 *
 * Strictly data-only: zero shell commands, zero executable scripts, zero fake live telemetry.
 */
export const STARTER_MISSIONS: readonly MissionDefinition[] = [
  /* ------------------------------------------------------------------------ */
  /*  1. Introductory Network Isolation Triage (fixture-only)                 */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-intro-isolation-triage',
    version: '1.0.0',
    title: 'Lab Network Isolation Triage',
    shortDescription:
      'Audit a proposed lab topology fixture and spot unsafe network, port, and container settings before provisioning.',
    scenarioNarrative:
      'Before deploying a new training lab on a modest workstation, you are asked to review a submitted topology snapshot. Using the controlled fixture data below, identify the policy violation that breaks host isolation, flag every risky container configuration setting, and extract the compliant internal CIDR block.',
    category: 'network-security',
    difficulty: 'introductory',
    estimatedMinutes: 10,
    learningObjectives: [
      'Distinguish isolated internal RFC1918 subnets from exposed host networking.',
      'Identify high-risk container options that violate least-privilege lab defaults.',
      'Verify loopback-only port bindings and pinned local image references.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-isolation-violation',
        title: 'Identify the Primary Network Violation',
        description:
          'Inspect the controlled topology fixture and select the network configuration that breaks lab isolation.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'Which setting in the proposed lab configuration exposes the lab directly to external or host interfaces?',
          fixture: {
            label: 'Proposed Lab Topology (Controlled Fixture)',
            disclaimer:
              'Static Phase 4 training fixture — not live Docker daemon telemetry or real host scan output.',
            format: 'config-text',
            content: [
              'lab_name: web-sandbox-review',
              'subnet_cidr: 172.29.10.0/24',
              'allow_internet: false',
              'host_network: false',
              'published_port: 0.0.0.0:8080 -> 80/tcp',
              'target_image: kyji-local/web-sandbox:1.0.0',
              'read_only_root_fs: true',
              'cap_drop: ALL',
            ].join('\n'),
          },
          options: [
            { id: 'opt-subnet', label: 'subnet_cidr set to 172.29.10.0/24' },
            { id: 'opt-wildcard-bind', label: 'published_port bound to 0.0.0.0:8080 instead of 127.0.0.1' },
            { id: 'opt-ro-fs', label: 'read_only_root_fs set to true' },
            { id: 'opt-cap-drop', label: 'cap_drop set to ALL' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-wildcard-bind' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-isolation-choice',
            evidenceType: 'challenge-submission',
            description: 'Recorded selection identifying the wildcard port binding violation.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-hardening-flags',
        title: 'Flag Unsafe Container Overrides',
        description:
          'Select every override from the submitted draft manifest that violates KYJI CYBERLAB hardening rules.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-isolation-violation'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'multi-choice',
          prompt:
            'Which two overrides in the candidate override list must be rejected by the policy gate?',
          options: [
            { id: 'opt-priv-true', label: 'privileged: true' },
            { id: 'opt-nnp-true', label: 'no_new_privileges: true' },
            { id: 'opt-sock-mount', label: 'mount: /var/run/docker.sock (rw)' },
            { id: 'opt-pids-64', label: 'pids_limit: 64' },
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
              expectedOptionIds: ['opt-priv-true', 'opt-sock-mount'],
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-hardening-flags',
            evidenceType: 'challenge-submission',
            description: 'Recorded multi-choice hardening review findings.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-compliant-subnet',
        title: 'Document Approved Subnet & Host Limit',
        description:
          'Record the approved internal subnet CIDR and conservative memory ceiling from the lab baseline.',
        kind: 'secondary',
        order: 3,
        dependsOn: ['obj-isolation-violation'],
        points: 10,
        allowSkip: true,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the exact internal subnet CIDR and safe loopback IP address.',
          fields: [
            {
              key: 'subnetCidr',
              label: 'Internal Subnet CIDR',
              inputKind: 'text',
              placeholder: 'e.g. 172.29.10.0/24',
              maxLength: 32,
            },
            {
              key: 'safeBindIp',
              label: 'Compliant Host Bind IP',
              inputKind: 'text',
              placeholder: 'e.g. 127.0.0.1',
              maxLength: 32,
            },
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
                subnetCidr: { match: 'exact', value: '172.29.10.0/24' },
                safeBindIp: { match: 'exact', value: '127.0.0.1' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-subnet-fields',
            evidenceType: 'structured-observation',
            description: 'Structured subnet and loopback host bind record.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-iso-1',
        objectiveId: 'obj-isolation-violation',
        level: 1,
        title: 'Check the port binding host IP',
        content:
          'Binding a published container port to 0.0.0.0 exposes it on all local network interfaces rather than loopback only.',
        scorePenalty: 5,
      },
      {
        id: 'hint-iso-2',
        objectiveId: 'obj-hardening-flags',
        level: 1,
        title: 'Host daemon access & privilege escalation',
        content:
          'Mounting the Docker socket or enabling privileged mode effectively grants full host control; PIDs limits and no_new_privileges are defensive.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 100,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  2. HTTP Security Header Audit (fixture-only)                            */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-http-header-audit',
    version: '1.0.0',
    title: 'HTTP Response Header Audit',
    shortDescription:
      'Review a captured HTTP response fixture to diagnose missing browser security controls and unsafe cookie flags.',
    scenarioNarrative:
      'A local web sandbox returned the response header snapshot below during a baseline review. Evaluate the headers defensively: pinpoint the missing framing protection, identify every insecure attribute on the session cookie, and record the recommended remediation directives.',
    category: 'web-security',
    difficulty: 'introductory',
    estimatedMinutes: 12,
    learningObjectives: [
      'Spot missing clickjacking, MIME-sniffing, and CSP response headers.',
      'Evaluate HttpOnly, Secure, and SameSite flags on session cookies.',
      'Formulate concise least-privilege hardening fixes.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-cookie-risks',
        title: 'Identify Missing Cookie Protections',
        description:
          'Examine the Set-Cookie header in the fixture and select all missing protective attributes.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'Inspect the fixture HTTP response headers. Which protective header combination is most urgently missing?',
          fixture: {
            label: 'Captured HTTP Response (Controlled Fixture)',
            disclaimer:
              'Controlled Phase 4 text fixture — not captured from a live external website or active scanner.',
            format: 'config-text',
            content: [
              'HTTP/1.1 200 OK',
              'Server: sandbox-httpd/1.4',
              'Content-Type: text/html; charset=utf-8',
              'Set-Cookie: session_id=demo_redacted_value; Path=/',
              'Cache-Control: no-store',
              'Referrer-Policy: strict-origin-when-cross-origin',
            ].join('\n'),
          },
          options: [
            { id: 'opt-csp-xfo', label: 'Content-Security-Policy and X-Content-Type-Options: nosniff' },
            { id: 'opt-cache', label: 'Cache-Control: no-store' },
            { id: 'opt-referrer', label: 'Referrer-Policy header' },
            { id: 'opt-content-type', label: 'UTF-8 charset declaration' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-csp-xfo' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-header-finding',
            evidenceType: 'challenge-submission',
            description: 'Selection of missing HTTP defensive headers.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-cookie-attributes',
        title: 'Classify Required Cookie Flags',
        description:
          'Select all three attributes missing from the session_id cookie in the fixture.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-cookie-risks'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'multi-choice',
          prompt:
            'Which cookie attributes should be added to harden session_id against script access, cleartext transit, and CSRF?',
          options: [
            { id: 'opt-httponly', label: 'HttpOnly' },
            { id: 'opt-secure', label: 'Secure' },
            { id: 'opt-samesite', label: 'SameSite=Lax (or Strict)' },
            { id: 'opt-domain-wild', label: 'Domain=*' },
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
              expectedOptionIds: ['opt-httponly', 'opt-secure', 'opt-samesite'],
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-cookie-flags',
            evidenceType: 'challenge-submission',
            description: 'Recorded cookie hardening attribute selections.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-server-banner-note',
        title: 'Note Minimal Remediation Concept',
        description:
          'Optionally summarize why disabling exact version banners and adding nosniff reduces exposure.',
        kind: 'optional',
        order: 3,
        dependsOn: ['obj-cookie-attributes'],
        points: 10,
        allowSkip: true,
        interaction: {
          interactionType: 'text-answer',
          prompt:
            'Write a short defensive note mentioning both "nosniff" and "version" minimization.',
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
              requiredTokens: ['nosniff', 'version'],
              caseSensitive: false,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-banner-note',
            evidenceType: 'challenge-submission',
            description: 'Short defensive header remediation summary.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-http-1',
        objectiveId: 'obj-cookie-risks',
        level: 1,
        title: 'Already-present headers',
        content:
          'Notice Cache-Control, Referrer-Policy, and Content-Type charset are already present. Look for content execution and MIME-sniffing protections.',
        scorePenalty: 5,
      },
      {
        id: 'hint-http-2',
        objectiveId: 'obj-cookie-attributes',
        level: 1,
        title: 'Avoid wildcard domains',
        content:
          'Never widen cookie scope with Domain=*. Focus on the three classic browser cookie hardening flags.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  3. Authentication Log Investigation (fixture-only, prerequisite gated)  */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-auth-log-investigation',
    version: '1.0.0',
    title: 'Authentication Log Investigation',
    shortDescription:
      'Correlate structured authentication events to isolate a password-spray pattern and recommend containment.',
    scenarioNarrative:
      'The controlled authentication log extract below records five recent login events across an isolated sandbox service. Determine the source IP repeating failed attempts, extract the targeted username and failed attempt count, and select the safest immediate containment action.',
    category: 'defensive-investigation',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Correlate repeated authentication failures inside structured JSON-lines records.',
      'Quantify exact failure counts without guessing or extrapolating live compromise.',
      'Prioritise low-impact reversible containment over destructive actions.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: ['mission-intro-isolation-triage'],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-auth-extract',
        title: 'Extract Attack Source & Count',
        description:
          'Read the controlled JSON-lines fixture and record the repeated source IP, account, and exact failure count.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt:
            'Extract the source IP generating repeated auth failures, the targeted account name, and the count of failed events from that IP.',
          fixture: {
            label: 'Sandbox Auth Events (Controlled Fixture)',
            disclaimer:
              'Synthetic Phase 4 JSON-lines fixture — NOT from a real SIEM or production host.',
            format: 'json-lines',
            content: [
              '{"ts":"2026-01-10T09:00:01Z","src":"172.29.10.22","user":"ops_svc","result":"fail"}',
              '{"ts":"2026-01-10T09:00:04Z","src":"172.29.10.22","user":"ops_svc","result":"fail"}',
              '{"ts":"2026-01-10T09:00:06Z","src":"172.29.10.14","user":"analyst","result":"ok"}',
              '{"ts":"2026-01-10T09:00:08Z","src":"172.29.10.22","user":"ops_svc","result":"fail"}',
              '{"ts":"2026-01-10T09:00:11Z","src":"172.29.10.22","user":"ops_svc","result":"fail"}',
            ].join('\n'),
          },
          fields: [
            {
              key: 'sourceIp',
              label: 'Suspicious Source IP',
              inputKind: 'text',
              placeholder: '172.29.x.x',
              maxLength: 32,
            },
            {
              key: 'targetUser',
              label: 'Targeted Account',
              inputKind: 'text',
              placeholder: 'username',
              maxLength: 48,
            },
            {
              key: 'failCount',
              label: 'Failed Event Count',
              inputKind: 'number',
              placeholder: '0',
            },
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
                sourceIp: { match: 'exact', value: '172.29.10.22' },
                targetUser: { match: 'case-insensitive', value: 'ops_svc' },
                failCount: { match: 'number-exact', value: 4 },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-auth-extract',
            evidenceType: 'structured-observation',
            description: 'Correlated source IP, account, and failure count.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-auth-containment',
        title: 'Choose Immediate Containment Step',
        description:
          'Select the least disruptive, evidence-preserving response action first.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-auth-extract'],
        points: 35,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt:
            'Before deleting any host or container, what is the safest first containment step?',
          options: [
            { id: 'opt-delete-logs', label: 'Truncate the auth log to stop log growth' },
            { id: 'opt-preserve-throttle', label: 'Preserve logs and apply temporary source rate-limiting / account lockout review' },
            { id: 'opt-ignore', label: 'Ignore the failures until a successful login appears' },
            { id: 'opt-expose-port', label: 'Open a public management port to inspect traffic externally' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-preserve-throttle' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-auth-containment',
            evidenceType: 'challenge-submission',
            description: 'Recorded containment decision.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-auth-benign-id',
        title: 'Distinguish the Benign Session',
        description:
          'Record the legitimate IP address whose login succeeded in the fixture.',
        kind: 'secondary',
        order: 3,
        dependsOn: ['obj-auth-extract'],
        points: 15,
        allowSkip: true,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Which source IP recorded "result":"ok"?',
          fields: [
            {
              key: 'benignIp',
              label: 'Benign Source IP',
              inputKind: 'text',
              placeholder: '172.29.x.x',
              maxLength: 32,
            },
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
                benignIp: { match: 'exact', value: '172.29.10.14' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-auth-benign',
            evidenceType: 'structured-observation',
            description: 'Benign login source differentiation record.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-auth-1',
        objectiveId: 'obj-auth-extract',
        level: 1,
        title: 'Count only "result":"fail" rows',
        content:
          'There are five total log lines; exclude the single "ok" event from 172.29.10.14 when counting failures.',
        scorePenalty: 5,
      },
      {
        id: 'hint-auth-2',
        objectiveId: 'obj-auth-containment',
        level: 1,
        title: 'Evidence preservation first',
        content:
          'Never delete logs during triage. Reversible containment preserves timeline evidence for follow-up analysis.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  4. DNS Egress Fixture Forensics (fixture-only, prerequisite gated)      */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-dns-egress-forensics',
    version: '1.0.0',
    title: 'DNS Egress Anomaly Forensics',
    shortDescription:
      'Analyze a synthetic DNS query table to detect encoded subdomain bursts and verify egress-blocking policy.',
    scenarioNarrative:
      'Even inside isolated labs, analysts review DNS request records for anomalous egress attempts. Using the controlled fixture table below, identify the suspicious parent domain, quantify the encoded query count, and explain why internal-only networks block outbound DNS by default.',
    category: 'digital-forensics',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Spot repetitive high-entropy subdomain patterns inside structured DNS logs.',
      'Quantify anomalous query counts accurately.',
      'Connect DNS egress findings to container network isolation policy.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: ['mission-auth-log-investigation'],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-dns-domain',
        title: 'Identify the Anomalous Query Pattern',
        description:
          'Inspect the DNS fixture and select the domain showing encoded subdomain egress attempts.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 30,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'Which domain exhibits repeated encoded-style TXT query labels consistent with potential DNS tunnelling?',
          fixture: {
            label: 'DNS Resolver Log Extract (Controlled Fixture)',
            disclaimer:
              'Synthetic Phase 4 table fixture — zero live DNS capture or real external domains queried.',
            format: 'table',
            content: [
              'TIME                 SRC            QTYPE  QUERY',
              '2026-01-12T11:01:02  172.29.10.22   A      repo.internal.local',
              '2026-01-12T11:01:09  172.29.10.22   TXT    a83f91c2.egress-test.invalid',
              '2026-01-12T11:01:12  172.29.10.22   TXT    b94d02e7.egress-test.invalid',
              '2026-01-12T11:01:15  172.29.10.22   TXT    c17a55f0.egress-test.invalid',
              '2026-01-12T11:01:21  172.29.10.14   A      docs.internal.local',
            ].join('\n'),
          },
          options: [
            { id: 'opt-repo', label: 'repo.internal.local' },
            { id: 'opt-egress', label: 'egress-test.invalid' },
            { id: 'opt-docs', label: 'docs.internal.local' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-egress' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-dns-domain',
            evidenceType: 'challenge-submission',
            description: 'Flagged anomalous DNS parent domain.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-dns-count',
        title: 'Count Suspicious TXT Queries',
        description: 'Record the exact number of TXT queries directed to egress-test.invalid.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-dns-domain'],
        points: 30,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the exact count of anomalous TXT queries and the source IP.',
          fields: [
            {
              key: 'txtCount',
              label: 'TXT Query Count',
              inputKind: 'number',
              placeholder: '0',
            },
            {
              key: 'querySource',
              label: 'Source IP',
              inputKind: 'text',
              placeholder: '172.29.x.x',
              maxLength: 32,
            },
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
                txtCount: { match: 'number-exact', value: 3 },
                querySource: { match: 'exact', value: '172.29.10.22' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-dns-count',
            evidenceType: 'structured-observation',
            description: 'Count and source IP of anomalous TXT DNS queries.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-dns-policy-note',
        title: 'Explain Egress Isolation Control',
        description:
          'Summarize why the lab internal network mode neutralizes external DNS exfiltration.',
        kind: 'primary',
        order: 3,
        dependsOn: ['obj-dns-count'],
        points: 30,
        allowSkip: false,
        interaction: {
          interactionType: 'text-answer',
          prompt:
            'State briefly how setting "internal" network isolation and disabling "internet" egress prevents reaching external resolvers.',
          maxTextLength: 400,
        },
        validation: {
          validatorType: 'text-response-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'text-token-match',
              requiredTokens: ['internal', 'internet'],
              caseSensitive: false,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-dns-summary',
            evidenceType: 'challenge-submission',
            description: 'Analyst summary linking DNS finding to isolation controls.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-dns-1',
        objectiveId: 'obj-dns-domain',
        level: 1,
        title: 'Look for hex-like prefixes on TXT queries',
        content:
          'Normal internal lookups query A records for named hosts; TXT queries with random hex prefixes are suspicious.',
        scorePenalty: 5,
      },
      {
        id: 'hint-dns-2',
        objectiveId: 'obj-dns-policy-note',
        level: 1,
        title: 'Reference both isolation terms',
        content:
          'Explain how an internal-only Docker network with outbound internet disabled prevents external resolver reachability.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  5. Incident Escalation & Evidence Integrity Drill (fixture-only)        */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-incident-escalation-drill',
    version: '1.0.0',
    title: 'Incident Escalation & Evidence Drill',
    shortDescription:
      'Review an incident timeline, assess local SQLite evidence trust boundaries, and approve the correct recovery path.',
    scenarioNarrative:
      'Following a simulated container drift warning, you are responsible for issuing the escalation brief. Evaluate what local evidence hashes can and cannot prove on a single-user workstation, select the safest recovery steps, and verify which action requires explicit single-use approval.',
    category: 'incident-response',
    difficulty: 'advanced',
    estimatedMinutes: 18,
    learningObjectives: [
      'State honest evidence trust limits for local SQLite audit logs.',
      'Select non-destructive ownership-verified cleanup actions.',
      'Distinguish read-only inspection from approval-gated destructive lifecycle calls.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: ['mission-dns-egress-forensics'],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-ir-trust-limit',
        title: 'Assess Local Evidence Trust Limits',
        description:
          'Select the accurate statement regarding SHA-256 hashes stored in local SQLite.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'Based on the incident brief, which statement honestly describes local SQLite evidence integrity?',
          fixture: {
            label: 'Incident Escalation Brief (Controlled Fixture)',
            disclaimer:
              'Controlled Phase 4 scenario document — no external incident or live audit compromise occurred.',
            format: 'config-text',
            content: [
              'incident_id: INC-2026-041',
              'storage: local SQLite (append-oriented triggers)',
              'hashing: SHA-256 content hash per evidence item',
              'host_privilege: local administrator has filesystem access',
              'orphan_resource: kyji.cyberlab.managed label NOT verified',
            ].join('\n'),
          },
          options: [
            {
              id: 'opt-tamper-proof',
              label: 'Local SQLite hashes make evidence cryptographically tamper-proof even against host admins.',
            },
            {
              id: 'opt-honest-limit',
              label: 'Hashes detect accidental edits and support provenance, but local SQLite is not tamper-proof against a local admin.',
            },
            {
              id: 'opt-no-value',
              label: 'SHA-256 hashes provide zero provenance value in local workflows.',
            },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-honest-limit' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-ir-trust',
            evidenceType: 'challenge-submission',
            description: 'Accurate statement of local evidence trust limits.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-ir-orphan-policy',
        title: 'Handle Unverified Orphan Container',
        description:
          'Decide the compliant handling policy for a container whose KYJI ownership labels cannot be verified.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-ir-trust-limit'],
        points: 35,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt:
            'How must KYJI CYBERLAB handle the unverified orphan resource listed in INC-2026-041?',
          options: [
            { id: 'opt-force-rm', label: 'Force-remove it automatically during startup reconciliation.' },
            { id: 'opt-flag-manual', label: 'Refuse automatic deletion, record a reconciliation issue, and require manual user review.' },
            { id: 'opt-relabel', label: 'Rewrite its labels to claim ownership so it can be stopped.' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-flag-manual' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-ir-orphan',
            evidenceType: 'challenge-submission',
            description: 'Ownership-safe orphan handling policy selection.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-ir-approval-gate',
        title: 'Identify Approval-Gated Actions',
        description:
          'Select the two actions that must pass through ExecutionBroker single-use approval.',
        kind: 'secondary',
        order: 3,
        dependsOn: ['obj-ir-trust-limit'],
        points: 15,
        allowSkip: true,
        interaction: {
          interactionType: 'multi-choice',
          prompt:
            'Which two lifecycle operations require explicit single-use approval before execution?',
          options: [
            { id: 'opt-provision', label: 'Provisioning a managed lab network and containers' },
            { id: 'opt-list-labs', label: 'Listing labs from SQLite metadata' },
            { id: 'opt-remove-lab', label: 'Removing a managed lab and its owned resources' },
            { id: 'opt-read-mission', label: 'Viewing a mission briefing in the catalogue' },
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
              expectedOptionIds: ['opt-provision', 'opt-remove-lab'],
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-ir-approvals',
            evidenceType: 'challenge-submission',
            description: 'Approval-gated lifecycle actions selection.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-ir-1',
        objectiveId: 'obj-ir-trust-limit',
        level: 1,
        title: 'Threat model includes host admins',
        content:
          'Because a local admin controls the SQLite file on disk, never claim local-only hashes are immutable against that admin.',
        scorePenalty: 5,
      },
      {
        id: 'hint-ir-2',
        objectiveId: 'obj-ir-orphan-policy',
        level: 1,
        title: 'Never touch unowned Docker resources',
        content:
          'Unverified containers might belong to the user outside KYJI CYBERLAB. Always surface them for manual review.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 100,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  6. Live Docker Lab Isolation Verification (docker-lab)                  */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-docker-isolation-verify',
    version: '1.0.0',
    title: 'Verify Isolated Docker Lab Baseline',
    shortDescription:
      'Associate or prepare a hardened Docker sandbox lab and validate its real network and container hardening metadata.',
    scenarioNarrative:
      'This live-lab mission connects directly to the Phase 3 Cyber Range Engine. KYJI CYBERLAB will never auto-pull images or auto-provision containers. Once Docker is available, confirm the isolation checklist, provision and start the associated lab through the approval-gated Lab Manager workflow, and run a trusted main-process metadata check to verify internal networking, dropped capabilities, no-new-privileges, and read-only rootfs invariants.',
    category: 'system-security',
    difficulty: 'introductory',
    estimatedMinutes: 15,
    learningObjectives: [
      'Prepare a managed lab configuration through the Phase 3 Range Manager without auto-pulling.',
      'Use approval-gated execution rather than bypassing ExecutionBroker.',
      'Validate real lab hardening metadata in the trusted main process.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker-provider', 'internal-isolated-networks'],
    prerequisites: [],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.29.40.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: true,
      targets: [
        {
          role: 'sandbox-target',
          name: 'isolation-verify-node',
          targetType: 'container',
          imageReference: 'kyji-local/web-sandbox:1.0.0',
          ipAddress: '172.29.40.10',
          allowedPorts: [8080],
          resourceLimits: {
            cpuCores: 0.5,
            memoryMb: 256,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          readOnlyRootFs: true,
        },
      ],
      expectedEnvironmentState: 'running',
    },
    objectives: [
      {
        id: 'obj-docker-preflight',
        title: 'Confirm Pre-Provision Safety Rule',
        description:
          'Verify how KYJI CYBERLAB treats images and container lifecycle actions before preparing the lab.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 30,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt:
            'Which statement accurately reflects KYJI CYBERLAB policy when starting a docker-lab mission?',
          options: [
            {
              id: 'opt-auto-pull',
              label: 'The mission engine silently runs docker pull and starts containers without asking.',
            },
            {
              id: 'opt-approval-gated',
              label: 'No images are auto-pulled; provisioning and starting run only through approval-gated Lab Manager actions.',
            },
            {
              id: 'opt-host-fallback',
              label: 'If Docker is missing, the mission executes commands directly on the Windows host.',
            },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-approval-gated' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-docker-preflight',
            evidenceType: 'challenge-submission',
            description: 'Confirmed understanding of fail-closed lab provisioning rules.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-docker-live-verify',
        title: 'Verify Live Lab Hardening Metadata',
        description:
          'Provision and start the associated lab in Lab Manager using explicit approval, then run this trusted main-process metadata validation.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-docker-preflight'],
        points: 60,
        allowSkip: false,
        interaction: {
          interactionType: 'lab-state-check',
          prompt:
            'Click "Validate Lab State" once the associated managed lab is running. The main process will inspect real RangeManagerService metadata (not user claims).',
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
              requireReadOnlyRootFs: true,
              requireLoopbackPortsOnly: true,
              requireRunningState: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-docker-metadata',
            evidenceType: 'lab-inspection',
            description: 'Trusted main-process snapshot of managed lab isolation and hardening state.',
            requiredTrustClass: 'trusted-lab-metadata',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-doc-1',
        objectiveId: 'obj-docker-live-verify',
        level: 1,
        title: 'Lab must be running via Lab Manager',
        content:
          'Draft labs return an inconclusive verdict. Open Lab Manager, request Provision and Start for the associated lab, approve the single-use prompt, and re-run validation.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 80,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  7. Phase 5 — Operational Discovery & Service Enumeration (docker-lab)   */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-lab-discovery-enum',
    version: '1.0.0',
    title: 'Isolated Subnet Discovery & Enumeration',
    shortDescription:
      'Run bounded approval-gated network discovery and service enumeration against an owned running lab target.',
    scenarioNarrative:
      'Move from static exercises to bounded operational tooling inside an isolated lab. Using Offensive Security, submit and approve a Network Discovery run followed by a Service Enumeration run against your lab target. Mission validation verifies real persisted operational evidence rows in SQLite.',
    category: 'reconnaissance',
    difficulty: 'intermediate',
    estimatedMinutes: 20,
    learningObjectives: [
      'Execute bounded subnet discovery strictly inside an isolated lab CIDR.',
      'Enumerate explicitly allowlisted TCP service ports with approval gating.',
      'Validate mission progress deterministically from persisted redacted evidence.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'internalIsolatedNetworks', 'scopedContainerExec'],
    prerequisites: [],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.30.20.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: true,
      targets: [
        {
          role: 'service-host',
          name: 'ops-target-1',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '172.30.20.10',
          allowedPorts: [80, 443, 8080],
          resourceLimits: {
            cpuCores: 0.5,
            memoryMb: 128,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 20_000,
          },
          readOnlyRootFs: true,
        },
      ],
      expectedEnvironmentState: 'running',
    },
    objectives: [
      {
        id: 'obj-ops-discovery',
        title: 'Run Approved Network Discovery',
        description:
          'Complete a Network Discovery run in Offensive Security targeting the mission lab, then validate persisted evidence.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt:
            'After completing a Network Discovery run on this mission lab in Offensive Security, click "Validate Operational Evidence".',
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
            id: 'ev-ops-disc',
            evidenceType: 'structured-observation',
            description: 'Redacted network-discovery operational run evidence in SQLite.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
      {
        id: 'obj-ops-enum',
        title: 'Run Approved Service Enumeration',
        description:
          'Complete a Service Enumeration run on an allowlisted port in Offensive Security, then validate persisted evidence.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-ops-discovery'],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt:
            'After completing a Service Enumeration run on this mission lab in Offensive Security, click "Validate Operational Evidence".',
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
            id: 'ev-ops-enum',
            evidenceType: 'structured-observation',
            description: 'Redacted service-enumeration operational run evidence in SQLite.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-ops-disc-1',
        objectiveId: 'obj-ops-discovery',
        level: 1,
        title: 'Use Offensive Security workspace',
        content:
          'Start the mission lab in Lab Manager, then open Offensive Security, select Network Discovery, approve the single-use prompt, and return here to validate.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 80,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  8. Phase 5 — Safe HTTP & Web Security Hygiene Inspection (docker-lab)   */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-lab-http-hygiene',
    version: '1.0.0',
    title: 'HTTP Inspection & Safe Security Hygiene',
    shortDescription:
      'Perform non-destructive HTTP header inspection and safe web security checks inside an isolated lab target.',
    scenarioNarrative:
      'Evaluate an authorised lab HTTP endpoint without destructive payloads or crawling. Run HTTP Inspection and Safe Web Security Checks in Offensive Security to record security header presence, cookie attributes, and honest confidence classifications.',
    category: 'web-security',
    difficulty: 'intermediate',
    estimatedMinutes: 20,
    learningObjectives: [
      'Inspect HTTP status and security headers on an authorised lab target.',
      'Differentiate confirmed vs potential vs inconclusive web security findings.',
      'Block out-of-scope redirects automatically.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'internalIsolatedNetworks', 'scopedContainerExec'],
    prerequisites: [],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.30.21.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: true,
      targets: [
        {
          role: 'web-target',
          name: 'ops-web-1',
          targetType: 'container',
          imageReference: 'nginx:1.27-alpine',
          ipAddress: '172.30.21.10',
          allowedPorts: [80, 443],
          resourceLimits: {
            cpuCores: 0.5,
            memoryMb: 128,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 20_000,
          },
          readOnlyRootFs: true,
        },
      ],
      expectedEnvironmentState: 'running',
    },
    objectives: [
      {
        id: 'obj-ops-http',
        title: 'Run Approved HTTP Inspection',
        description:
          'Complete an HTTP Inspection run on this mission lab in Offensive Security, then validate persisted evidence.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt:
            'After completing an HTTP Inspection run on this mission lab in Offensive Security, click "Validate Operational Evidence".',
        },
        validation: {
          validatorType: 'operation-evidence-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'tool-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-operation-evidence-check',
              requiredToolId: 'http-inspection',
              requireCompletedStatus: true,
              requireEvidenceRecord: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-ops-http',
            evidenceType: 'structured-observation',
            description: 'Redacted HTTP inspection evidence record in SQLite.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
      {
        id: 'obj-ops-websec',
        title: 'Run Safe Web Security Check',
        description:
          'Complete a Safe Web Security Check run on this mission lab in Offensive Security, then validate persisted evidence.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-ops-http'],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'tool-operation-check',
          prompt:
            'After completing a Safe Web Security Check on this mission lab in Offensive Security, click "Validate Operational Evidence".',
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
            id: 'ev-ops-websec',
            evidenceType: 'structured-observation',
            description: 'Redacted web-security-check evidence record in SQLite.',
            requiredTrustClass: 'tool-observation',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-ops-http-1',
        objectiveId: 'obj-ops-http',
        level: 1,
        title: 'Ensure curl is available inside the container',
        content:
          'KYJI never installs tools inside containers automatically. Use a target image containing curl or inspect the honest dependency-missing notice.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 80,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  9. Phase 6: SSH Brute-Force & Sudo Compromise Triage (fixture-only)     */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-defensive-bruteforce-triage',
    version: '1.0.0',
    title: 'SSH Brute-Force & Post-Login Escalation Triage',
    shortDescription:
      'Ingest the auth brute-force fixture pack in Defensive Security, run detection rules, triage the sequence alert, and record an investigation finding.',
    scenarioNarrative:
      'An external-facing lab bastion recorded bursts of SSH password failures followed by an unexpected accepted login and sudo shell execution. Load the controlled brute-force training fixture pack inside Defensive Security, execute the deterministic detection engine, transition the sequence alert under investigation, and document your observed finding.',
    category: 'defensive-investigation',
    difficulty: 'introductory',
    estimatedMinutes: 12,
    learningObjectives: [
      'Normalize raw SSH/auth telemetry lines into structured security events.',
      'Evaluate threshold-window and sequence detection rules cleanly.',
      'Link correlated events into an incident investigation with explicit epistemic findings.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-def-bf-ingest',
        title: 'Ingest Auth Brute-Force Telemetry & Detect Failures',
        description:
          'Load the "auth-bruteforce-compromise" fixture pack in Defensive Security and run detection rules so Repeated Failed SSH Authentication fires.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'defensive-triage-check',
          prompt:
            'In Defensive Security, load the SSH Brute-Force fixture pack and click "Run Detection Rules", then validate persisted SQLite defensive state.',
        },
        validation: {
          validatorType: 'defensive-state-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'defensive-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-defensive-state-check',
              requireMinEvents: 6,
              requiredRuleId: 'rule-repeated-failed-auth',
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-def-bf-ingest',
            evidenceType: 'structured-observation',
            description: 'Normalized auth events and Repeated Failed SSH alert in SQLite.',
            requiredTrustClass: 'defensive-observation',
          },
        ],
      },
      {
        id: 'obj-def-bf-triage',
        title: 'Triage Post-Failure Compromise & Open Investigation',
        description:
          'Transition the "Authentication Success After Multiple Failures" alert out of "new" and create an investigation with at least one documented finding.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-def-bf-ingest'],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'defensive-triage-check',
          prompt:
            'Acknowledge or investigate the "Authentication Success After Multiple Failures" alert, open an investigation, and record at least one finding.',
        },
        validation: {
          validatorType: 'defensive-state-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'defensive-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-defensive-state-check',
              requiredRuleId: 'rule-auth-success-after-failures',
              requireAlertStatusIn: ['acknowledged', 'investigating', 'resolved'],
              requireInvestigationExists: true,
              requireMinInvestigationFindings: 1,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-def-bf-triage',
            evidenceType: 'structured-observation',
            description: 'Alert lifecycle transition and documented investigation finding in SQLite.',
            requiredTrustClass: 'defensive-observation',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-def-bf-1',
        objectiveId: 'obj-def-bf-ingest',
        level: 1,
        title: 'Controlled training fixture pack',
        content:
          'Open Defensive Security -> Security Overview, choose "SSH Brute-Force Followed by Login & Sudo Escalation (Fixture)", load it, and run detections.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  10. Phase 6: Web Attack Log Detection & Investigation (fixture-only)    */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-defensive-web-investigation',
    version: '1.0.0',
    title: 'Web Intrusion Indicators & Access Log Investigation',
    shortDescription:
      'Analyze controlled HTTP access and web application security logs to isolate traversal, SQLi probes, and scanner fingerprints.',
    scenarioNarrative:
      'A web application container generated suspicious HTTP error bursts and security warnings. Load the Web Reconnaissance & Attack fixture pack, trigger detections, investigate the alert, and identify the attacking client IP and automated tool signature.',
    category: 'incident-response',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Identify SQL injection and directory traversal patterns across HTTP access logs.',
      'Investigate deduplicated alerts and correlate repeated HTTP 401/403 denials.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: ['mission-defensive-bruteforce-triage'],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-def-web-detect',
        title: 'Detect Web Attack Indicators & Investigate Alert',
        description:
          'Load the "web-attack-access-logs" fixture pack, run detection rules, and link the resulting Web Attack Indicators alert to an investigation with a finding.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'defensive-triage-check',
          prompt:
            'After loading the Web Attack fixture pack, running detections, and documenting an investigation finding, validate defensive SQLite state.',
        },
        validation: {
          validatorType: 'defensive-state-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'defensive-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-defensive-state-check',
              requiredRuleId: 'rule-web-attack-indicators',
              requireInvestigationExists: true,
              requireMinInvestigationFindings: 1,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-def-web-detect',
            evidenceType: 'structured-observation',
            description: 'Web attack alert and investigation finding persisted in SQLite.',
            requiredTrustClass: 'defensive-observation',
          },
        ],
      },
      {
        id: 'obj-def-web-actor',
        title: 'Attribute Attacker IP & Scanner User-Agent',
        description:
          'Inspect the normalized HTTP events in Event Explorer and submit the source IP and automated scanner name.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-def-web-detect'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the attacking source IP and scanner tool observed in the web access logs.',
          fields: [
            {
              key: 'attackerIp',
              label: 'Attacker Source IP',
              inputKind: 'text',
              placeholder: '172.29.x.x',
              maxLength: 32,
            },
            {
              key: 'attackTool',
              label: 'Scanner User-Agent Prefix',
              inputKind: 'text',
              placeholder: 'e.g. nikto or sqlmap',
              maxLength: 32,
            },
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
                attackerIp: { match: 'exact', value: '172.29.50.77' },
                attackTool: { match: 'case-insensitive', value: 'sqlmap' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-def-web-actor',
            evidenceType: 'structured-observation',
            description: 'Verified source IP and user-agent attribution.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-def-web-1',
        objectiveId: 'obj-def-web-actor',
        level: 1,
        title: 'Inspect raw excerpts in Event Explorer',
        content:
          'Click any high-severity web-attack-indicator event in Event Explorer to view its full raw excerpt including the User-Agent string.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  11. Phase 6: Multi-Source Socket, Process & DNS Correlation (fixture)   */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-defensive-dns-correlation',
    version: '1.0.0',
    title: 'Socket, Service & DNS Exfiltration Correlation',
    shortDescription:
      'Correlate unexpected listening sockets, outbound connection attempts, and anomalous DNS TXT queries across multiple telemetry sources.',
    scenarioNarrative:
      'Real incidents rarely appear in a single log file. Load the Suspicious Service & DNS fixture pack combining ss socket snapshots, ps process rows, dnsmasq query logs, and systemd messages. Detect the anomalies, inspect entity correlations on the incident timeline, and extract the rogue port and parent DNS domain.',
    category: 'defensive-investigation',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Correlate network sockets, process snapshots, and DNS logs sharing host entities.',
      'Differentiate observed socket facts from inferred entity correlations.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: ['mission-defensive-bruteforce-triage'],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-def-dns-alert',
        title: 'Detect Listener & Anomalous DNS Activity',
        description:
          'Load the "suspicious-service-and-dns" fixture pack, run detection rules so both socket listener and DNS alerts trigger, and open an investigation.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'defensive-triage-check',
          prompt:
            'Load the Suspicious Service & DNS fixture pack, run detections, open an investigation with one finding, and validate.',
        },
        validation: {
          validatorType: 'defensive-state-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'defensive-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-defensive-state-check',
              requiredRuleId: 'rule-unusual-dns-pattern',
              requireInvestigationExists: true,
              requireMinInvestigationFindings: 1,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-def-dns-alert',
            evidenceType: 'structured-observation',
            description: 'DNS anomaly alert and linked investigation persisted in SQLite.',
            requiredTrustClass: 'defensive-observation',
          },
        ],
      },
      {
        id: 'obj-def-dns-port',
        title: 'Extract Rogue Listener Port & Suspicious DNS Domain',
        description:
          'Confirm the unexpected listening TCP port and parent DNS domain observed in the correlated timeline.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-def-dns-alert'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the unexpected listening port number and suspicious DNS parent domain.',
          fields: [
            {
              key: 'listenerPort',
              label: 'Unexpected Listener Port',
              inputKind: 'number',
              placeholder: 'e.g. 4444',
              maxLength: 8,
            },
            {
              key: 'dnsDomain',
              label: 'Suspicious Parent Domain',
              inputKind: 'text',
              placeholder: 'example.invalid',
              maxLength: 120,
            },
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
                listenerPort: { match: 'number-exact', value: 4444 },
                dnsDomain: { match: 'case-insensitive', value: 'exfil-check.invalid' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-def-dns-port',
            evidenceType: 'structured-observation',
            description: 'Correlated socket port and DNS domain record.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-def-dns-1',
        objectiveId: 'obj-def-dns-port',
        level: 1,
        title: 'Check LISTEN socket and TXT queries',
        content:
          'The ss socket line binds 0.0.0.0:4444 using nc, and the dnsmasq TXT queries target *.exfil-check.invalid.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  12. Phase 6: Live Lab Defensive Collection & Response (docker-lab)      */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-lab-defensive-response',
    version: '1.0.0',
    title: 'Live Lab Defensive Telemetry & Bounded Response',
    shortDescription:
      'Collect telemetry scoped to a running isolated lab and execute an approval-gated live state inspection response workflow.',
    scenarioNarrative:
      'Connect Phase 3 isolated Docker labs with Phase 6 Defensive Security operations. Ensure your isolated lab is running with defensive-query and inspect scopes permitted, normalize lab telemetry into SecurityEvents, and complete an approved "inspect-target-state" response action verified through the Execution Broker.',
    category: 'incident-response',
    difficulty: 'intermediate',
    estimatedMinutes: 20,
    learningObjectives: [
      'Collect and normalize telemetry scoped strictly to a verified isolated lab.',
      'Execute an approval-gated response verification workflow through the Execution Broker.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'internalIsolatedNetworks', 'scopedContainerExec'],
    prerequisites: ['mission-defensive-bruteforce-triage'],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '10.52.0.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: true,
      targets: [
        {
          role: 'defended-host',
          name: 'defended-node',
          targetType: 'container',
          imageReference: 'alpine:3.20',
          ipAddress: '10.52.0.10',
          allowedPorts: [80, 443],
          resourceLimits: {
            cpuCores: 0.5,
            memoryMb: 128,
            pidsLimit: 64,
            storageMb: null,
            operationTimeoutMs: 20_000,
          },
          readOnlyRootFs: true,
        },
      ],
      expectedEnvironmentState: 'running',
    },
    objectives: [
      {
        id: 'obj-lab-def-events',
        title: 'Ingest Scoped Lab Telemetry Events',
        description:
          'Collect at least one telemetry event scoped to this lab (via container source or KYJI SQLite telemetry) in Defensive Security.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'defensive-triage-check',
          prompt:
            'In Defensive Security, select this mission lab, collect telemetry or KYJI lab telemetry, and validate.',
        },
        validation: {
          validatorType: 'defensive-state-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'defensive-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-defensive-state-check',
              requireMinEvents: 1,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-lab-def-events',
            evidenceType: 'structured-observation',
            description: 'Lab-scoped normalized security event in SQLite.',
            requiredTrustClass: 'defensive-observation',
          },
        ],
      },
      {
        id: 'obj-lab-def-inspect',
        title: 'Complete Approved Target State Response Action',
        description:
          'Request and confirm an "inspect-target-state" response action in Defensive Security -> Response Actions.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-lab-def-events'],
        points: 45,
        allowSkip: false,
        interaction: {
          interactionType: 'defensive-triage-check',
          prompt:
            'After completing an approved "inspect-target-state" response workflow on this lab target, validate.',
        },
        validation: {
          validatorType: 'defensive-state-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'defensive-observation',
          mode: 'all',
          conditions: [
            {
              kind: 'trusted-defensive-state-check',
              requireResponseActionCompleted: 'inspect-target-state',
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-lab-def-inspect',
            evidenceType: 'structured-observation',
            description: 'Completed and verified inspect-target-state response record in SQLite.',
            requiredTrustClass: 'defensive-observation',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-lab-def-1',
        objectiveId: 'obj-lab-def-inspect',
        level: 1,
        title: 'Response actions require explicit approval',
        content:
          'In Defensive Security -> Response Actions, request "Inspect Live Target & Network State" and grant the single-use Execution Broker confirmation.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 80,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  13. Phase 7: Segmented Network Design (fixture-only)                    */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-env-segmented-design',
    version: '1.0.0',
    title: 'Multi-Segment Lab Architecture Design',
    shortDescription:
      'Design a three-tier isolated network topology adhering to least-privilege multi-homing rules.',
    scenarioNarrative:
      'Review the Three-Tier Web Architecture environment template. Identify which target is authorized to bridge between the DMZ and data-tier segments, and confirm the hard multi-homing limit enforced by KYJI CYBERLAB.',
    category: 'network-security',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Distinguish isolated internal Docker segments from multi-homed bridge hosts.',
      'Apply least-privilege network placement rules for database hosts.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-env-design-bridge',
        title: 'Identify Authorized Multi-Homed Host',
        description:
          'Select the single host role authorized to attach to both dmz and data-tier segments in tpl-three-tier-web.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'In the Three-Tier Web Architecture template, which target should bridge DMZ and Data Tier?',
          fixture: {
            label: 'Template Topology Summary (tpl-three-tier-web)',
            disclaimer: 'Controlled architecture fixture — no live Docker runtime required.',
            format: 'table',
            content: [
              'TARGET   ROLE         SEGMENTS          MULTI-HOMED',
              'web-01   web-server   dmz               no',
              'app-01   app-server   dmz, data-tier    authorized (max 2)',
              'db-01    database     data-tier         no',
            ].join('\n'),
          },
          options: [
            { id: 'opt-web', label: 'web-01 (Web Frontend)' },
            { id: 'opt-app', label: 'app-01 (Application Server)' },
            { id: 'opt-db', label: 'db-01 (Database Server)' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-app' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-env-design-bridge',
            evidenceType: 'challenge-submission',
            description: 'Authorized multi-homed tier selection.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-env-design-limit',
        title: 'Confirm Multi-Homing & Memory Ceilings',
        description: 'Record the maximum internal networks allowed per multi-homed target.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-env-design-bridge'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the platform hard ceiling for networks per multi-homed target.',
          fields: [
            { key: 'maxNetworks', label: 'Max Networks per Multi-Homed Target', inputKind: 'number', placeholder: '2' },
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
              expected: { maxNetworks: { match: 'number-exact', value: 2 } },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-env-design-limit',
            evidenceType: 'structured-observation',
            description: 'Recorded platform multi-homing hard limit.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-env-design-1',
        objectiveId: 'obj-env-design-bridge',
        level: 1,
        title: 'Protect the data tier',
        content: 'Database servers must never be attached directly to the front-end DMZ segment.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  14. Phase 7: Isolation Enforcement Audit (fixture-only)                 */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-env-isolation-audit',
    version: '1.0.0',
    title: 'Environment Isolation & Honesty Audit',
    shortDescription:
      'Audit a multi-host environment report to separate enforced Docker isolation from policy-only intent rules.',
    scenarioNarrative:
      'Not every rule shown in a topology diagram is enforced by an OS firewall. Review the excerpt below and identify which enforcement label honestly describes L4 port rules inside KYJI CYBERLAB.',
    category: 'defensive-investigation',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Differentiate enforced Docker --internal L2/L3 isolation from policy-only port rules.',
      'Spot cross-lab or unauthorized multi-homing defects before execution.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: ['mission-env-segmented-design'],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-env-audit-label',
        title: 'Classify L4 Port Rule Enforcement',
        description:
          'Select the honest enforcement label assigned to allow-intent L4 port rules.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt: 'Which enforcementMode label honestly reflects port-level allow-intent rules?',
          fixture: {
            label: 'Communication Rule Enforcement Audit',
            disclaimer: 'Controlled Phase 7 policy fixture.',
            format: 'table',
            content: [
              'RULE          DIRECTION       ENFORCEMENT',
              'dmz->data     deny-segment    docker-segment-isolation',
              'dmz->dmz:80   allow-intent    policy-only-unverified',
            ].join('\n'),
          },
          options: [
            { id: 'opt-fw', label: 'enforced-iptables-firewall' },
            { id: 'opt-policy', label: 'policy-only-unverified' },
            { id: 'opt-seg', label: 'docker-segment-isolation' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-policy' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-env-audit-label',
            evidenceType: 'challenge-submission',
            description: 'Verified honest enforcement label classification.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-env-audit-defect',
        title: 'Identify Critical Isolation Failure',
        description: 'Identify the network flag whose false value must immediately fail closed.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-env-audit-label'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Which Docker network boolean flag MUST be true for every KYJI lab segment?',
          fields: [
            { key: 'flagName', label: 'Docker Network Flag', inputKind: 'text', placeholder: 'e.g. internal', maxLength: 32 },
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
              expected: { flagName: { match: 'case-insensitive', value: 'internal' } },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-env-audit-defect',
            evidenceType: 'structured-observation',
            description: 'Identified required Docker internal isolation flag.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-env-audit-1',
        objectiveId: 'obj-env-audit-label',
        level: 1,
        title: 'Avoid overstating guarantees',
        content: 'KYJI CYBERLAB does not configure host/container iptables rules automatically; L4 port intent is labeled policy-only-unverified.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  15. Phase 7: Web-to-Database Segment Flow (fixture-only)                */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-env-web-db-flow',
    version: '1.0.0',
    title: 'Three-Tier Web-to-Database Flow Verification',
    shortDescription:
      'Trace CIDR containment and permitted subnet separation across a multi-host Linux enterprise range.',
    scenarioNarrative:
      'Inspect the subnet assignments for the Segmented Enterprise Range and verify which RFC1918 subnet hosts the restricted database server.',
    category: 'network-security',
    difficulty: 'intermediate',
    estimatedMinutes: 15,
    learningObjectives: [
      'Map hosts accurately to isolated RFC1918 /24 segments.',
      'Validate non-overlapping subnet planning before provisioning.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: ['mission-env-segmented-design'],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-env-flow-subnet',
        title: 'Identify Data Tier Subnet CIDR',
        description: 'Enter the exact subnet CIDR assigned to db-01 in tpl-segmented-enterprise.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Which subnet CIDR isolates db-01 (172.28.32.10)?',
          fields: [
            { key: 'dataSubnet', label: 'Data Tier CIDR', inputKind: 'text', placeholder: '172.28.x.0/24', maxLength: 32 },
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
              expected: { dataSubnet: { match: 'exact', value: '172.28.32.0/24' } },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-env-flow-subnet',
            evidenceType: 'structured-observation',
            description: 'Verified data-tier subnet CIDR.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-env-flow-gateway',
        title: 'Explain Gateway Placement',
        description: 'Confirm which two segments gw-01 bridges in tpl-segmented-enterprise.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-env-flow-subnet'],
        points: 40,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt: 'Which pair of internal segments is bridged by gw-01?',
          options: [
            { id: 'opt-ws-data', label: 'workstation and data-tier' },
            { id: 'opt-ws-app', label: 'workstation and internal-app' },
            { id: 'opt-host-app', label: 'host network and internal-app' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-ws-app' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-env-flow-gateway',
            evidenceType: 'challenge-submission',
            description: 'Confirmed authorized gateway bridging segments.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [],
    scoringRules: {
      maxScore: 100,
      passingScore: 75,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  16. Phase 7: Live Multi-Host Topology Verification (docker-lab)         */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-env-live-topology-verify',
    version: '1.0.0',
    title: 'Live Multi-Host Topology Verification',
    shortDescription:
      'Provision an isolated Docker lab environment and confirm live network attachment verification passes.',
    scenarioNarrative:
      'When Docker Engine is available with approved local images, provision a segmented environment in Lab Manager and run live topology verification to confirm internal=true networks and ownership labels match the expected configuration.',
    category: 'network-security',
    difficulty: 'advanced',
    estimatedMinutes: 25,
    learningObjectives: [
      'Provision isolated multi-segment environments without auto-pulling images.',
      'Verify live container network attachments against authoritative topology state.',
    ],
    environmentMode: 'docker-lab',
    requiredCapabilities: ['docker', 'internalIsolatedNetworks'],
    prerequisites: ['mission-env-isolation-audit'],
    requiredLab: {
      providerId: 'docker',
      subnetCidr: '172.28.70.0/24',
      allowInternet: false,
      hostNetwork: false,
      requireReadOnlyRootFs: true,
      targets: [
        {
          role: 'web-node',
          name: 'env-web-01',
          targetType: 'web-app',
          imageReference: 'kyji-local/linux-web:1.0.0',
          ipAddress: '172.28.70.10',
          allowedPorts: [80, 443],
          resourceLimits: {
            cpuCores: 0.5,
            memoryMb: 256,
            pidsLimit: 128,
            storageMb: null,
            operationTimeoutMs: 30_000,
          },
          readOnlyRootFs: true,
        },
      ],
      expectedEnvironmentState: 'running',
    },
    objectives: [
      {
        id: 'obj-env-live-verify',
        title: 'Confirm Verified Lab State',
        description: 'Verify your isolated Docker lab is running with verified internal network isolation.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 90,
        allowSkip: false,
        interaction: {
          interactionType: 'lab-state-check',
          prompt: 'Ensure the required isolated Docker lab is provisioned, running, and passes topology verification, then validate.',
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
              requireReadOnlyRootFs: true,
              requireLoopbackPortsOnly: true,
              requireRunningState: true,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-env-live-verify',
            evidenceType: 'structured-observation',
            description: 'Live verified Docker isolated lab state.',
            requiredTrustClass: 'trusted-lab-metadata',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-env-live-1',
        objectiveId: 'obj-env-live-verify',
        level: 1,
        title: 'Docker required locally',
        content: 'If Docker Desktop is unavailable or images are absent locally, this mission stays blocked truthfully rather than simulating live verification.',
        scorePenalty: 0,
      },
    ],
    scoringRules: {
      maxScore: 100,
      passingScore: 80,
      minScoreFloor: 0,
      hintPenaltyCap: 10,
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
    author: 'KYJI CYBERLAB Curriculum Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  17. OPERATION: BLACK LEDGER — Meridian Financial Group (Phase 8)        */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-forensics-black-ledger',
    version: '1.0.0',
    title: 'OPERATION: BLACK LEDGER',
    shortDescription:
      'Investigate anomalous treasury workstation DNS lookups, HTTP uploads, and privileged access records at Meridian Financial Group.',
    scenarioNarrative:
      'Meridian Financial Group escalated an internal alert after overnight wire-reconciliation traffic spiked from finance workstation 10.42.8.14 toward an unapproved staging endpoint. Review the preserved incident artefacts, distinguish observed telemetry from analytical conclusions, correlate the staging host across logs and packet captures, and pinpoint the compromised service account.',
    category: 'digital-forensics',
    difficulty: 'intermediate',
    estimatedMinutes: 25,
    learningObjectives: [
      'Trace an unauthorized outbound transfer using correlated DNS, HTTP, and authentication records.',
      'Separate directly observed artefact facts from derived correlation findings.',
      'Verify integrity preservation with SHA-256 digests prior to drawing incident conclusions.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-bl-account',
        title: 'Identify the Compromised Service Account',
        description:
          'Examine the Meridian authentication extract and determine which account authenticated from the staging workstation outside business hours.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 35,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'Which account logged an anomalous off-hours token exchange preceding the outbound staging upload?',
          fixture: {
            label: 'Meridian Auth Extract (CASE-2026-101)',
            disclaimer:
              'Preserved incident reference pack — analysed offline without touching live infrastructure.',
            format: 'json-lines',
            content: [
              '{"ts":"2026-11-04T02:11:04Z","host":"fin-ws-04","src":"10.42.8.14","account":"svc-ledger-sync","event":"kerberos_tgt_issued","status":"ok"}',
              '{"ts":"2026-11-04T02:12:19Z","host":"fin-ws-04","src":"10.42.8.14","account":"svc-ledger-sync","event":"vault_secret_read","scope":"treasury-export","status":"ok"}',
              '{"ts":"2026-11-04T02:13:02Z","host":"fin-ws-04","src":"10.42.8.14","account":"svc-ledger-sync","event":"http_post","dst":"198.51.100.77","path":"/ingest/q4"}',
              '{"ts":"2026-11-04T08:02:11Z","host":"fin-ws-04","src":"10.42.8.14","account":"m.patel","event":"interactive_login","status":"ok"}',
            ].join('\n'),
          },
          options: [
            { id: 'opt-mpatel', label: 'm.patel' },
            { id: 'opt-svc-ledger', label: 'svc-ledger-sync' },
            { id: 'opt-svc-backup', label: 'svc-backup-ro' },
            { id: 'opt-admin-local', label: 'local-auditor' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-svc-ledger' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-bl-account',
            evidenceType: 'challenge-submission',
            description: 'Account identification grounded in preserved authentication log.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-bl-endpoint',
        title: 'Correlate the External Staging Destination',
        description:
          'Record the external IPv4 address that received the /ingest/q4 POST request.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-bl-account'],
        points: 35,
        allowSkip: false,
        interaction: {
          interactionType: 'structured-fields',
          prompt: 'Enter the destination IPv4 address and HTTP request path observed in the ledger extract.',
          fields: [
            {
              key: 'destination_ip',
              label: 'Destination IPv4',
              inputKind: 'text',
              placeholder: 'e.g. 198.51.100.x',
              maxLength: 32,
            },
            {
              key: 'request_path',
              label: 'HTTP Path',
              inputKind: 'text',
              placeholder: '/path',
              maxLength: 64,
            },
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
                destination_ip: { match: 'exact', value: '198.51.100.77' },
                request_path: { match: 'exact', value: '/ingest/q4' },
              },
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-bl-endpoint',
            evidenceType: 'structured-observation',
            description: 'Correlated destination IP and URI from preserved telemetry.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-bl-epistemic',
        title: 'Classify the Evidence Integrity Claim',
        description:
          'Choose the accurate statement describing what a matching SHA-256 hash in the local evidence locker proves.',
        kind: 'primary',
        order: 3,
        dependsOn: ['obj-bl-endpoint'],
        points: 30,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt: 'Which statement accurately captures the epistemic guarantee of a local SHA-256 evidence digest?',
          options: [
            {
              id: 'opt-proof-unmodified',
              label: 'It confirms the stored bytes match the digest recorded at intake, without defending against an OS administrator rewriting both',
            },
            {
              id: 'opt-proof-hardware',
              label: 'It provides hardware-backed court admissibility against local root tampering',
            },
            {
              id: 'opt-proof-malicious',
              label: 'It automatically classifies the file as confirmed malicious',
            },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-proof-unmodified' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-bl-epistemic',
            evidenceType: 'challenge-submission',
            description: 'Verified understanding of local SHA-256 integrity limits.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-bl-1',
        objectiveId: 'obj-bl-account',
        level: 1,
        title: 'Compare event timestamps',
        content: 'Look at the three events between 02:11Z and 02:13Z before m.patel logged in at 08:02Z.',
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
    author: 'KYJI CYBERLAB Forensics Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  18. OPERATION: INSIDER SIGNAL — Northbridge Logistics (Phase 8)         */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-forensics-insider-signal',
    version: '1.0.0',
    title: 'OPERATION: INSIDER SIGNAL',
    shortDescription:
      'Audit suspicious PDF metadata, archive path traversal indicators, and mixed-timezone access records at Northbridge Logistics.',
    scenarioNarrative:
      'Security engineering at Northbridge Logistics quarantined an outbound freight-manifest bundle submitted shortly before a regional dispatch handover. Inspect the static PDF dictionary indicators and archive entry metadata without executing any content, then normalize the conflicting workstation timestamps.',
    category: 'digital-forensics',
    difficulty: 'intermediate',
    estimatedMinutes: 20,
    learningObjectives: [
      'Recognize active PDF dictionary tokens such as /JavaScript and /OpenAction via static inspection.',
      'Spot archive path-traversal entries before any extraction occurs.',
      'Account for explicit timezone offsets when correlating multi-region event logs.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-is-static-flags',
        title: 'Flag High-Risk Static Artefact Indicators',
        description:
          'Select the two indicators from the quarantined manifest report that require analyst escalation without executing the file.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'multi-choice',
          prompt: 'Which two static inspection indicators in the Northbridge bundle warrant escalation?',
          fixture: {
            label: 'Quarantined Manifest Metadata (CASE-2026-102)',
            disclaimer:
              'Static metadata report generated without decompressing archive members or rendering active PDF content.',
            format: 'config-text',
            content: [
              'archive: manifest_q4_dispatch.zip',
              'entry_1: docs/summary.txt (612 bytes, method=store)',
              'entry_2: ../../etc/cron.d/sync (240 bytes, flag=path-traversal)',
              'pdf: invoice_reconcile.pdf (entropy=5.42 bits/byte)',
              'pdf_tokens: /Type /Catalog /OpenAction /JavaScript',
              'author: dispatch-export',
            ].join('\n'),
          },
          options: [
            { id: 'opt-traversal', label: 'Archive member ../../etc/cron.d/sync (path-traversal)' },
            { id: 'opt-js-pdf', label: 'PDF dictionary tokens /OpenAction and /JavaScript' },
            { id: 'opt-store', label: 'docs/summary.txt stored uncompressed' },
            { id: 'opt-entropy', label: 'Entropy value of 5.42 bits/byte' },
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
              expectedOptionIds: ['opt-traversal', 'opt-js-pdf'],
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-is-flags',
            evidenceType: 'challenge-submission',
            description: 'Static metadata indicators flagged without file execution.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-is-utc',
        title: 'Normalize Mixed-Timezone Access Time',
        description:
          'Convert the regional dispatch badge event "2026-11-05T14:30:00+02:00" to UTC ISO-8601 format.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-is-static-flags'],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'text-answer',
          prompt: 'What is 2026-11-05T14:30:00+02:00 expressed in UTC (YYYY-MM-DDTHH:MM:SSZ)?',
          maxTextLength: 40,
        },
        validation: {
          validatorType: 'text-response-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [
            {
              kind: 'text-token-match',
              requiredTokens: ['2026-11-05T12:30:00Z'],
              caseSensitive: false,
            },
          ],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-is-utc',
            evidenceType: 'challenge-submission',
            description: 'Verified UTC timestamp normalization preserving offset conversion.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-is-1',
        objectiveId: 'obj-is-utc',
        level: 1,
        title: 'Subtract the positive offset',
        content: 'A +02:00 offset is two hours ahead of UTC, so subtract two hours from 14:30.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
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
    author: 'KYJI CYBERLAB Forensics Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  19. OPERATION: GHOST TRAFFIC — Helios Energy Partners (Phase 8)         */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-forensics-ghost-traffic',
    version: '1.0.0',
    title: 'OPERATION: GHOST TRAFFIC',
    shortDescription:
      'Analyze reconstructed DNS, TLS SNI, and internal flow telemetry from the Helios Energy Partners substation gateway.',
    scenarioNarrative:
      'An overnight span capture from the Helios Energy Partners operations gateway recorded unusually long DNS labels alongside a TLS ClientHello targeting a non-baseline SNI host. Inspect the session reconstruction, identify the suspicious DNS channel pattern, and document the internal pivot host.',
    category: 'network-security',
    difficulty: 'advanced',
    estimatedMinutes: 30,
    learningObjectives: [
      'Detect anomalous DNS label lengths consistent with encoded staging or tunneling.',
      'Correlate internal source IPs across DNS queries and TLS ClientHello SNI metadata.',
      'State honest packet-capture visibility limits when payload encryption is active.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-gt-dns-host',
        title: 'Identify the Originating Internal Host',
        description:
          'Determine which internal IPv4 host generated both the long-label DNS query and the outbound TLS SNI session.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'Which internal IPv4 host originated the encoded DNS lookup and the TLS session to sync-relay.helios-cdn-check.example?',
          fixture: {
            label: 'Helios Reconstructed Sessions (CASE-2026-103)',
            disclaimer:
              'Flow and header metadata parsed from the preserved gateway packet capture; encrypted TLS payloads remain opaque.',
            format: 'table',
            content: [
              'PROTO | SRC             | DST             | DETAIL',
              'UDP   | 10.88.12.21:531 | 10.88.0.10:53   | DNS Q=61646d696e2d6578706f72742d6b65793031.telemetry.helios-cdn-check.example',
              'TCP   | 10.88.12.21:498 | 203.0.113.44:443| TLSv1.3 SNI=sync-relay.helios-cdn-check.example',
              'TCP   | 10.88.12.09:502 | 10.88.0.20:443  | TLSv1.3 SNI=scada-ui.helios.internal',
            ].join('\n'),
          },
          options: [
            { id: 'opt-host-21', label: '10.88.12.21' },
            { id: 'opt-host-09', label: '10.88.12.09' },
            { id: 'opt-dns-10', label: '10.88.0.10' },
            { id: 'opt-ext-44', label: '203.0.113.44' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-host-21' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-gt-host',
            evidenceType: 'challenge-submission',
            description: 'Internal source IP correlated across DNS and TLS SNI.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-gt-observation',
        title: 'Assess Encrypted Channel Visibility',
        description:
          'Select the accurate limitation statement for the observed TLSv1.3 session to 203.0.113.44.',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-gt-dns-host'],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt: 'Without session keys or endpoint telemetry, what can be stated reliably from the TLSv1.3 capture alone?',
          options: [
            {
              id: 'opt-meta-only',
              label: 'Handshake metadata (IPs, ports, TLS version, SNI) is observed; application payload contents are not visible',
            },
            {
              id: 'opt-exfil-confirmed',
              label: 'Exact exfiltrated database table names can be recovered from the packet headers',
            },
            {
              id: 'opt-benign',
              label: 'Encrypted TLSv1.3 traffic guarantees the destination is authorized',
            },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-meta-only' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-gt-limit',
            evidenceType: 'challenge-submission',
            description: 'Accurate epistemic boundary applied to encrypted network capture.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-gt-1',
        objectiveId: 'obj-gt-dns-host',
        level: 1,
        title: 'Check the shared source column',
        content: 'Trace which internal IP appears on both the long-label DNS row and the external TLSv1.3 row.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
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
    author: 'KYJI CYBERLAB Forensics Team',
    source: 'kyji-bundled',
  }),

  /* ------------------------------------------------------------------------ */
  /*  20. OPERATION: LAST KNOWN STATE — Vanguard Biometrics (Phase 8)         */
  /* ------------------------------------------------------------------------ */
  defineMission({
    id: 'mission-forensics-last-known-state',
    version: '1.0.0',
    title: 'OPERATION: LAST KNOWN STATE',
    shortDescription:
      'Reconstruct service tampering, clock skew notes, and evidence chain-of-custody records at Vanguard Biometrics.',
    scenarioNarrative:
      'Following a sudden restart on Vanguard Biometrics identity gateway vg-id-02, responders collected system logs, a process snapshot, and a post-incident audit export. Reconcile the ambiguous local timestamp, verify the sequence of privilege changes, and preserve a sound chain-of-custody finding.',
    category: 'incident-response',
    difficulty: 'advanced',
    estimatedMinutes: 25,
    learningObjectives: [
      'Flag ambiguous timestamps lacking explicit timezone designators during timeline reconstruction.',
      'Reconstruct causal sequence across authentication, process execution, and log truncation events.',
      'Document residual uncertainty and missing evidence gaps in forensic findings.',
    ],
    environmentMode: 'fixture-only',
    requiredCapabilities: [],
    prerequisites: [],
    requiredLab: null,
    objectives: [
      {
        id: 'obj-lks-sequence',
        title: 'Order the Incident Sequence',
        description:
          'Review the Vanguard Biometrics extract and select the event that indicates potential anti-forensic log interference.',
        kind: 'primary',
        order: 1,
        dependsOn: [],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'config-inspection',
          prompt:
            'Which line from vg-id-02 indicates deliberate or anomalous audit visibility loss prior to host reboot?',
          fixture: {
            label: 'Vanguard Gateway Extract (CASE-2026-104)',
            disclaimer:
              'Preserved incident records from gateway vg-id-02. Timestamp line 2 lacks a timezone offset.',
            format: 'config-text',
            content: [
              '2026-11-06T03:01:12Z sshd[1882]: Accepted publickey for ops-deploy from 10.19.4.8',
              'Nov 06 03:02:44 vg-id-02 sudo[2104]: ops-deploy : COMMAND=/usr/bin/systemctl stop auditd',
              '2026-11-06T03:03:09Z kernel: systemd-journald rotated runtime journal (gap detected)',
              '2026-11-06T03:05:00Z systemd: Reboot initiated by ops-deploy',
            ].join('\n'),
          },
          options: [
            { id: 'opt-ssh', label: 'Accepted publickey for ops-deploy from 10.19.4.8' },
            { id: 'opt-stop-auditd', label: 'sudo command executing systemctl stop auditd' },
            { id: 'opt-reboot', label: 'Reboot initiated at 03:05:00Z' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-stop-auditd' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-lks-seq',
            evidenceType: 'challenge-submission',
            description: 'Identified audit-visibility disruption event in preserved logs.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
      {
        id: 'obj-lks-confidence',
        title: 'Assign Timestamp Confidence',
        description:
          'Select the correct timestamp confidence classification for "Nov 06 03:02:44 vg-id-02".',
        kind: 'primary',
        order: 2,
        dependsOn: ['obj-lks-sequence'],
        points: 50,
        allowSkip: false,
        interaction: {
          interactionType: 'single-choice',
          prompt:
            'Because "Nov 06 03:02:44" omits both a year and timezone offset, how should KYJI CYBERLAB classify it?',
          options: [
            { id: 'opt-exact-utc', label: 'exact-utc — fully unambiguous UTC' },
            { id: 'opt-ambiguous', label: 'ambiguous / local-assumed — timezone and year require corroboration' },
            { id: 'opt-discard', label: 'discard — delete the event from the timeline' },
          ],
        },
        validation: {
          validatorType: 'choice-validator',
          validatorVersion: '1.0.0',
          trustLevel: 'controlled-fixture',
          mode: 'all',
          conditions: [{ kind: 'exact-choice', expectedOptionId: 'opt-ambiguous' }],
          failureBehaviour: 'reject-allow-retry',
        },
        evidenceRequirements: [
          {
            id: 'ev-lks-ts',
            evidenceType: 'challenge-submission',
            description: 'Honest timestamp uncertainty classification preserved.',
            requiredTrustClass: 'user-submission',
          },
        ],
      },
    ],
    hints: [
      {
        id: 'hint-lks-1',
        objectiveId: 'obj-lks-confidence',
        level: 1,
        title: 'Never fabricate missing offsets',
        content: 'Syslog headers without a timezone offset must be preserved with explicit uncertainty rather than deleted or promoted to exact-utc.',
        scorePenalty: 5,
      },
    ],
    scoringRules: {
      maxScore: 110,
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
    author: 'KYJI CYBERLAB Forensics Team',
    source: 'kyji-bundled',
  }),
  ...PHASE9_MISSIONS,
];
