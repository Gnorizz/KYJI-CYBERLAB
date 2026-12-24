import { createHash } from 'node:crypto';
import {
  CourseAssessmentQuestionSchema,
  CourseModuleSchema,
  type AcademyDifficulty,
  type CourseAssessmentQuestion,
  type CourseModule,
} from '@shared/contracts/academy';

export interface LearningPathDefinition {
  readonly id: string;
  readonly title: string;
  readonly subtitle: string;
  readonly description: string;
  readonly difficulty: AcademyDifficulty;
  readonly estimatedHours: number;
  readonly courseIds: readonly string[];
  readonly capabilityNote: string | null;
}

export interface CourseDefinition {
  readonly id: string;
  readonly pathId: string;
  readonly title: string;
  readonly description: string;
  readonly difficulty: AcademyDifficulty;
  readonly estimatedMinutes: number;
  readonly prerequisites: readonly string[];
  readonly learningObjectives: readonly string[];
  readonly linkedMissionIds: readonly string[];
  readonly passingScorePercent: number;
  readonly modules: readonly CourseModule[];
  readonly assessmentQuestions: readonly CourseAssessmentQuestion[];
}

export function computeCurriculumHash(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex');
}

export const ACADEMY_LEARNING_PATHS: readonly LearningPathDefinition[] = Object.freeze([
  {
    id: 'path-cyber-fundamentals',
    title: 'Cybersecurity & Systems Foundations',
    subtitle: 'Architecture, Linux hardening, Windows/AD identity boundaries, and core risk controls',
    description:
      'Build grounded operational literacy from isolation fundamentals and Linux host administration through identity and Windows Active Directory trust engineering.',
    difficulty: 'introductory',
    estimatedHours: 6.5,
    courseIds: [
      'course-sec-foundations',
      'course-linux-sys-sec',
      'course-iam-windows-ad',
    ],
    capabilityNote: null,
  },
  {
    id: 'path-network-offensive',
    title: 'Network Analysis & Adversary Operations',
    subtitle: 'Packet inspection, discovery, enumeration, and web security mechanics',
    description:
      'Develop disciplined operator methodology inside scoped isolated segments: packet flow forensics, host/service discovery, HTTP hygiene, and multi-stage adversary tradecraft.',
    difficulty: 'intermediate',
    estimatedHours: 9.0,
    courseIds: [
      'course-net-pcap',
      'course-recon-enum',
      'course-web-offensive',
    ],
    capabilityNote:
      'Live tool execution courses require an active isolated Docker lab. Standalone lesson reading, practical verifications, and fixture-based missions run offline without Docker.',
  },
  {
    id: 'path-defensive-ir',
    title: 'Defensive Monitoring, IR & Digital Forensics',
    subtitle: 'Event normalization, detection engineering, containment, and evidence integrity',
    description:
      'Master defensive security operations from raw log normalization and detection rules through alert triage, bounded containment actions, static artefact triage, and dual-timestamp forensics.',
    difficulty: 'advanced',
    estimatedHours: 10.0,
    courseIds: [
      'course-defensive-monitoring',
      'course-incident-response',
      'course-digital-forensics',
    ],
    capabilityNote: null,
  },
  {
    id: 'path-enterprise-arch',
    title: 'Enterprise Architecture, Threat Intel & Purple Ops',
    subtitle: 'Multi-host segmentation, cloud IAM boundaries, campaign correlation, and executive dossiers',
    description:
      'Design and validate multi-segment enterprise cyber ranges, audit cross-account cloud trust policies, correlate multi-stage threat campaigns, and bridge adversary-to-defender reporting.',
    difficulty: 'expert',
    estimatedHours: 11.0,
    courseIds: [
      'course-enterprise-segmentation',
      'course-cloud-threat-intel',
      'course-purple-reporting',
    ],
    capabilityNote:
      'Windows Active Directory domain-controller labs require Hyper-V or VirtualBox VMs locally. Docker containers in KYJI execute Linux and network workloads only.',
  },
]);

const RAW_COURSES: readonly CourseDefinition[] = [
  /* ------------------------------------------------------------------------ */
  /*  PATH 1: Cybersecurity & Systems Foundations                             */
  /* ------------------------------------------------------------------------ */
  {
    id: 'course-sec-foundations',
    pathId: 'path-cyber-fundamentals',
    title: 'Security Architecture & Least-Privilege Controls',
    description:
      'Core defensive design principles: network segmentation, container least privilege, trust boundaries, and escalation severity calibration.',
    difficulty: 'introductory',
    estimatedMinutes: 110,
    prerequisites: [],
    learningObjectives: [
      'Distinguish isolated RFC1918 networks from host-network bridges.',
      'Apply capability dropping, no-new-privileges, and read-only filesystems.',
      'Calibrate severity and escalation thresholds from concrete operational evidence.',
    ],
    linkedMissionIds: ['mission-intro-isolation-triage', 'mission-incident-escalation-drill'],
    passingScorePercent: 70,
    modules: [
      {
        id: 'mod-sec-found-1',
        order: 1,
        title: 'Trust Boundaries & Network Isolation',
        summary: 'Preventing lateral egress and host exposure in local cyber ranges.',
        lessons: [
          {
            id: 'les-sec-isolation',
            moduleId: 'mod-sec-found-1',
            order: 1,
            title: 'Internal Subnets & Host Isolation Invariants',
            summary: 'Why cyber ranges bind exclusively to internal subnets and loopback interfaces.',
            estimatedMinutes: 25,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Zero-Egress Segment Architecture',
                paragraphs: [
                  'Every training lab introduces intentionally vulnerable services, weak credentials, or risky daemons. Exposing those targets on a host interface or public bridge transforms a controlled learning range into an external attack surface.',
                  'KYJI CYBERLAB enforces three structural invariants across Docker ranges: private RFC1918 CIDR blocks (such as 172.28.0.0/16), internal bridge isolation with outbound internet disabled, and loopback-only (127.0.0.1) port publishing when host access is explicitly required.',
                ],
              },
              {
                kind: 'diagram',
                title: 'Isolated Internal Lab vs. Host Exposure',
                caption: 'Traffic flow enforced by isolated internal Docker bridge policies.',
                asciiDiagram: [
                  '+---------------------------------------------------+',
                  '| Host Workstation (127.0.0.1 loopback only)        |',
                  '|   [KYJI Execution Broker]                         |',
                  '+-----------------------+---------------------------+',
                  '                        | scoped bridge (no egress)',
                  '+-----------------------v---------------------------+',
                  '| Internal Subnet: 172.28.10.0/24 (--internal)      |',
                  '|   web-01 (172.28.10.10) <-> client (172.28.10.20) |',
                  '|   Outbound Internet: BLOCKED (allowInternet=false)|',
                  '+---------------------------------------------------+',
                ].join('\n'),
              },
              {
                kind: 'reference-table',
                title: 'Lab Isolation Policy Matrix',
                columns: ['Control', 'Compliant Setting', 'Risk if Violated'],
                rows: [
                  ['hostNetwork', 'false', 'Target shares host NIC and loopback services'],
                  ['allowInternet', 'false', 'Outbound C2 callbacks or package downloads possible'],
                  ['publishedPorts hostIp', '127.0.0.1 / ::1', 'LAN peers can reach intentionally weak lab ports'],
                  ['privileged', 'false', 'Full host kernel device and capability escape'],
                ],
              },
              {
                kind: 'glossary-terms',
                title: 'Foundational Terms',
                terms: [
                  { term: 'RFC1918', definition: 'Private IPv4 address blocks reserved for internal routing: 10/8, 172.16/12, and 192.168/16.' },
                  { term: 'Loopback Binding', definition: 'Restricting a listening socket to 127.0.0.1 so remote hosts on the LAN cannot connect.' },
                  { term: 'Trust Boundary', definition: 'An architectural border where data or execution crosses between differing privilege levels.' },
                ],
              },
            ],
            knowledgeCheck: {
              question: 'Which published port configuration maintains host-LAN isolation while permitting local operator inspection?',
              options: [
                { id: 'opt-all', label: '0.0.0.0:8080 -> container:8080' },
                { id: 'opt-loopback', label: '127.0.0.1:8080 -> container:8080' },
                { id: 'opt-hostnet', label: 'hostNetwork: true with no port mapping' },
              ],
              expectedOptionId: 'opt-loopback',
              explanation: 'Binding to 127.0.0.1 limits socket reachability to the local host rather than exposing vulnerable lab daemons on the LAN.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Lab Network Isolation Triage',
              instructions: 'Launch and complete the introductory mission "Lab Network Isolation Triage" in Missions & Campaigns.',
              linkedMissionId: 'mission-intro-isolation-triage',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-intro-isolation-triage'],
          },
          {
            id: 'les-sec-escalation',
            moduleId: 'mod-sec-found-1',
            order: 2,
            title: 'Severity Calibration & Incident Escalation',
            summary: 'Separating isolated noise from multi-signal compromise indicators before paging responders.',
            estimatedMinutes: 25,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Evidence-First Escalation',
                paragraphs: [
                  'False escalations burn responder capacity while underestimated incidents lengthen dwell time. Analysts classify severity by corroborating authentication logs, process lineages, network egress, and affected asset tier rather than reacting to a single banner or failed login.',
                ],
              },
              {
                kind: 'terminal-output',
                title: 'Sample Correlated Triage Sequence',
                output: [
                  '02:14:09Z web-gw-01  HTTP 404 scan burst (140 req/10s) from 172.28.10.99 [Low: recon noise]',
                  '02:16:41Z auth-svc   Accepted publickey svc-deploy from 172.28.10.99 [High: unexpected source]',
                  '02:17:02Z auth-svc   sudo: svc-deploy COMMAND=/usr/bin/cat /etc/shadow [Critical: credential access]',
                ].join('\n'),
                takeaway: 'Reconnaissance noise escalates to Critical only once anomalous authentication and privileged file access corroborate compromise.',
              },
            ],
            knowledgeCheck: {
              question: 'Why must analysts distinguish observed log facts from hypotheses in escalation notes?',
              options: [
                { id: 'opt-facts', label: 'So responders act on verified timestamps/hashes while testing unconfirmed hypotheses safely' },
                { id: 'opt-speed', label: 'To skip preservation of raw artefacts during containment' },
              ],
              expectedOptionId: 'opt-facts',
              explanation: 'Explicitly separating confirmed log observations from interpretations prevents misattribution and misguided containment actions.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Incident Escalation Drill',
              instructions: 'Complete "Incident Escalation Drill" inside Missions & Campaigns.',
              linkedMissionId: 'mission-incident-escalation-drill',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-incident-escalation-drill'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-sec-1',
        prompt: 'Which combination satisfies KYJI CYBERLAB least-privilege container defaults?',
        options: [
          { id: 'a', label: 'capDropAll: true, noNewPrivileges: true, privileged: false' },
          { id: 'b', label: 'privileged: true, capDropAll: false' },
          { id: 'c', label: 'hostNetwork: true, allowInternet: true' },
        ],
        expectedOptionId: 'a',
        rationale: 'Dropping all Linux capabilities and blocking privilege escalation prevents trivial container breakouts.',
      },
      {
        id: 'q-sec-2',
        prompt: 'Why does KYJI restrict published container ports to 127.0.0.1?',
        options: [
          { id: 'a', label: 'To improve DNS latency' },
          { id: 'b', label: 'To prevent local-network peers from reaching intentionally vulnerable lab services' },
          { id: 'c', label: 'To bypass Docker subnet routing' },
        ],
        expectedOptionId: 'b',
        rationale: 'Loopback binding ensures only processes on the host workstation can reach mapped ports.',
      },
      {
        id: 'q-sec-3',
        prompt: 'When does a recon scan escalate to an active compromise incident?',
        options: [
          { id: 'a', label: 'Whenever HTTP 404 responses appear' },
          { id: 'b', label: 'When corroborated by unexpected authentication, privilege use, or data staging evidence' },
          { id: 'c', label: 'Only after a reboot occurs' },
        ],
        expectedOptionId: 'b',
        rationale: 'Single unauthenticated scan probes are routine noise unless followed by post-exploitation evidence.',
      },
    ],
  },
  {
    id: 'course-linux-sys-sec',
    pathId: 'path-cyber-fundamentals',
    title: 'Linux Host Hardening & Access Control',
    description:
      'Audit SSH daemon configuration, sudoers least privilege, SUID binaries, systemd sandboxing, and container read-only root filesystems.',
    difficulty: 'introductory',
    estimatedMinutes: 120,
    prerequisites: ['course-sec-foundations'],
    learningObjectives: [
      'Identify dangerous sshd_config and sudoers misconfigurations.',
      'Audit setuid/setgid binaries and excessive Linux capabilities.',
      'Verify read-only container root filesystems with bounded tmpfs.',
    ],
    linkedMissionIds: ['mission-linux-hardening-audit', 'mission-docker-isolation-verify'],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-linux-1',
        order: 1,
        title: 'SSH, Sudoers & Privilege Surface Auditing',
        summary: 'Detecting local privilege escalation primitives on Linux servers.',
        lessons: [
          {
            id: 'les-linux-ssh-sudo',
            moduleId: 'mod-linux-1',
            order: 1,
            title: 'Auditing OpenSSH, Sudoers & SUID Binaries',
            summary: 'Pinpointing authentication weaknesses and wildcard NOPASSWD escalation paths.',
            estimatedMinutes: 35,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Privilege Escalation via Configuration Drift',
                paragraphs: [
                  'Linux compromises frequently transition from low-privilege service accounts to root through configuration drift: PasswordAuthentication enabled alongside PermitRootLogin yes, overly broad NOPASSWD entries in /etc/sudoers.d/, or unexpected SUID binaries writable or exploitable via GTFOBins techniques.',
                ],
              },
              {
                kind: 'command-example',
                title: 'Inspecting Effective Sudo Privileges & SUID Binaries',
                language: 'bash',
                command: 'sshd -T | grep -E "permitrootlogin|passwordauthentication" && find / -perm -4000 -type f 2>/dev/null',
                annotation: 'Validates live sshd runtime configuration and enumerates root-owned SUID executables.',
              },
              {
                kind: 'terminal-output',
                title: 'Audit Output Highlighting High-Risk Escalation Vectors',
                output: [
                  'permitrootlogin prohibit-password',
                  'passwordauthentication yes',
                  '/etc/sudoers.d/ops: ops-agent ALL=(ALL) NOPASSWD: /usr/bin/find, /usr/bin/vim',
                  '/usr/local/bin/backup-helper  (-rwsr-xr-x root root)',
                ].join('\n'),
                takeaway: 'Granting NOPASSWD on /usr/bin/find or /usr/bin/vim permits immediate root shell execution (-exec /bin/sh or :!sh).',
              },
            ],
            knowledgeCheck: {
              question: 'Which sudoers entry grants an immediate trivial root escape without knowing a password?',
              options: [
                { id: 'opt-find', label: 'ops-agent ALL=(ALL) NOPASSWD: /usr/bin/find' },
                { id: 'opt-status', label: 'ops-agent ALL=(root) NOPASSWD: /usr/bin/systemctl status app.service' },
              ],
              expectedOptionId: 'opt-find',
              explanation: '`find` supports `-exec`, enabling execution of arbitrary commands as the target user (root).',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Linux Hardening Audit',
              instructions: 'Complete the "Linux Hardening & Privilege Audit" mission.',
              linkedMissionId: 'mission-linux-hardening-audit',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-linux-hardening-audit', 'mission-docker-isolation-verify'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-linux-1',
        prompt: 'Which SSH daemon setting blocks direct interactive root logins while permitting key-based non-root logins?',
        options: [
          { id: 'a', label: 'PermitRootLogin no' },
          { id: 'b', label: 'PermitRootLogin yes' },
          { id: 'c', label: 'PermitEmptyPasswords yes' },
        ],
        expectedOptionId: 'a',
        rationale: '`PermitRootLogin no` forces operators to authenticate as named non-root accounts first, preserving audit attribution.',
      },
      {
        id: 'q-linux-2',
        prompt: 'Why should writable container paths be isolated to bounded tmpfs mounts when readOnlyRootFs is enabled?',
        options: [
          { id: 'a', label: 'It allows root to modify /etc/passwd permanently' },
          { id: 'b', label: 'It blocks persistent binary tampering inside the container image layer while allowing bounded /tmp scratch files' },
          { id: 'c', label: 'It disables SELinux and seccomp' },
        ],
        expectedOptionId: 'b',
        rationale: 'Read-only root filesystems stop adversaries from dropping persistent tooling across system directories.',
      },
      {
        id: 'q-linux-3',
        prompt: 'What does `capDropAll: true` accomplish on a Linux container?',
        options: [
          { id: 'a', label: 'Strips Linux POSIX capabilities like CAP_NET_RAW and CAP_SYS_ADMIN by default' },
          { id: 'b', label: 'Disables all TCP networking' },
          { id: 'c', label: 'Encrypts container memory' },
        ],
        expectedOptionId: 'a',
        rationale: 'Dropping all capabilities reduces kernel attack surface even if a process runs as UID 0 inside the namespace.',
      },
    ],
  },
  {
    id: 'course-iam-windows-ad',
    pathId: 'path-cyber-fundamentals',
    title: 'Identity, Windows Security & Active Directory Trust',
    description:
      'Analyze Kerberos SPN exposure, delegation risk, Tier-0 boundaries, and modern IAM token scoping. Explicitly documents VM provider requirements for live Windows AD.',
    difficulty: 'intermediate',
    estimatedMinutes: 135,
    prerequisites: ['course-linux-sys-sec'],
    learningObjectives: [
      'Identify Kerberoastable service accounts and Unconstrained Delegation hosts.',
      'Enforce Tier-0 administrative boundary separation in Active Directory.',
      'Recognize runtime boundaries: live AD domain controllers require Hyper-V/VirtualBox VMs rather than Docker Linux containers.',
    ],
    linkedMissionIds: ['mission-windows-ad-trust-audit', 'mission-iam-privilege-audit'],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-ad-1',
        order: 1,
        title: 'Active Directory Trust & Kerberos Attack Surface',
        summary: 'Diagnosing delegation misconfigurations and SPN privilege escalation without unverified Docker AD emulation.',
        lessons: [
          {
            id: 'les-ad-kerberos',
            moduleId: 'mod-ad-1',
            order: 1,
            title: 'SPN Exposure, Delegation & Tier-0 Architecture',
            summary: 'Auditing directory trust graphs and separating domain control planes.',
            estimatedMinutes: 40,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Kerberos & Directory Tiering',
                paragraphs: [
                  'In enterprise Active Directory forests, lateral movement rarely exploits network memory corruption first — it exploits identity graph relationships: service principal names (SPNs) tied to human/privileged accounts with weak passwords, hosts trusted for Unconstrained Delegation caching TGTs in LSASS memory, and helpdesk accounts holding WriteDacl permissions on Tier-0 groups.',
                  'Capability honesty note: Docker containers on Windows/Linux execute Linux ELF workloads only. Running real Windows Server Active Directory domain controllers requires Hyper-V or VirtualBox guest VMs registered locally; KYJI provides diagnostic architecture missions offline and inspects VM providers via Phase 7 without emulating AD inside Docker.',
                ],
              },
              {
                kind: 'reference-table',
                title: 'Active Directory High-Risk Identity Primitives',
                columns: ['Indicator', 'Risk Mechanism', 'Remediation'],
                rows: [
                  ['User account with SPN + AdminCount=1', 'Offline TGS crack (Kerberoasting) yields Tier-0 privileges', 'Migrate to gMSA (240-byte rotating keys) & strip AdminCount'],
                  ['TRUSTED_FOR_DELEGATION on member server', 'Caches inbound caller TGTs in memory for impersonation', 'Disable Unconstrained Delegation; use Resource-Based Constrained Delegation'],
                  ['Domain Admin logon on workstation', 'Credential theft exposes entire forest control plane', 'Enforce Tier-0 Authentication Policy Silos & PAWs'],
                ],
              },
            ],
            knowledgeCheck: {
              question: 'Why does KYJI document Active Directory labs as VM-dependent rather than provisioning AD in Docker containers?',
              options: [
                { id: 'opt-honest', label: 'Docker runs Linux containers; authentic Windows AD/LSASS/GPO behavior requires real Windows VMs via Hyper-V/VirtualBox' },
                { id: 'opt-port', label: 'Because TCP port 88 is reserved by HTTP' },
              ],
              expectedOptionId: 'opt-honest',
              explanation: 'KYJI avoids fake Windows emulation inside Linux containers and states local VM provider boundaries transparently.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Active Directory Trust Audit',
              instructions: 'Complete "Active Directory Trust & Delegation Audit" and "IAM Role & Service Principal Audit".',
              linkedMissionId: 'mission-windows-ad-trust-audit',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-windows-ad-trust-audit', 'mission-iam-privilege-audit'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-ad-1',
        prompt: 'What mitigates offline Kerberoasting against service accounts most effectively?',
        options: [
          { id: 'a', label: 'Group Managed Service Accounts (gMSA) with automated long random keys' },
          { id: 'b', label: 'Enabling DES encryption on the KDC' },
          { id: 'c', label: 'Granting Domain Admin to every service account' },
        ],
        expectedOptionId: 'a',
        rationale: 'gMSAs rotate 120-240 byte cryptographic passwords automatically, rendering offline dictionary attacks infeasible.',
      },
      {
        id: 'q-ad-2',
        prompt: 'Why is Unconstrained Delegation dangerous on non-Domain Controller servers?',
        options: [
          { id: 'a', label: 'It disables DNS resolution' },
          { id: 'b', label: 'Any authenticated user connecting forwards a copy of their TGT into server memory' },
          { id: 'c', label: 'It forces TLS 1.0' },
        ],
        expectedOptionId: 'b',
        rationale: 'Attackers compromising a server with Unconstrained Delegation can extract cached TGTs for privileged callers.',
      },
      {
        id: 'q-ad-3',
        prompt: 'Which KYJI Phase 7 subsystem checks whether local Hyper-V or VirtualBox VMs are available?',
        options: [
          { id: 'a', label: 'VM Provider Registry inspection' },
          { id: 'b', label: 'Docker bridge auto-pull' },
          { id: 'c', label: 'Static PDF exporter' },
        ],
        expectedOptionId: 'a',
        rationale: 'Phase 7 VmProviderRegistry detects Hyper-V and VirtualBox availability read-only without fabricating Windows targets.',
      },
    ],
  },

  /* ------------------------------------------------------------------------ */
  /*  PATH 2: Network Analysis & Adversary Operations                         */
  /* ------------------------------------------------------------------------ */
  {
    id: 'course-net-pcap',
    pathId: 'path-network-offensive',
    title: 'Network Analysis, DNS & PCAP Forensics',
    description:
      'Analyze TCP/UDP sessions, anomalous DNS TXT exfiltration, and encrypted TLS metadata limits honestly using real packet evidence.',
    difficulty: 'intermediate',
    estimatedMinutes: 140,
    prerequisites: ['course-sec-foundations'],
    learningObjectives: [
      'Trace originating internal hosts across DNS queries and TCP flows.',
      'Detect DNS tunnelling and suspicious high-entropy subdomains.',
      'State encrypted TLS metadata visibility limits accurately without overclaiming payload decryption.',
    ],
    linkedMissionIds: ['mission-dns-egress-forensics', 'mission-forensics-ghost-traffic'],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-pcap-1',
        order: 1,
        title: 'Packet Metadata, DNS Tunnelling & TLS Limits',
        summary: 'Reading PCAP sessions accurately while preserving epistemic honesty on encrypted payloads.',
        lessons: [
          {
            id: 'les-pcap-dns-tls',
            moduleId: 'mod-pcap-1',
            order: 1,
            title: 'DNS Beaconing & Encrypted Channel Boundaries',
            summary: 'Distinguishing confirmed SNI/DNS facts from encrypted payload content.',
            estimatedMinutes: 40,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Observing Metadata vs. Payload',
                paragraphs: [
                  'Network captures frequently expose cleartext DNS lookups alongside TLS 1.3 encrypted TCP flows. While SNI (Server Name Indication), destination IP, byte counts, and timing periodicity are directly observable facts, TLS application payloads remain opaque without session keys or TLS interception.',
                  'High-volume long-label DNS TXT or A queries toward an unfamiliar apex domain strongly suggest command-and-control or exfiltration, yet confirming exact stolen file contents requires host-level forensic evidence.',
                ],
              },
              {
                kind: 'terminal-output',
                title: 'KYJI Network Session Summary Extract',
                output: [
                  'UDP 10.88.12.21:54112 -> 10.88.0.10:53   DNS TXT 9f8a7c6b.stage.exfil-relay.invalid',
                  'TCP 10.88.12.21:54118 -> 203.0.113.44:443 TLS 1.3 SNI=cdn-sync.exfil-relay.invalid bytes=482190',
                ].join('\n'),
                takeaway: 'Shared originating host 10.88.12.21 links DNS staging lookups to outbound TLS volume.',
              },
            ],
            knowledgeCheck: {
              question: 'When reviewing an encrypted TLS 1.3 flow without session keys, what can an analyst report as observed fact?',
              options: [
                { id: 'opt-meta', label: 'Source/destination IPs, ports, byte/packet volume, timestamps, TLS version, and SNI' },
                { id: 'opt-plain', label: 'Exact JSON contents transmitted inside the HTTP POST body' },
              ],
              expectedOptionId: 'opt-meta',
              explanation: 'Without decryption keys, only cleartext packet headers and TLS handshake metadata are confirmed observations.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete DNS Egress Forensics',
              instructions: 'Complete "DNS Egress & Beaconing Forensics" to apply packet triage.',
              linkedMissionId: 'mission-dns-egress-forensics',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-dns-egress-forensics', 'mission-forensics-ghost-traffic'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-pcap-1',
        prompt: 'Which DNS record type and pattern commonly signals covert tunnelling?',
        options: [
          { id: 'a', label: 'High-frequency TXT queries carrying long hex/base32 subdomains' },
          { id: 'b', label: 'Single A record lookup for localhost' },
          { id: 'c', label: 'PTR lookup on 127.0.0.1' },
        ],
        expectedOptionId: 'a',
        rationale: 'Encoded subdomains paired with TXT replies enable bidirectional covert data transport over port 53.',
      },
      {
        id: 'q-pcap-2',
        prompt: 'What epistemic class applies to claiming "sensitive credentials were stolen" from TLS byte counts alone?',
        options: [
          { id: 'a', label: 'Observed fact' },
          { id: 'b', label: 'Unverified hypothesis requiring host/artefact corroboration' },
          { id: 'c', label: 'Cryptographic integrity proof' },
        ],
        expectedOptionId: 'b',
        rationale: 'Byte counts confirm transfer volume, not file identity or data classification.',
      },
      {
        id: 'q-pcap-3',
        prompt: 'How do KYJI network captures verify host correlation across DNS and TLS?',
        options: [
          { id: 'a', label: 'By matching internal source IP and overlapping time windows across sessions' },
          { id: 'b', label: 'By modifying captured packet hashes' },
          { id: 'c', label: 'By running unapproved internet queries' },
        ],
        expectedOptionId: 'a',
        rationale: 'Session correlation pivots on internal endpoint IP addresses and dual-timestamped telemetry.',
      },
    ],
  },
  {
    id: 'course-recon-enum',
    pathId: 'path-network-offensive',
    title: 'Scoped Discovery & Service Enumeration',
    description:
      'Execute approval-gated network discovery and service enumeration in isolated Docker labs with CIDR scoping and SHA-256 evidence records.',
    difficulty: 'intermediate',
    estimatedMinutes: 150,
    prerequisites: ['course-net-pcap'],
    learningObjectives: [
      'Construct bounded RFC1918 CIDR discovery parameters approved by the Execution Broker.',
      'Enumerate TCP services, banners, and host reachability within target scope.',
      'Distinguish verified tool observations from unverified inference.',
    ],
    linkedMissionIds: ['mission-lab-discovery-enum', 'mission-campaign-ledger-adv', 'mission-campaign-red-vault-adv'],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-recon-1',
        order: 1,
        title: 'Broker-Gated Enumeration Methodology',
        summary: 'Running bounded discovery inside isolated subnets with full auditability.',
        lessons: [
          {
            id: 'les-recon-cidr',
            moduleId: 'mod-recon-1',
            order: 1,
            title: 'CIDR Containment & Service Fingerprinting',
            summary: 'Why every scan requires lab-owned subnet validation before execution.',
            estimatedMinutes: 45,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Controlled Enumeration Pipeline',
                paragraphs: [
                  'Before sending a single probe, KYJI validates that requested target CIDRs fall strictly inside the managed lab subnet and that the container carries verified ownership labels attached to the expected internal Docker network.',
                  'Service enumeration converts raw open TCP ports into actionable inventory: service banners, protocol versions, and exposed management endpoints persisted in `discovered_hosts` and `observed_services`.',
                ],
              },
              {
                kind: 'diagram',
                title: 'Broker-Gated Operation Sequence',
                caption: 'Single-use approval prevents unreviewed network scanning.',
                asciiDiagram: [
                  'Operator Requests Tool -> Policy & CIDR Check -> Pending Approval Ticket',
                  '        |                                                |',
                  '        v                                                v',
                  'Deny/Audit <- Rejected           Granted -> Scoped Container Probe -> SHA-256 Evidence',
                ].join('\n'),
              },
            ],
            knowledgeCheck: {
              question: 'What happens if an operator submits a public CIDR or non-lab IP to the discovery tool?',
              options: [
                { id: 'opt-deny', label: 'ScopePolicyService rejects the request and records a POLICY_DENIED audit event' },
                { id: 'opt-fallback', label: 'The broker falls back to scanning the host default gateway' },
              ],
              expectedOptionId: 'opt-deny',
              explanation: 'CIDR containment fails closed against the lab subnet in SQLite and never routes outside the owned Docker bridge.',
            },
            practicalRequirement: {
              kind: 'structured-verification',
              title: 'Compute Subnet Scope Verification',
              instructions: 'Given DMZ segment 172.28.10.0/24, enter key "cidr" = "172.28.10.0/24" and verify usable host IP compliance.',
              linkedMissionId: null,
              expectedKey: 'cidr',
              expectedValuePattern: '^172\\.28\\.10\\.0/24$',
            },
            relatedMissionIds: ['mission-lab-discovery-enum', 'mission-campaign-ledger-adv'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-recon-1',
        prompt: 'What prevents replay of an approved discovery action in KYJI?',
        options: [
          { id: 'a', label: 'Single-use approval tickets bound to canonical scope and payload hash' },
          { id: 'b', label: 'Browser localStorage timestamps' },
          { id: 'c', label: 'DNS caching' },
        ],
        expectedOptionId: 'a',
        rationale: 'Approval records are single-use and cryptographically bound to the exact normalized job payload.',
      },
      {
        id: 'q-recon-2',
        prompt: 'Where are discovered hosts and open ports persisted after tool execution?',
        options: [
          { id: 'a', label: 'In SQLite (`discovered_hosts` and `observed_services`) tied to the operational run' },
          { id: 'b', label: 'Only in React component memory' },
          { id: 'c', label: 'External cloud telemetry' },
        ],
        expectedOptionId: 'a',
        rationale: 'All discoveries persist locally so Network Analysis, Forensics, and Missions validate against trusted state.',
      },
      {
        id: 'q-recon-3',
        prompt: 'Why must Docker network attachment be verified before tool execution?',
        options: [
          { id: 'a', label: 'To confirm the target container is actually attached solely to its expected isolated lab bridge' },
          { id: 'b', label: 'To pull newer container layers automatically' },
          { id: 'c', label: 'To enable internet access' },
        ],
        expectedOptionId: 'a',
        rationale: 'Runtime attachment checks ensure topology drift cannot route probes out of scope.',
      },
    ],
  },
  {
    id: 'course-web-offensive',
    pathId: 'path-network-offensive',
    title: 'Web Security Assessment & Token Boundaries',
    description:
      'Audit security headers, CORS trust policies, JWT/Bearer authorization flaws, and SSRF pivot risks against enterprise APIs.',
    difficulty: 'advanced',
    estimatedMinutes: 150,
    prerequisites: ['course-recon-enum'],
    learningObjectives: [
      'Evaluate HTTP security header posture and CSP enforcement gaps.',
      'Spot broken object/scope authorization in internal service APIs.',
      'Trace SSRF paths toward internal metadata and backend endpoints.',
    ],
    linkedMissionIds: ['mission-http-header-audit', 'mission-lab-http-hygiene', 'mission-campaign-broken-trust-adv'],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-web-1',
        order: 1,
        title: 'HTTP Hygiene, Authorization & SSRF Paths',
        summary: 'Combining header inspection with API trust-boundary analysis.',
        lessons: [
          {
            id: 'les-web-headers-auth',
            moduleId: 'mod-web-1',
            order: 1,
            title: 'Security Headers, CORS & Token Scope Confusion',
            summary: 'Diagnosing permissive wildcard policies and confused-deputy API calls.',
            estimatedMinutes: 45,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Beyond Missing Headers',
                paragraphs: [
                  'Missing Content-Security-Policy or HSTS headers create client-side exposure, while backend authorization defects — such as trusting unverified X-Forwarded-For headers, accepting unsigned `alg: none` tokens, or forwarding arbitrary fetch URLs into internal networks (SSRF) — directly compromise internal data tiers.',
                ],
              },
              {
                kind: 'command-example',
                title: 'Inspecting Response Headers & CORS Policy',
                language: 'http',
                command: 'Access-Control-Allow-Origin: *  |  Access-Control-Allow-Credentials: true',
                annotation: 'Reflective origin mirroring combined with Allow-Credentials: true exposes authenticated responses cross-origin.',
              },
            ],
            knowledgeCheck: {
              question: 'Why is dynamic Origin reflection paired with Access-Control-Allow-Credentials: true critical?',
              options: [
                { id: 'opt-cors', label: 'Any external site can read authenticated responses in a victim browser session' },
                { id: 'opt-cache', label: 'It disables gzip compression' },
              ],
              expectedOptionId: 'opt-cors',
              explanation: 'Unvalidated origin reflection effectively bypasses the Same-Origin Policy for credentialed requests.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete HTTP Security Header Audit',
              instructions: 'Complete "HTTP Security Header Audit" or "Campaign Broken Trust — Stage 1".',
              linkedMissionId: 'mission-http-header-audit',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-http-header-audit', 'mission-lab-http-hygiene', 'mission-campaign-broken-trust-adv'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-web-1',
        prompt: 'Which defense mitigates SSRF against internal service endpoints?',
        options: [
          { id: 'a', label: 'Strict outbound allowlist, private IP/link-local blocking, and redirect suppression' },
          { id: 'b', label: 'Enabling Access-Control-Allow-Origin: *' },
          { id: 'c', label: 'Removing TLS from internal APIs' },
        ],
        expectedOptionId: 'a',
        rationale: 'Validating resolved IPs against RFC1918/link-local ranges after DNS resolution stops SSRF pivots.',
      },
      {
        id: 'q-web-2',
        prompt: 'What is the primary purpose of `frame-ancestors \'none\'` in CSP?',
        options: [
          { id: 'a', label: 'Blocking clickjacking / UI redressing inside third-party iframes' },
          { id: 'b', label: 'Blocking SQL injection' },
          { id: 'c', label: 'Rotating TLS certificates' },
        ],
        expectedOptionId: 'a',
        rationale: 'Restricting `frame-ancestors` prevents malicious pages from framing sensitive controls.',
      },
      {
        id: 'q-web-3',
        prompt: 'Why must JWT signature algorithms be pinned server-side?',
        options: [
          { id: 'a', label: 'To prevent `alg: none` bypasses or asymmetric-to-HMAC key confusion' },
          { id: 'b', label: 'To shrink cookie headers below 64 bytes' },
          { id: 'c', label: 'To expose claims in query strings' },
        ],
        expectedOptionId: 'a',
        rationale: 'Trusting the token header `alg` field allows attackers to forge signatures using public keys or none.',
      },
    ],
  },

  /* ------------------------------------------------------------------------ */
  /*  PATH 3: Defensive Monitoring, IR & Digital Forensics                    */
  /* ------------------------------------------------------------------------ */
  {
    id: 'course-defensive-monitoring',
    pathId: 'path-defensive-ir',
    title: 'Telemetry Normalization & Detection Engineering',
    description:
      'Normalize heterogeneous security telemetry into queryable schemas and write deterministic rules covering brute-force, web probing, and DNS anomalies.',
    difficulty: 'intermediate',
    estimatedMinutes: 150,
    prerequisites: ['course-sec-foundations'],
    learningObjectives: [
      'Normalize syslog, HTTP access, and KYJI audit events without dropping provenance.',
      'Correlate multi-event sequences into deduplicated alerts.',
      'Tune thresholds to balance detection fidelity against operational noise.',
    ],
    linkedMissionIds: [
      'mission-defensive-bruteforce-triage',
      'mission-defensive-web-investigation',
      'mission-defensive-dns-correlation',
    ],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-def-1',
        order: 1,
        title: 'Event Normalization & Deterministic Rule Logic',
        summary: 'From raw host logs to repeatable, deduplicated detections.',
        lessons: [
          {
            id: 'les-def-norm',
            moduleId: 'mod-def-1',
            order: 1,
            title: 'Unified Event Schemas & Correlation Keys',
            summary: 'Preserving raw excerpts while extracting structured actor, asset, and action fields.',
            estimatedMinutes: 45,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Why Normalization Never Discards Raw Excerpts',
                paragraphs: [
                  'Normalized fields (`source_ip`, `actor`, `event_category`, `severity`, `occurred_at`) make high-speed querying and rule matching deterministic. Yet parsers can misclassify edge-case log formats, so KYJI stores the redacted raw log line alongside extracted fields for analyst verification.',
                ],
              },
              {
                kind: 'reference-table',
                title: 'Detection Pattern Families',
                columns: ['Rule Class', 'Signal Threshold', 'Triage Priority'],
                rows: [
                  ['SSH Brute Force + Success', '>= 5 failures followed by Accepted login from same IP', 'High — verify credential compromise'],
                  ['Web Scanner & Path Enumeration', 'Rapid 404/403 burst + automated User-Agent', 'Medium — inspect for 200 OK hits'],
                  ['Anomalous Listener + DNS TXT', 'Unexpected local LISTEN socket + long TXT query', 'High — isolate workload and preserve memory/logs'],
                ],
              },
            ],
            knowledgeCheck: {
              question: 'What differentiates an ordinary failed-login burst from a high-confidence compromise alert?',
              options: [
                { id: 'opt-succ', label: 'A subsequent successful login or privilege event from the same source IP/account' },
                { id: 'opt-single', label: 'A single typoed password during business hours' },
              ],
              expectedOptionId: 'opt-succ',
              explanation: 'Failure bursts followed by authentication success indicate credential guessing likely succeeded.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Auth Brute-Force Triage',
              instructions: 'Complete "Auth Brute-Force & Account Compromise Triage" using the Defensive Security engine.',
              linkedMissionId: 'mission-defensive-bruteforce-triage',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-defensive-bruteforce-triage', 'mission-defensive-web-investigation'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-def-1',
        prompt: 'Why are detection alerts deduplicated using deterministic fingerprint keys?',
        options: [
          { id: 'a', label: 'To prevent generating hundreds of duplicate alerts for the same ongoing window on re-evaluation' },
          { id: 'b', label: 'To delete historical security events automatically' },
          { id: 'c', label: 'To skip investigation notes' },
        ],
        expectedOptionId: 'a',
        rationale: 'Deterministic fingerprints keep alert queues actionable and preserve analyst triage transitions.',
      },
      {
        id: 'q-def-2',
        prompt: 'Which field must always accompany normalized log attributes?',
        options: [
          { id: 'a', label: 'Redacted raw log excerpt and source collection reference' },
          { id: 'b', label: 'Unredacted bearer tokens' },
          { id: 'c', label: 'Client browser localStorage cache' },
        ],
        expectedOptionId: 'a',
        rationale: 'Analysts verify parser accuracy against redacted raw excerpts without exposing secrets.',
      },
      {
        id: 'q-def-3',
        prompt: 'When does KYJI trust defensive mission validation criteria?',
        options: [
          { id: 'a', label: 'When main-process SQLite queries confirm actual alerts, investigation findings, or completed response actions' },
          { id: 'b', label: 'When the user clicks a checkbox in the UI' },
          { id: 'c', label: 'When AI generates a summary' },
        ],
        expectedOptionId: 'a',
        rationale: 'Trusted defensive validators query persisted SQLite tables in the main process.',
      },
    ],
  },
  {
    id: 'course-incident-response',
    pathId: 'path-defensive-ir',
    title: 'Incident Response & Bounded Containment',
    description:
      'Execute evidence-backed investigations, verify timeline order across reboots and auditd tampering, and trigger approval-gated containment.',
    difficulty: 'advanced',
    estimatedMinutes: 165,
    prerequisites: ['course-defensive-monitoring'],
    learningObjectives: [
      'Transition alerts through structured triage states and link evidence into investigations.',
      'Reconstruct compromise sequences around logging gaps or host reboots.',
      'Approve bounded container containment actions via the Execution Broker.',
    ],
    linkedMissionIds: [
      'mission-lab-defensive-response',
      'mission-forensics-last-known-state',
      'mission-campaign-ledger-def',
      'mission-campaign-broken-trust-def',
    ],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-ir-1',
        order: 1,
        title: 'Containment Governance & Logging Gaps',
        summary: 'Acting decisively without destroying volatile forensic evidence.',
        lessons: [
          {
            id: 'les-ir-containment',
            moduleId: 'mod-ir-1',
            order: 1,
            title: 'Preservation Before Destruction & Auditd Gaps',
            summary: 'Why responders inspect and snapshot target state prior to stopping compromised workloads.',
            estimatedMinutes: 45,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Order of Volatility & Bounded Response',
                paragraphs: [
                  'Terminating or wiping a compromised host immediately destroys volatile socket tables, memory-resident processes, and unshipped logs. Disciplined responders capture state inspections and preserve logs before isolating or pausing targets.',
                  'When attackers execute `systemctl stop auditd` prior to a reboot, missing audit entries represent an explicit evidence gap that must be documented alongside ambiguous timezone headers rather than silently interpolated.',
                ],
              },
            ],
            knowledgeCheck: {
              question: 'If an incident occurs after an attacker stops `auditd`, how should an analyst document the timeline gap?',
              options: [
                { id: 'opt-gap', label: 'Record the auditd stop event and explicitly flag the subsequent blind window in findings' },
                { id: 'opt-fill', label: 'Fabricate synthetic timeline events to bridge the reboot' },
              ],
              expectedOptionId: 'opt-gap',
              explanation: 'Honest reporting documents visibility boundaries explicitly rather than inventing missing records.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Operation Last Known State',
              instructions: 'Complete "OPERATION: LAST KNOWN STATE" to demonstrate sequence reconstruction.',
              linkedMissionId: 'mission-forensics-last-known-state',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-forensics-last-known-state', 'mission-lab-defensive-response'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-ir-1',
        prompt: 'Why does KYJI require explicit Execution Broker approval for defensive response actions?',
        options: [
          { id: 'a', label: 'Containment changes live lab state and can disrupt evidence unless authorized by the operator' },
          { id: 'b', label: 'To prevent SQLite migrations from running' },
          { id: 'c', label: 'Because detections run in the browser' },
        ],
        expectedOptionId: 'a',
        rationale: 'Response actions mutate targets and remain strictly human-approved and audited.',
      },
      {
        id: 'q-ir-2',
        prompt: 'What happens to volatile network sockets when a container is stopped before state inspection?',
        options: [
          { id: 'a', label: 'Transient socket and process state is lost' },
          { id: 'b', label: 'It automatically turns into a PCAP capture' },
          { id: 'c', label: 'It creates a signed PDF report' },
        ],
        expectedOptionId: 'a',
        rationale: 'Capturing target metadata and logs before containment preserves transient forensic artefacts.',
      },
      {
        id: 'q-ir-3',
        prompt: 'How should syslog lines lacking year and timezone offset be classified in a timeline?',
        options: [
          { id: 'a', label: 'Ambiguous / local-assumed until corroborated by UTC logs' },
          { id: 'b', label: 'Exact UTC automatically' },
          { id: 'c', label: 'Dropped silently' },
        ],
        expectedOptionId: 'a',
        rationale: 'Dual timestamps preserve the original header and flag timezone uncertainty transparently.',
      },
    ],
  },
  {
    id: 'course-digital-forensics',
    pathId: 'path-defensive-ir',
    title: 'Digital Forensics, Chain of Custody & Artefacts',
    description:
      'Acquire evidence with SHA-256 chain of custody, inspect magic bytes and archive traversal, correlate IOCs, and produce immutable forensic dossiers.',
    difficulty: 'advanced',
    estimatedMinutes: 170,
    prerequisites: ['course-incident-response'],
    learningObjectives: [
      'Preserve immutable cryptographic hashes at acquisition time.',
      'Detect archive traversal, embedded PDF actions, and timezone skew.',
      'Separate cryptographic byte integrity from substantive incident claims.',
    ],
    linkedMissionIds: [
      'mission-forensics-black-ledger',
      'mission-forensics-insider-signal',
      'mission-campaign-red-vault-def',
    ],
    passingScorePercent: 75,
    modules: [
      {
        id: 'mod-for-1',
        order: 1,
        title: 'Cryptographic Provenance & Static Artefact Triage',
        summary: 'Honest hash guarantees, magic-byte inspection, and UTC normalization.',
        lessons: [
          {
            id: 'les-for-chain',
            moduleId: 'mod-for-1',
            order: 1,
            title: 'SHA-256 Integrity, Magic Bytes & Timezone Math',
            summary: 'What a SHA-256 digest proves — and what it explicitly does not prove.',
            estimatedMinutes: 50,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Scope of Cryptographic Evidence Digests',
                paragraphs: [
                  'Computing a SHA-256 digest over raw bytes at acquisition verifies byte-for-byte consistency between collection and analysis within the local SQLite database. It does NOT certify hardware-backed chain of custody against an OS administrator modifying disk files directly, nor does a valid hash prove maliciousness.',
                  'Static triage inspects magic bytes regardless of extension, computes Shannon entropy, flags ZIP Slip traversal members (`../../etc/...`), and converts mixed-timezone offsets accurately back to UTC.',
                ],
              },
              {
                kind: 'command-example',
                title: 'UTC Normalization Check',
                language: 'text',
                command: '2026-04-12T14:22:00+02:00  -> subtract 02:00 ->  2026-04-12T12:22:00Z',
                annotation: 'Always subtract positive offsets and add negative offsets when converting local timestamps to UTC.',
              },
            ],
            knowledgeCheck: {
              question: 'Convert `2026-06-10T09:15:00-04:00` accurately to UTC.',
              options: [
                { id: 'opt-1315', label: '2026-06-10T13:15:00Z' },
                { id: 'opt-0515', label: '2026-06-10T05:15:00Z' },
              ],
              expectedOptionId: 'opt-1315',
              explanation: 'UTC-4 lags behind UTC by 4 hours, so adding 4 hours yields 13:15:00Z.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Operation Black Ledger & Insider Signal',
              instructions: 'Complete "OPERATION: BLACK LEDGER" to earn forensic triage verification.',
              linkedMissionId: 'mission-forensics-black-ledger',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-forensics-black-ledger', 'mission-forensics-insider-signal'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-for-1',
        prompt: 'What does a verified SHA-256 hash on preserved evidence demonstrate?',
        options: [
          { id: 'a', label: 'Byte-level consistency inside the database since acquisition' },
          { id: 'b', label: 'Confirmed attacker identity and criminal intent' },
          { id: 'c', label: 'Immunity to host OS administrator disk edits' },
        ],
        expectedOptionId: 'a',
        rationale: 'Local hashes prove bit-for-bit integrity relative to collection within SQLite; they do not establish attribution.',
      },
      {
        id: 'q-for-2',
        prompt: 'Why inspect file magic bytes rather than trusting filenames?',
        options: [
          { id: 'a', label: 'Adversaries frequently rename executables or scripts with `.txt` or `.pdf` extensions' },
          { id: 'b', label: 'Magic bytes store the file timezone' },
          { id: 'c', label: 'Filenames are encrypted by SQLite' },
        ],
        expectedOptionId: 'a',
        rationale: 'Header signatures reveal true container formats regardless of misleading file extensions.',
      },
      {
        id: 'q-for-3',
        prompt: 'Why is an archive entry named `../../etc/cron.d/sync` flagged immediately?',
        options: [
          { id: 'a', label: 'Directory traversal (Zip Slip) outside the target extraction folder' },
          { id: 'b', label: 'Excessive compression ratio' },
          { id: 'c', label: 'Invalid UTF-8 encoding' },
        ],
        expectedOptionId: 'a',
        rationale: 'Relative parent paths in archive members attempt arbitrary file overwrite on unsafe extractors.',
      },
    ],
  },

  /* ------------------------------------------------------------------------ */
  /*  PATH 4: Enterprise Architecture, Threat Intel & Purple Ops              */
  /* ------------------------------------------------------------------------ */
  {
    id: 'course-enterprise-segmentation',
    pathId: 'path-enterprise-arch',
    title: 'Multi-Host Enterprise Segmentation Engineering',
    description:
      'Design segmented DMZ, internal application, and restricted data tiers using authorized multi-homed gateways and honest enforcement labels.',
    difficulty: 'advanced',
    estimatedMinutes: 160,
    prerequisites: ['course-net-pcap', 'course-linux-sys-sec'],
    learningObjectives: [
      'Enforce strict L2/L3 bridge isolation between workstations and backend databases.',
      'Permit multi-homing exclusively on authorized gateway or monitoring roles.',
      'Distinguish bridge isolation from unverified L4 port firewall claims.',
    ],
    linkedMissionIds: [
      'mission-env-segmented-design',
      'mission-env-isolation-audit',
      'mission-env-web-db-flow',
      'mission-env-live-topology-verify',
    ],
    passingScorePercent: 80,
    modules: [
      {
        id: 'mod-ent-1',
        order: 1,
        title: 'Multi-Segment Architecture & Topology Integrity',
        summary: 'Preventing accidental cross-segment bridging inside multi-host labs.',
        lessons: [
          {
            id: 'les-ent-segments',
            moduleId: 'mod-ent-1',
            order: 1,
            title: 'Gateway Mediation & Enforcement Honesty',
            summary: 'Auditing attachment topology and modest-hardware resource ceilings.',
            estimatedMinutes: 45,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Why Docker Bridge Isolation Is Not an L4 Firewall',
                paragraphs: [
                  'Placing `web-01` and `db-01` on separate internal Docker bridge networks blocks direct L2/L3 packet flow (`docker-segment-isolation`). However, declaring a rule allowing only TCP/8080 between two segments without provisioning iptables or nftables provides `policy-only-unverified` intent, which KYJI never misrepresents as enforced.',
                ],
              },
            ],
            knowledgeCheck: {
              question: 'Which host in a three-tier DMZ/App/Data lab may legitimately hold dual internal network attachments?',
              options: [
                { id: 'opt-app', label: 'The authorized application/gateway bridge (`app-01` / `gw-01`), never the workstation directly to data-tier' },
                { id: 'opt-ws', label: 'Every client workstation' },
              ],
              expectedOptionId: 'opt-app',
              explanation: 'Attaching workstations directly to restricted backend data segments collapses segmentation guarantees.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Multi-Segment Lab Architecture Design',
              instructions: 'Complete "Multi-Segment Lab Architecture Design" and "Environment Isolation & Honesty Audit".',
              linkedMissionId: 'mission-env-segmented-design',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-env-segmented-design', 'mission-env-isolation-audit', 'mission-env-web-db-flow'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-ent-1',
        prompt: 'What hard ceiling limits multi-homed container attachments in KYJI Phase 7?',
        options: [
          { id: 'a', label: 'Authorized roles only, max 2 internal same-lab segments' },
          { id: 'b', label: 'Unlimited attachments across any lab and host network' },
          { id: 'c', label: 'Every target attached to internet bridge by default' },
        ],
        expectedOptionId: 'a',
        rationale: 'Restricting multi-homing prevents cross-lab bridging and preserves clear gateway chokepoints.',
      },
      {
        id: 'q-ent-2',
        prompt: 'How must unconfigured TCP/UDP port policy rules be labelled in KYJI?',
        options: [
          { id: 'a', label: 'policy-only-unverified' },
          { id: 'b', label: 'enforced-iptables-firewall' },
          { id: 'c', label: 'hardware-waf-verified' },
        ],
        expectedOptionId: 'a',
        rationale: 'KYJI never overstates container network policy intent as host firewall enforcement.',
      },
      {
        id: 'q-ent-3',
        prompt: 'Why warn when multi-host templates exceed modest-hardware thresholds (e.g., >1.5 GB RAM or >4 targets)?',
        options: [
          { id: 'a', label: 'To inform 8 GB Windows laptop users honestly before allocating resources' },
          { id: 'b', label: 'To force automatic cloud provisioning' },
          { id: 'c', label: 'To disable SQLite WAL mode' },
        ],
        expectedOptionId: 'a',
        rationale: 'KYJI stays respectful of modest desktop hardware with transparent resource estimates.',
      },
    ],
  },
  {
    id: 'course-cloud-threat-intel',
    pathId: 'path-enterprise-arch',
    title: 'Cloud IAM Trust & Threat Intelligence Pivoting',
    description:
      'Audit cross-account cloud trust confusion and correlate campaign IOCs via Diamond Model pivoting and passive infrastructure metadata.',
    difficulty: 'expert',
    estimatedMinutes: 170,
    prerequisites: ['course-iam-windows-ad', 'course-digital-forensics'],
    learningObjectives: [
      'Identify cross-account IAM AssumeRole confused-deputy risks and PassRole escalation.',
      'Pivot across passive DNS, TLS SAN overlaps, and staging hashes using structured confidence levels.',
      'Reject speculative attribution without corroborating infrastructure overlap.',
    ],
    linkedMissionIds: ['mission-cloud-iam-trust-boundary', 'mission-threat-intel-campaign-pivot'],
    passingScorePercent: 80,
    modules: [
      {
        id: 'mod-cti-1',
        order: 1,
        title: 'Cloud Trust Confusion & Threat Infrastructure Analysis',
        summary: 'Expert architectural and intelligence correlation exercises.',
        lessons: [
          {
            id: 'les-cti-cloud-pivot',
            moduleId: 'mod-cti-1',
            order: 1,
            title: 'Confused Deputy, iam:PassRole & Infrastructure Pivoting',
            summary: 'Eliminating wildcard cloud trust policies and false-flag intel traps.',
            estimatedMinutes: 55,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Cross-Account Trust Without ExternalId & iam:PassRole',
                paragraphs: [
                  'Multi-account cloud estates often expose high-impact blast radius via two IAM patterns: cross-account `sts:AssumeRole` trust policies missing `sts:ExternalId` (permitting confused-deputy assumption through a shared SaaS tenant), and granting `iam:PassRole` on `*` alongside compute creation permissions.',
                  'In Threat Intelligence pivoting, shared public CDN ASNs or leaked commodity tool strings alone constitute weak attribution signals; stronger infrastructure links pair unique JARM/certificate fingerprints, dedicated registrant/nameserver histories, and deterministic IOC hashes.',
                ],
              },
            ],
            knowledgeCheck: {
              question: 'Which condition prevents third-party SaaS confused-deputy attacks on a cross-account IAM role?',
              options: [
                { id: 'opt-ext', label: 'Requiring a tenant-unique `sts:ExternalId` condition inside the role trust policy' },
                { id: 'opt-star', label: 'Allowing `Principal: "*"` on the trust policy' },
              ],
              expectedOptionId: 'opt-ext',
              explanation: 'ExternalId binds role assumption strictly to the customer tenant configured with the external provider.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Cloud IAM & Threat Intel Pivot Missions',
              instructions: 'Complete "Cloud IAM Cross-Account Trust Boundary" or "Threat Intel Campaign Pivot".',
              linkedMissionId: 'mission-cloud-iam-trust-boundary',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: ['mission-cloud-iam-trust-boundary', 'mission-threat-intel-campaign-pivot'],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-cti-1',
        prompt: 'Why is combining `ec2:RunInstances` (or `lambda:CreateFunction`) with `iam:PassRole` on `*` dangerous?',
        options: [
          { id: 'a', label: 'A caller can attach a higher-privileged execution role to new compute and escalate privileges' },
          { id: 'b', label: 'It prevents VPC flow logging' },
          { id: 'c', label: 'It forces IPv6 routing' },
        ],
        expectedOptionId: 'a',
        rationale: 'Passing an administrator role to caller-controlled compute yields immediate privilege escalation.',
      },
      {
        id: 'q-cti-2',
        prompt: 'Which indicator offers the weakest standalone cluster attribution?',
        options: [
          { id: 'a', label: 'Hosting on a shared multi-tenant Cloudflare or CDN IP range' },
          { id: 'b', label: 'Matching custom payload SHA-256 plus dedicated non-shared C2 cert serial' },
          { id: 'c', label: 'Verified domain control-plane correlation over time' },
        ],
        expectedOptionId: 'a',
        rationale: 'Shared CDN edges serve millions of benign and malicious domains simultaneously.',
      },
      {
        id: 'q-cti-3',
        prompt: 'What epistemic discipline governs threat-actor naming in KYJI reports?',
        options: [
          { id: 'a', label: 'Separate technical cluster correlation from geopolitical attribution unless primary proof exists' },
          { id: 'b', label: 'Assign named nation-state actors from a single malware string' },
          { id: 'c', label: 'Omit uncertainty notes completely' },
        ],
        expectedOptionId: 'a',
        rationale: 'Analysts preserve confidence levels and avoid overstating attribution beyond observed evidence.',
      },
    ],
  },
  {
    id: 'course-purple-reporting',
    pathId: 'path-enterprise-arch',
    title: 'Purple Campaigns, Risk Prioritization & Executive Reporting',
    description:
      'Connect multi-host adversary campaigns directly to defender forensics, prioritize enterprise vulnerabilities by exposure, and produce verified dossiers.',
    difficulty: 'expert',
    estimatedMinutes: 180,
    prerequisites: ['course-enterprise-segmentation', 'course-cloud-threat-intel'],
    learningObjectives: [
      'Execute Stage 1 Adversary and Stage 2 Defender investigations across linked ranges.',
      'Prioritize CVEs by reachability, compensating controls, and blast radius.',
      'Author and validate structured KYJI missions with zero executable content.',
    ],
    linkedMissionIds: [
      'mission-campaign-corporate-shadow-adv',
      'mission-campaign-corporate-shadow-def',
      'mission-vuln-assessment-prioritization',
    ],
    passingScorePercent: 80,
    modules: [
      {
        id: 'mod-purple-1',
        order: 1,
        title: 'Connected Adversary-Defender Ops & Risk Triage',
        summary: 'Bridging offensive discovery, defensive containment, and executive dossiers.',
        lessons: [
          {
            id: 'les-purple-campaign',
            moduleId: 'mod-purple-1',
            order: 1,
            title: 'Closing the Adversary-to-Defender Feedback Loop',
            summary: 'Tracing real persisted lab evidence from initial discovery into defensive alerts and forensic cases.',
            estimatedMinutes: 60,
            blocks: [
              {
                kind: 'explanation',
                heading: 'Purple-Team Evidence Continuity',
                paragraphs: [
                  'Disconnected offensive tools and blue-team spreadsheets hide telemetry blind spots. KYJI connects Stage 1 Adversary campaigns with Stage 2 Defender missions: real lab discoveries, security events, defensive alerts, and forensic acquisitions produced during an active range persist in SQLite and carry forward directly into the Defender briefing.',
                  'When prioritizing enterprise vulnerabilities, CVSS base score alone misleads: a reachable internet/DMZ unauthenticated RCE on a bridge host ranks far higher than a higher-CVSS library flaw isolated behind internal-only segments with dropped capabilities.',
                ],
              },
            ],
            knowledgeCheck: {
              question: 'Between two CVEs, which demands immediate P0 patching first?',
              options: [
                { id: 'opt-p0', label: 'CVSS 8.8 unauthenticated RCE on an exposed multi-homed DMZ gateway bridging internal apps' },
                { id: 'opt-p2', label: 'CVSS 9.1 local-only privilege escalation requiring local console access on an air-gapped sensor' },
              ],
              expectedOptionId: 'opt-p0',
              explanation: 'Network reachability, lack of authentication, and cross-segment bridge position drive true operational risk.',
            },
            practicalRequirement: {
              kind: 'linked-mission-completion',
              title: 'Complete Vulnerability Exposure Prioritization',
              instructions: 'Complete "Enterprise Attack-Surface & Risk Prioritization".',
              linkedMissionId: 'mission-vuln-assessment-prioritization',
              expectedKey: null,
              expectedValuePattern: null,
            },
            relatedMissionIds: [
              'mission-vuln-assessment-prioritization',
              'mission-campaign-corporate-shadow-adv',
              'mission-campaign-corporate-shadow-def',
            ],
          },
        ],
      },
    ],
    assessmentQuestions: [
      {
        id: 'q-purp-1',
        prompt: 'What determines whether a Stage 2 Defender campaign uses real persisted telemetry vs. a controlled dataset?',
        options: [
          { id: 'a', label: 'Whether real Stage 1 lab events/discoveries/forensic artefacts exist in SQLite for that campaign' },
          { id: 'b', label: 'Randomly toggling a UI badge' },
          { id: 'c', label: 'Disabling Execution Broker logging' },
        ],
        expectedOptionId: 'a',
        rationale: 'KYJI inspects real persisted SQLite lab/event records and labels the provenance mode honestly.',
      },
      {
        id: 'q-purp-2',
        prompt: 'Why must user-authored and AI-generated mission drafts enter a human review workflow before publication?',
        options: [
          { id: 'a', label: 'To prevent unvalidated, mis-scoped, or script-injected content from entering the trusted catalogue' },
          { id: 'b', label: 'Because SQLite triggers require AI models to sign rows' },
          { id: 'c', label: 'To skip SHA-256 hashing' },
        ],
        expectedOptionId: 'a',
        rationale: 'Strict schema/security validation plus explicit human approval preserves catalogue integrity.',
      },
      {
        id: 'q-purp-3',
        prompt: 'What happens to a published authored mission version once marked immutable?',
        options: [
          { id: 'a', label: 'SQLite triggers reject edits/deletions; updates must create a new draft version' },
          { id: 'b', label: 'It can be silently overwritten in place' },
          { id: 'c', label: 'Historical attempts are erased' },
        ],
        expectedOptionId: 'a',
        rationale: 'Immutable versioning preserves scoring and provenance for historical learner attempts.',
      },
    ],
  },
];

// Validate curriculum modules and assessment questions cleanly at module initialization.
export const ACADEMY_COURSES: readonly CourseDefinition[] = Object.freeze(
  RAW_COURSES.map((course) => ({
    ...course,
    modules: course.modules.map((m) => CourseModuleSchema.parse(m)),
    assessmentQuestions: course.assessmentQuestions.map((q) =>
      CourseAssessmentQuestionSchema.parse(q),
    ),
  })),
);
