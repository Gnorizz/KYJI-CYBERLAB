import {
  DetectionRuleDefinitionSchema,
  type DetectionRuleDefinition,
} from '@shared/contracts/defensive';

const RULE_UPDATED_AT = '2026-03-14T00:00:00.000Z';

const RAW_BUNDLED_RULES: readonly DetectionRuleDefinition[] = [
  {
    id: 'rule-repeated-failed-auth',
    version: '1.0.0',
    name: 'Repeated Failed SSH Authentication',
    description:
      'Detects four or more failed authentication attempts from the same source IP within a 5-minute sliding window.',
    severity: 'high',
    category: 'authentication',
    kind: 'threshold-window',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['ssh-auth-events', 'linux-auth-log'],
    requiredCategories: ['authentication'],
    windowSeconds: 300,
    thresholdCount: 4,
    groupByField: 'sourceIp',
    predicates: [
      { field: 'category', op: 'eq', value: 'authentication' },
      { field: 'actionOutcome', op: 'eq', value: 'failure' },
    ],
    explanationTemplate:
      'Source IP "{groupKey}" recorded {matchCount} failed authentication events within 300 seconds.',
    remediationGuidance:
      'Verify whether the source IP belongs to an authorized lab client, review any subsequent accepted logins, and inspect the target service state.',
    falsePositiveNotes:
      'Automated lab credential testing or misconfigured SSH clients can produce clustered password failures.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-auth-success-after-failures',
    version: '1.0.0',
    name: 'Authentication Success After Multiple Failures',
    description:
      'Detects a successful login following at least three prior failed authentication attempts for the same actor within 10 minutes.',
    severity: 'critical',
    category: 'authentication',
    kind: 'sequence',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['ssh-auth-events', 'linux-auth-log'],
    requiredCategories: ['authentication'],
    windowSeconds: 600,
    thresholdCount: 3,
    groupByField: 'actorUser',
    predicates: [
      { field: 'category', op: 'eq', value: 'authentication' },
      { field: 'actionOutcome', op: 'eq', value: 'failure' },
    ],
    followUpPredicates: [
      { field: 'category', op: 'eq', value: 'authentication' },
      { field: 'actionOutcome', op: 'eq', value: 'success' },
    ],
    explanationTemplate:
      'Account "{groupKey}" experienced {matchCount} authentication failure(s) followed by a successful authentication event.',
    remediationGuidance:
      'Open an investigation immediately, inspect post-login process and sudo activity for the account, and consider stopping the lab target if unauthorized.',
    falsePositiveNotes:
      'Legitimate lab operators mistyping a password multiple times before succeeding can trigger this sequence.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-priv-esc-indicator',
    version: '1.0.0',
    name: 'Privilege Escalation / High-Risk Sudo Command',
    description:
      'Detects privilege escalation events involving interactive shells or high-risk utilities under sudo.',
    severity: 'high',
    category: 'privilege-escalation',
    kind: 'field-match',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['linux-auth-log', 'linux-syslog'],
    requiredCategories: ['privilege-escalation'],
    windowSeconds: 300,
    thresholdCount: 1,
    groupByField: 'actorUser',
    predicates: [
      { field: 'category', op: 'eq', value: 'privilege-escalation' },
      {
        field: 'message',
        op: 'contains-any-indicator',
        value: ['/bin/sh', '/bin/bash', 'nc', 'chmod', 'passwd', 'python', 'perl'],
      },
    ],
    explanationTemplate:
      'Actor "{groupKey}" executed a high-risk privileged command indicator ({matchCount} event(s)).',
    remediationGuidance:
      'Correlate this sudo execution with preceding SSH logins and check active processes or listening sockets on the target.',
    falsePositiveNotes:
      'Administrative provisioning or maintenance scripts inside a lab container may invoke sudo shells.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-unexpected-listening-service',
    version: '1.0.0',
    name: 'Unexpected Listening Network Socket',
    description:
      'Detects listening TCP/UDP sockets bound on non-standard or unexpected ports inside a lab target.',
    severity: 'high',
    category: 'network-connection',
    kind: 'field-match',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['network-connections'],
    requiredCategories: ['network-connection'],
    windowSeconds: 300,
    thresholdCount: 1,
    groupByField: 'destinationIp',
    predicates: [
      { field: 'category', op: 'eq', value: 'network-connection' },
      { field: 'actionOutcome', op: 'eq', value: 'listening' },
      { field: 'severity', op: 'in', value: ['high', 'critical'] },
    ],
    explanationTemplate:
      'Observed {matchCount} unexpected listening socket(s) bound on "{groupKey}".',
    remediationGuidance:
      'Inspect container process snapshots to identify the owning binary/PID and run a bounded target state inspection.',
    falsePositiveNotes:
      'Custom lab application services intentionally listening on ephemeral or high ports will trigger this rule.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-suspicious-outbound-conn',
    version: '1.0.0',
    name: 'Suspicious Outbound / Egress Connection Attempt',
    description:
      'Detects outbound socket states (SYN-SENT/ESTAB) targeting non-private destinations outside expected lab boundaries.',
    severity: 'high',
    category: 'network-connection',
    kind: 'field-match',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['network-connections'],
    requiredCategories: ['network-connection'],
    windowSeconds: 300,
    thresholdCount: 1,
    groupByField: 'sourceIp',
    predicates: [
      { field: 'category', op: 'eq', value: 'network-connection' },
      { field: 'actionOutcome', op: 'in', value: ['syn-sent', 'estab'] },
      { field: 'severity', op: 'in', value: ['high', 'critical'] },
    ],
    explanationTemplate:
      'Source endpoint "{groupKey}" initiated {matchCount} suspicious outbound socket connection(s) toward an external address.',
    remediationGuidance:
      'Verify Docker internal-only network enforcement in Lab Manager and inspect the initiating process inside the container.',
    falsePositiveNotes:
      'RFC 5737 documentation test ranges or isolated lab egress probes appear as non-RFC1918 addresses.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-unusual-dns-pattern',
    version: '1.0.0',
    name: 'Suspicious DNS Query Pattern (TXT / High-Entropy Subdomain)',
    description:
      'Detects repeated TXT lookups or long hexadecimal/high-entropy DNS labels indicative of DNS tunneling or C2 signaling.',
    severity: 'medium',
    category: 'dns-query',
    kind: 'threshold-window',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['dns-activity'],
    requiredCategories: ['dns-query'],
    windowSeconds: 300,
    thresholdCount: 3,
    groupByField: 'sourceIp',
    predicates: [
      { field: 'category', op: 'eq', value: 'dns-query' },
      { field: 'severity', op: 'in', value: ['medium', 'high', 'critical'] },
    ],
    explanationTemplate:
      'Host "{groupKey}" generated {matchCount} unusual TXT or high-entropy DNS query events within 300 seconds.',
    remediationGuidance:
      'Correlate DNS queries with concurrent process snapshots and outbound sockets from the same host.',
    falsePositiveNotes:
      'Automated service discovery or DKIM/SPF TXT validation queries can produce legitimate TXT records.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-web-attack-indicators',
    version: '1.0.0',
    name: 'Web Attack Indicators (Traversal / SQLi / Scanner)',
    description:
      'Detects HTTP requests or web security logs containing path traversal, SQL injection keywords, or offensive scanner signatures.',
    severity: 'high',
    category: 'web-attack-indicator',
    kind: 'field-match',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['http-access-log', 'webapp-security-log'],
    requiredCategories: ['web-attack-indicator'],
    windowSeconds: 300,
    thresholdCount: 1,
    groupByField: 'sourceIp',
    predicates: [{ field: 'category', op: 'eq', value: 'web-attack-indicator' }],
    explanationTemplate:
      'Client "{groupKey}" triggered {matchCount} web attack indicator(s) (traversal, SQLi, or scanner signatures).',
    remediationGuidance:
      'Inspect accessed endpoints and HTTP status codes in Event Explorer and link matching events into an investigation.',
    falsePositiveNotes:
      'Authorized web vulnerability testing within a lab exercise generates matching indicators intentionally.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-repeated-access-denied',
    version: '1.0.0',
    name: 'Repeated HTTP Access Denied / Unauthorized Responses',
    description:
      'Detects three or more HTTP 401/403 denial responses from the same source IP within 5 minutes.',
    severity: 'medium',
    category: 'http-request',
    kind: 'threshold-window',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['http-access-log'],
    requiredCategories: ['http-request', 'web-attack-indicator'],
    windowSeconds: 300,
    thresholdCount: 3,
    groupByField: 'sourceIp',
    predicates: [
      { field: 'sourceType', op: 'eq', value: 'http-access-log' },
      { field: 'actionOutcome', op: 'eq', value: 'denied' },
    ],
    explanationTemplate:
      'Client "{groupKey}" received {matchCount} HTTP 401/403 denial responses within 300 seconds.',
    remediationGuidance:
      'Review requested URI paths for forced-browsing or token-guessing activity and correlate with web attack alerts.',
    falsePositiveNotes:
      'Expired client tokens or automated health probes against protected endpoints may cause repeated 401s.',
    updatedAt: RULE_UPDATED_AT,
  },
  {
    id: 'rule-unexpected-service-change',
    version: '1.0.0',
    name: 'Unexpected Service State Change or Activation',
    description:
      'Detects service restarts, failures, or unexpected service unit activations reported in target service or syslog streams.',
    severity: 'medium',
    category: 'service-state',
    kind: 'field-match',
    provenance: 'kyji-bundled',
    enabled: true,
    requiredSources: ['service-logs', 'linux-syslog'],
    requiredCategories: ['service-state'],
    windowSeconds: 300,
    thresholdCount: 1,
    groupByField: 'targetId',
    predicates: [
      { field: 'category', op: 'eq', value: 'service-state' },
      { field: 'actionOutcome', op: 'eq', value: 'state-change' },
      { field: 'severity', op: 'in', value: ['medium', 'high', 'critical'] },
    ],
    explanationTemplate:
      'Observed {matchCount} unexpected service state transition(s) on target "{groupKey}".',
    remediationGuidance:
      'Run a bounded target state inspection or collect process snapshots to confirm what unit started or failed.',
    falsePositiveNotes:
      'Planned target restarts via Lab Manager produce service activation log lines.',
    updatedAt: RULE_UPDATED_AT,
  },
];

export const BUNDLED_DETECTION_RULES: readonly DetectionRuleDefinition[] =
  RAW_BUNDLED_RULES.map((rule) => DetectionRuleDefinitionSchema.parse(rule));
