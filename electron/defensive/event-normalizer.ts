import { createHash } from 'node:crypto';
import type {
  DefensiveSourceType,
  EventCategory,
  EventSeverity,
  EventTrustClassification,
  SecurityEvent,
} from '@shared/contracts/defensive';
import { generateSecureId } from '../execution/canonical';
import { redactSecretsText, redactString } from '../security/redaction';

export interface NormalizeRawLineInput {
  readonly scopeKey: string;
  readonly labId: string | null;
  readonly targetId: string | null;
  readonly collectionRunId: string | null;
  readonly sourceType: DefensiveSourceType;
  readonly sourceRef: string;
  readonly rawLine: string;
  readonly trustClassification: EventTrustClassification;
  readonly ingestedAt?: string;
}

export interface ParsedLineFields {
  eventTimestamp: string;
  timestampValid: boolean;
  severity: EventSeverity;
  category: EventCategory;
  actorUser: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  destinationPort: number | null;
  protocol: string | null;
  processName: string | null;
  httpMethod: string | null;
  httpPath: string | null;
  httpStatus: number | null;
  dnsQuery: string | null;
  actionOutcome: string | null;
  message: string;
  normalizedAttributes: Record<string, unknown>;
}

const MONTH_MAP: Record<string, string> = {
  Jan: '01',
  Feb: '02',
  Mar: '03',
  Apr: '04',
  May: '05',
  Jun: '06',
  Jul: '07',
  Aug: '08',
  Sep: '09',
  Oct: '10',
  Nov: '11',
  Dec: '12',
};

function parseTimestampSafely(
  rawTs: string | null | undefined,
  fallbackIso: string,
): { iso: string; valid: boolean; rawTimestamp?: string } {
  if (!rawTs || !rawTs.trim()) {
    return { iso: fallbackIso, valid: false };
  }
  const trimmed = rawTs.trim();

  // ISO-8601
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(trimmed)) {
    const ms = Date.parse(trimmed);
    if (!Number.isNaN(ms)) {
      return { iso: new Date(ms).toISOString(), valid: true };
    }
  }

  // Nginx/Apache clf: 14/Mar/2026:11:02:01 +0000
  const clf = trimmed.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s*([+-]\d{4})?$/);
  if (clf) {
    const mm = MONTH_MAP[clf[2]!];
    if (mm) {
      const tz = clf[5] ? `${clf[5].slice(0, 3)}:${clf[5].slice(3)}` : 'Z';
      const candidate = `${clf[3]}-${mm}-${clf[1]}T${clf[4]}${tz}`;
      const ms = Date.parse(candidate);
      if (!Number.isNaN(ms)) {
        return { iso: new Date(ms).toISOString(), valid: true };
      }
    }
  }

  // Syslog: Mar 14 10:15:01
  const syslog = trimmed.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$/);
  if (syslog) {
    const mm = MONTH_MAP[syslog[1]!];
    if (mm) {
      const year = new Date(fallbackIso).getUTCFullYear();
      const day = syslog[2]!.padStart(2, '0');
      const candidate = `${year}-${mm}-${day}T${syslog[3]}Z`;
      const ms = Date.parse(candidate);
      if (!Number.isNaN(ms)) {
        return { iso: new Date(ms).toISOString(), valid: true };
      }
    }
  }

  return { iso: fallbackIso, valid: false, rawTimestamp: trimmed.slice(0, 64) };
}

function clampPort(value: number): number | null {
  return Number.isInteger(value) && value >= 1 && value <= 65535 ? value : null;
}

function isPrivateOrLoopbackIp(ip: string): boolean {
  if (/^(10\.|127\.|192\.168\.|169\.254\.)/.test(ip)) return true;
  const m172 = ip.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return ip === '::1' || ip === '0.0.0.0' || ip === '*';
}

function parseRawLineToFields(
  sourceType: DefensiveSourceType,
  safeLine: string,
  ingestedAt: string,
): ParsedLineFields {
  const isoPrefix = safeLine.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(.*)$/);
  const syslogPrefix = !isoPrefix
    ? safeLine.match(/^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(.*)$/)
    : null;
  const clfTsMatch = safeLine.match(/\[(\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}(?:\s*[+-]\d{4})?)\]/);

  const rawTs = isoPrefix?.[1] ?? syslogPrefix?.[1] ?? clfTsMatch?.[1] ?? null;
  const parsedTs = parseTimestampSafely(rawTs, ingestedAt);
  const body = (isoPrefix?.[2] ?? syslogPrefix?.[2] ?? safeLine).trim();

  const base: ParsedLineFields = {
    eventTimestamp: parsedTs.iso,
    timestampValid: parsedTs.valid,
    severity: 'info',
    category: 'other',
    actorUser: null,
    sourceIp: null,
    destinationIp: null,
    destinationPort: null,
    protocol: null,
    processName: null,
    httpMethod: null,
    httpPath: null,
    httpStatus: null,
    dnsQuery: null,
    actionOutcome: null,
    message: body.slice(0, 1000) || safeLine.slice(0, 1000),
    normalizedAttributes: parsedTs.rawTimestamp ? { rawTimestamp: parsedTs.rawTimestamp } : {},
  };

  // 1. Auth / SSH logs
  if (sourceType === 'linux-auth-log' || sourceType === 'ssh-auth-events') {
    const failedSsh = body.match(
      /Failed password for (?:invalid user\s+)?(\S+) from ([0-9a-fA-F:.]+) port (\d+)/i,
    );
    if (failedSsh) {
      return {
        ...base,
        severity: 'medium',
        category: 'authentication',
        actorUser: failedSsh[1]!.slice(0, 128),
        sourceIp: failedSsh[2]!.slice(0, 64),
        destinationPort: clampPort(Number(failedSsh[3])),
        protocol: 'ssh',
        processName: 'sshd',
        actionOutcome: 'failure',
        message: `Failed SSH password for user "${failedSsh[1]}" from ${failedSsh[2]}`,
        normalizedAttributes: { ...base.normalizedAttributes, authMethod: 'password' },
      };
    }

    const acceptedSsh = body.match(
      /Accepted (password|publickey) for (\S+) from ([0-9a-fA-F:.]+) port (\d+)/i,
    );
    if (acceptedSsh) {
      return {
        ...base,
        severity: 'low',
        category: 'authentication',
        actorUser: acceptedSsh[2]!.slice(0, 128),
        sourceIp: acceptedSsh[3]!.slice(0, 64),
        destinationPort: clampPort(Number(acceptedSsh[4])),
        protocol: 'ssh',
        processName: 'sshd',
        actionOutcome: 'success',
        message: `Accepted SSH ${acceptedSsh[1]} login for "${acceptedSsh[2]}" from ${acceptedSsh[3]}`,
        normalizedAttributes: { ...base.normalizedAttributes, authMethod: acceptedSsh[1] },
      };
    }

    const sudoMatch = body.match(/sudo:\s*(\S+)\s*:.*USER=(\S+)\s*;\s*COMMAND=(.+)$/i);
    if (sudoMatch) {
      const cmd = sudoMatch[3]!.trim();
      const highRiskCmd = /\/bin\/sh|\/bin\/bash|nc\b|chmod|passwd|python|perl/i.test(cmd);
      return {
        ...base,
        severity: highRiskCmd ? 'high' : 'medium',
        category: 'privilege-escalation',
        actorUser: sudoMatch[1]!.slice(0, 128),
        processName: 'sudo',
        actionOutcome: 'elevated',
        message: `Sudo invocation by "${sudoMatch[1]}" as "${sudoMatch[2]}": ${cmd.slice(0, 200)}`,
        normalizedAttributes: {
          ...base.normalizedAttributes,
          targetUser: sudoMatch[2],
          command: cmd.slice(0, 300),
          highRiskCommand: highRiskCmd,
        },
      };
    }

    return {
      ...base,
      category: 'authentication',
      processName: 'auth',
    };
  }

  // 2. HTTP access logs & Webapp security logs
  if (sourceType === 'http-access-log' || sourceType === 'webapp-security-log') {
    const clfMatch = safeLine.match(
      /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP\/[0-9.]+"\s+(\d{3})/i,
    );
    if (clfMatch) {
      const status = Number(clfMatch[6]);
      const method = clfMatch[4]!.toUpperCase();
      const path = clfMatch[5]!.slice(0, 512);
      const srcIp = clfMatch[1]!.slice(0, 64);
      const hasAttackPattern =
        /(\.\.\/|%2e%2e|union\s+select|union%20select|\/etc\/passwd|<script|%3cscript|sleep\(|xp_cmdshell)/i.test(
          path,
        ) || /sqlmap|nikto|gobuster|dirb|wfuzz/i.test(safeLine);

      const category: EventCategory = hasAttackPattern ? 'web-attack-indicator' : 'http-request';
      const severity: EventSeverity = hasAttackPattern
        ? 'high'
        : status === 401 || status === 403 || status >= 500
          ? 'medium'
          : 'info';
      const outcome =
        status >= 200 && status < 300
          ? 'allowed'
          : status === 401 || status === 403
            ? 'denied'
            : status >= 500
              ? 'server-error'
              : 'other';

      return {
        ...base,
        severity,
        category,
        sourceIp: srcIp,
        actorUser: clfMatch[2] && clfMatch[2] !== '-' ? clfMatch[2].slice(0, 128) : null,
        httpMethod: method,
        httpPath: path,
        httpStatus: status >= 100 && status <= 599 ? status : null,
        protocol: 'http',
        actionOutcome: outcome,
        message: `${method} ${path} -> HTTP ${status} from ${srcIp}`,
        normalizedAttributes: {
          ...base.normalizedAttributes,
          hasWebAttackIndicator: hasAttackPattern,
        },
      };
    }

    const ipHit = safeLine.match(/\b((?:\d{1,3}\.){3}\d{1,3})\b/);
    const pathHit = safeLine.match(/path=([^\s]+)/i);
    const hasAttack = /traversal|sql|xss|injection|blocked|attack/i.test(safeLine);
    return {
      ...base,
      severity: hasAttack ? 'high' : /warn|error/i.test(safeLine) ? 'medium' : 'info',
      category: hasAttack ? 'web-attack-indicator' : 'http-request',
      sourceIp: ipHit?.[1] ?? null,
      httpPath: pathHit?.[1]?.slice(0, 512) ?? null,
      protocol: 'http',
      actionOutcome: /blocked|denied/i.test(safeLine) ? 'denied' : 'logged',
    };
  }

  // 3. DNS activity
  if (sourceType === 'dns-activity') {
    const dnsmasqMatch = body.match(/query\[([A-Z]+)\]\s+([^\s]+)\s+from\s+([0-9a-fA-F:.]+)/i);
    if (dnsmasqMatch) {
      const qType = dnsmasqMatch[1]!.toUpperCase();
      const qName = dnsmasqMatch[2]!.slice(0, 256);
      const srcIp = dnsmasqMatch[3]!.slice(0, 64);
      const firstLabel = qName.split('.')[0] ?? '';
      const suspiciousLabel =
        (firstLabel.length >= 12 && /^[a-f0-9]+$/i.test(firstLabel)) ||
        firstLabel.length >= 28 ||
        qType === 'TXT';
      return {
        ...base,
        severity: suspiciousLabel ? 'medium' : 'info',
        category: 'dns-query',
        sourceIp: srcIp,
        dnsQuery: qName,
        protocol: 'dns',
        processName: 'dnsmasq',
        actionOutcome: 'queried',
        message: `DNS ${qType} query for "${qName}" from ${srcIp}`,
        normalizedAttributes: {
          ...base.normalizedAttributes,
          queryType: qType,
          suspiciousDnsPattern: suspiciousLabel,
        },
      };
    }

    return {
      ...base,
      category: 'dns-query',
      protocol: 'dns',
    };
  }

  // 4. Network connections
  if (sourceType === 'network-connections') {
    const listenMatch = body.match(/\bLISTEN\b\s+\d+\s+\d+\s+([^\s:]+):(\d+)/i);
    if (listenMatch) {
      const port = clampPort(Number(listenMatch[2]));
      const proc = body.match(/\(\("([^"]+)"/)?.[1] ?? null;
      const unexpectedPort = port !== null && ![80, 443, 22, 53, 8080, 8443].includes(port);
      return {
        ...base,
        severity: unexpectedPort ? 'high' : 'info',
        category: 'network-connection',
        destinationIp: listenMatch[1]!.slice(0, 64),
        destinationPort: port,
        protocol: 'tcp',
        processName: proc,
        actionOutcome: 'listening',
        message: `Listening socket on ${listenMatch[1]}:${listenMatch[2]}${proc ? ` (${proc})` : ''}`,
        normalizedAttributes: {
          ...base.normalizedAttributes,
          socketState: 'LISTEN',
          unexpectedPort,
        },
      };
    }

    const connMatch = body.match(
      /\b(ESTAB|SYN-SENT|SYN-RECV|TIME-WAIT|CLOSE-WAIT)\b\s+\d+\s+\d+\s+([^\s:]+):(\d+)\s+([^\s:]+):(\d+)/i,
    );
    if (connMatch) {
      const destIp = connMatch[4]!.slice(0, 64);
      const destPort = clampPort(Number(connMatch[5]));
      const proc = body.match(/\(\("([^"]+)"/)?.[1] ?? null;
      const externalDest = !isPrivateOrLoopbackIp(destIp);
      return {
        ...base,
        severity: externalDest ? 'high' : 'low',
        category: 'network-connection',
        sourceIp: connMatch[2]!.slice(0, 64),
        destinationIp: destIp,
        destinationPort: destPort,
        protocol: 'tcp',
        processName: proc,
        actionOutcome: connMatch[1]!.toLowerCase(),
        message: `Socket ${connMatch[1]} ${connMatch[2]}:${connMatch[3]} -> ${destIp}:${connMatch[5]}${proc ? ` (${proc})` : ''}`,
        normalizedAttributes: {
          ...base.normalizedAttributes,
          socketState: connMatch[1],
          externalDestination: externalDest,
        },
      };
    }

    return {
      ...base,
      category: 'network-connection',
      protocol: 'tcp',
    };
  }

  // 5. Process snapshot
  if (sourceType === 'process-snapshot') {
    const psMatch = body.match(/^\s*(\d+)\s+(\S+)\s+(\S+)\s*(.*)$/);
    if (psMatch) {
      const cmd = psMatch[4]?.trim() || psMatch[3]!;
      const suspiciousProc = /\b(nc|ncat|netcat|socat|python\s+-c|sh\s+-i|perl\s+-e)\b/i.test(cmd);
      return {
        ...base,
        severity: suspiciousProc ? 'high' : 'info',
        category: 'process-activity',
        actorUser: psMatch[2]!.slice(0, 128),
        processName: psMatch[3]!.slice(0, 128),
        actionOutcome: 'running',
        message: `Process pid=${psMatch[1]} user=${psMatch[2]} cmd=${cmd.slice(0, 200)}`,
        normalizedAttributes: {
          ...base.normalizedAttributes,
          pid: Number(psMatch[1]),
          suspiciousProcess: suspiciousProc,
        },
      };
    }
    return {
      ...base,
      category: 'process-activity',
    };
  }

  // 6. Syslog / Service logs
  const isUnexpectedServiceChange = /unexpected service|entered active state|stopped|restarted|failed|error/i.test(
    body,
  );
  return {
    ...base,
    severity: /unexpected|critical|fatal/i.test(body)
      ? 'high'
      : /error|warn|failed/i.test(body)
        ? 'medium'
        : 'info',
    category: sourceType === 'service-logs' || isUnexpectedServiceChange ? 'service-state' : 'other',
    actionOutcome: isUnexpectedServiceChange ? 'state-change' : 'logged',
  };
}

/**
 * Normalizes a raw log/telemetry line into a validated, secret-redacted,
 * SHA-256 hashed & fingerprinted `SecurityEvent`.
 */
export function normalizeRawTelemetryLine(input: NormalizeRawLineInput): SecurityEvent {
  const ingestedAt = input.ingestedAt ?? new Date().toISOString();
  const rawBounded = input.rawLine.trim().slice(0, 2048);
  const safeExcerpt = redactSecretsText(rawBounded).slice(0, 2048);
  const wasRedacted = safeExcerpt !== rawBounded;

  const parsed = parseRawLineToFields(input.sourceType, safeExcerpt, ingestedAt);
  const safeMessage = redactString(parsed.message).slice(0, 1000);

  const contentHash = createHash('sha256')
    .update(
      JSON.stringify({
        sourceType: input.sourceType,
        sourceRef: input.sourceRef,
        eventTimestamp: parsed.eventTimestamp,
        safeExcerpt,
        trustClassification: input.trustClassification,
      }),
      'utf8',
    )
    .digest('hex');

  const fingerprint = createHash('sha256')
    .update(
      [
        input.scopeKey,
        input.sourceType,
        parsed.eventTimestamp,
        parsed.category,
        parsed.actorUser ?? '',
        parsed.sourceIp ?? '',
        parsed.destinationIp ?? '',
        parsed.destinationPort ?? '',
        parsed.httpMethod ?? '',
        parsed.httpPath ?? '',
        parsed.dnsQuery ?? '',
        safeMessage,
      ].join('|'),
      'utf8',
    )
    .digest('hex');

  return {
    id: generateSecureId('evt'),
    labId: input.labId,
    targetId: input.targetId,
    collectionRunId: input.collectionRunId,
    sourceType: input.sourceType,
    sourceRef: input.sourceRef.slice(0, 256),
    eventTimestamp: parsed.eventTimestamp,
    timestampValid: parsed.timestampValid,
    ingestedAt,
    severity: parsed.severity,
    category: parsed.category,
    actorUser: parsed.actorUser,
    sourceIp: parsed.sourceIp,
    destinationIp: parsed.destinationIp,
    destinationPort: parsed.destinationPort,
    protocol: parsed.protocol,
    processName: parsed.processName,
    httpMethod: parsed.httpMethod,
    httpPath: parsed.httpPath,
    httpStatus: parsed.httpStatus,
    dnsQuery: parsed.dnsQuery,
    actionOutcome: parsed.actionOutcome,
    message: safeMessage,
    rawExcerpt: safeExcerpt,
    normalizedAttributes: parsed.normalizedAttributes,
    trustClassification: input.trustClassification,
    contentHash,
    fingerprint,
    redacted: wasRedacted || safeMessage !== parsed.message,
    pinnedForInvestigation: false,
  };
}
