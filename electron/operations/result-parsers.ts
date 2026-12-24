import type {
  FindingConfidence,
  ProbeOutcome,
  StructuredToolResult,
  TlsStatus,
  WebSecurityFinding,
} from '@shared/contracts/operations';
import { isIpInCidr, parseCidr, parseIpAddress } from '../execution/network-matcher';
import { redactString } from '../security/redaction';

const SECURITY_HEADERS = [
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
  'strict-transport-security',
  'referrer-policy',
  'permissions-policy',
] as const;

export interface ParsedToolOutcome {
  readonly structured: StructuredToolResult;
  readonly confidence: FindingConfidence;
  readonly summary: string;
  readonly missingDependency?: string | null;
}

export function isRedirectUrlInScope(
  locationHeader: string,
  allowedCidrs: readonly string[],
  allowedHostnames: readonly string[],
  allowedPorts: readonly number[],
  baseUrl: string,
): boolean {
  try {
    const resolved = new URL(locationHeader, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      return false;
    }
    const port = resolved.port
      ? Number.parseInt(resolved.port, 10)
      : resolved.protocol === 'https:'
        ? 443
        : 80;
    if (allowedPorts.length > 0 && !allowedPorts.includes(port)) {
      return false;
    }
    const host = resolved.hostname.toLowerCase();
    const parsedIp = parseIpAddress(host);
    if (parsedIp) {
      if (allowedCidrs.length === 0) return false;
      return allowedCidrs.some((raw) => {
        const cidr = parseCidr(raw);
        return cidr.ok && isIpInCidr(parsedIp, cidr.cidr);
      });
    }
    if (allowedHostnames.length === 0) return false;
    return allowedHostnames.map((h) => h.toLowerCase()).includes(host);
  } catch {
    return false;
  }
}

export function parseNetworkDiscoveryOutput(
  stdout: string,
  subnetCidr: string,
): ParsedToolOutcome {
  for (const rawLine of stdout.split('\n')) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('PROBE_TOOL_MISSING|')) {
      const missingTool = trimmed.split('|')[1]?.trim() || 'ping';
      const summary = `Host reachability is unavailable: required "${missingTool}" binary is missing inside the container.`;
      return {
        structured: {
          kind: 'network-discovery',
          subnetCidr,
          hostsProbed: 0,
          hosts: [],
          summary,
        },
        confidence: 'unavailable',
        summary,
        missingDependency: missingTool,
      };
    }
  }

  const hosts: Array<{
    ipAddress: string;
    hostname: string | null;
    reachable: boolean;
    probeOutcome: ProbeOutcome;
    latencyMs: number | null;
    method: string;
  }> = [];

  for (const rawLine of stdout.split('\n')) {
    const line = rawLine.trim();
    if (!line.startsWith('HOST|')) continue;
    const parts = line.split('|');
    const ip = parts[1]?.trim() ?? '';
    if (!parseIpAddress(ip)) continue;
    const status = parts[2]?.trim().toLowerCase() ?? '';
    const latencyRaw = parts[3]?.trim();
    const method = (parts[4]?.trim() || 'icmp-probe').slice(0, 64);
    const parsedLatency = latencyRaw ? Number.parseFloat(latencyRaw) : NaN;

    const reachable = status === 'up' || status === 'reachable' || status === 'open';
    const probeOutcome: ProbeOutcome = reachable
      ? 'icmp-response-received'
      : status === 'timeout'
        ? 'probe-timed-out'
        : status === 'missing'
          ? 'probe-dependency-missing'
          : status === 'error'
            ? 'probe-execution-failed'
            : 'no-icmp-response';

    hosts.push({
      ipAddress: ip,
      hostname: null,
      reachable,
      probeOutcome,
      latencyMs: Number.isFinite(parsedLatency) && parsedLatency >= 0 ? parsedLatency : null,
      method,
    });
  }

  const reachableCount = hosts.filter((h) => h.reachable).length;
  const errorCount = hosts.filter((h) => h.probeOutcome === 'probe-execution-failed').length;
  const timeoutCount = hosts.filter((h) => h.probeOutcome === 'probe-timed-out').length;
  const noRespCount = hosts.filter((h) => h.probeOutcome === 'no-icmp-response').length;
  const confidence: FindingConfidence =
    hosts.length === 0
      ? 'inconclusive'
      : reachableCount > 0
        ? 'confirmed'
        : 'inconclusive';

  const summary =
    hosts.length === 0
      ? `No structured host probe responses parsed from ${subnetCidr} (inconclusive).`
      : reachableCount > 0
        ? `Probed ${hosts.length} host(s) in ${subnetCidr}: ${reachableCount} confirmed ICMP response(s); ${noRespCount + timeoutCount} inconclusive (${noRespCount} no-response, ${timeoutCount} timed-out).`
        : errorCount === hosts.length
          ? `Probed ${hosts.length} host(s) in ${subnetCidr}: all probe executions errored (inconclusive; hosts are not confirmed offline).`
          : `Probed ${hosts.length} host(s) in ${subnetCidr}: 0 ICMP responses (${noRespCount} no-response, ${timeoutCount} timed-out; inconclusive — hosts are not confirmed offline).`;

  return {
    structured: {
      kind: 'network-discovery',
      subnetCidr,
      hostsProbed: hosts.length,
      hosts,
      summary,
    },
    confidence,
    summary,
  };
}

export function parseServiceEnumerationOutput(
  stdout: string,
  targetIp: string,
  requestedPorts: readonly number[],
): ParsedToolOutcome {
  const services: Array<{
    ipAddress: string;
    port: number;
    protocol: 'tcp' | 'udp';
    state: 'open' | 'closed' | 'filtered' | 'unknown';
    serviceName: string | null;
    banner: string | null;
  }> = [];

  for (const rawLine of stdout.split('\n')) {
    const line = rawLine.trim();
    if (!line.startsWith('SVC|')) continue;
    const parts = line.split('|');
    const port = Number.parseInt(parts[1] ?? '', 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
    const stateRaw = (parts[2] ?? 'unknown').trim().toLowerCase();
    const state: 'open' | 'closed' | 'filtered' | 'unknown' =
      stateRaw === 'open' || stateRaw === 'closed' || stateRaw === 'filtered'
        ? stateRaw
        : 'unknown';
    const serviceName = parts[3]?.trim() ? parts[3].trim().slice(0, 64) : null;
    const banner = parts[4]?.trim() ? redactString(parts[4].trim()).slice(0, 512) : null;
    services.push({
      ipAddress: targetIp,
      port,
      protocol: 'tcp',
      state,
      serviceName,
      banner,
    });
  }

  const allMissingNc =
    services.length > 0 && services.every((s) => s.serviceName === 'nc-missing');
  if (allMissingNc) {
    const summary =
      'Service enumeration is unavailable: required "nc" binary is missing inside the container.';
    return {
      structured: {
        kind: 'service-enumeration',
        targetIp,
        portsChecked: Math.max(services.length, requestedPorts.length),
        services,
        summary,
      },
      confidence: 'unavailable',
      summary,
      missingDependency: 'nc',
    };
  }

  const openCount = services.filter((s) => s.state === 'open').length;
  const confidence: FindingConfidence = services.length > 0 ? 'confirmed' : 'inconclusive';
  const summary =
    services.length > 0
      ? `Checked ${services.length} port(s) on ${targetIp}; ${openCount} open.`
      : `Checked ${requestedPorts.length} port(s) on ${targetIp}; no structured service responses parsed.`;

  return {
    structured: {
      kind: 'service-enumeration',
      targetIp,
      portsChecked: Math.max(services.length, requestedPorts.length),
      services,
      summary,
    },
    confidence,
    summary,
  };
}

export function extractTlsInspectionDetails(options: {
  scheme: 'http' | 'https';
  hasHttpStatus: boolean;
  stderr?: string;
  tlsProtocol?: string | null;
}): {
  tlsAvailable: boolean | null;
  tlsStatus: TlsStatus;
  tlsProtocol: string | null;
} {
  if (options.scheme === 'http') {
    return {
      tlsAvailable: false,
      tlsStatus: 'not-applicable-http',
      tlsProtocol: null,
    };
  }

  let observedProtocol = options.tlsProtocol ?? null;
  const stderr = options.stderr ?? '';
  if (!observedProtocol && stderr) {
    const sslMatch = stderr.match(/SSL connection using\s+(TLSv[0-9.]+|SSLv[0-9.]+)/i);
    if (sslMatch?.[1]) {
      observedProtocol = sslMatch[1];
    }
  }

  if (observedProtocol) {
    return {
      tlsAvailable: true,
      tlsStatus: 'protocol-identified',
      tlsProtocol: observedProtocol,
    };
  }

  if (
    /(ssl|tls|certificate|handshake|wrong version number|schannel|alert|unsupported protocol)/i.test(
      stderr,
    )
  ) {
    return {
      tlsAvailable: false,
      tlsStatus: 'negotiation-failed',
      tlsProtocol: null,
    };
  }

  if (options.hasHttpStatus) {
    return {
      tlsAvailable: true,
      tlsStatus: 'inconclusive',
      tlsProtocol: null,
    };
  }

  return {
    tlsAvailable: null,
    tlsStatus: 'unavailable',
    tlsProtocol: null,
  };
}

export function parseHttpResponseBlock(
  rawHttp: string,
  options: {
    url: string;
    method: 'GET' | 'HEAD';
    scheme?: 'http' | 'https';
    stderr?: string;
    tlsProtocol?: string | null;
    allowedCidrs: readonly string[];
    allowedHostnames: readonly string[];
    allowedPorts: readonly number[];
  },
): ParsedToolOutcome {
  const normalized = rawHttp.replace(/\r\n/g, '\n');
  const splitIdx = normalized.indexOf('\n\n');
  const headPart = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const bodyPart = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : '';
  const lines = headPart.split('\n').filter((l) => l.length > 0);

  let statusCode: number | null = null;
  let statusText: string | null = null;
  const headers: Array<{ name: string; value: string }> = [];

  if (lines.length > 0) {
    const statusMatch = lines[0]!.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?$/i);
    if (statusMatch) {
      statusCode = Number.parseInt(statusMatch[1]!, 10);
      statusText = statusMatch[2]?.trim().slice(0, 120) ?? null;
    }
    for (let i = 1; i < lines.length && headers.length < 64; i++) {
      const colon = lines[i]!.indexOf(':');
      if (colon <= 0) continue;
      const name = lines[i]!.slice(0, colon).trim().toLowerCase().slice(0, 128);
      const value = redactString(lines[i]!.slice(colon + 1).trim()).slice(0, 1024);
      headers.push({ name, value });
    }
  }

  const headerNames = new Set(headers.map((h) => h.name));
  const securityHeadersPresent = SECURITY_HEADERS.filter((h) => headerNames.has(h));
  const securityHeadersMissing = SECURITY_HEADERS.filter((h) => !headerNames.has(h));

  const location = headers.find((h) => h.name === 'location')?.value ?? null;
  const redirectBlockedOutOfScope =
    location !== null &&
    !isRedirectUrlInScope(
      location,
      options.allowedCidrs,
      options.allowedHostnames,
      options.allowedPorts,
      options.url,
    );

  const scheme: 'http' | 'https' =
    options.scheme ?? (options.url.toLowerCase().startsWith('https://') ? 'https' : 'http');
  const tls = extractTlsInspectionDetails({
    scheme,
    hasHttpStatus: statusCode !== null,
    stderr: options.stderr,
    tlsProtocol: options.tlsProtocol,
  });

  const redactedBody = bodyPart ? redactString(bodyPart).slice(0, 4096) : null;
  const responseBytes = Buffer.byteLength(rawHttp, 'utf8');
  const confidence: FindingConfidence =
    statusCode !== null
      ? 'confirmed'
      : tls.tlsStatus === 'negotiation-failed'
        ? 'confirmed'
        : 'inconclusive';

  const summary =
    statusCode !== null
      ? `HTTP ${statusCode}${statusText ? ` ${statusText}` : ''} (${securityHeadersPresent.length}/${SECURITY_HEADERS.length} security headers present; TLS: ${
          tls.tlsProtocol ? `${tls.tlsProtocol} (${tls.tlsStatus})` : tls.tlsStatus
        }${redirectBlockedOutOfScope ? '; out-of-scope redirect blocked' : ''}).`
      : tls.tlsStatus === 'negotiation-failed'
        ? `HTTPS TLS negotiation failed before an HTTP response was received (${redactString((options.stderr ?? '').trim()).slice(0, 140) || 'handshake error'}).`
        : 'No valid HTTP status line observed from target.';

  return {
    structured: {
      kind: 'http-inspection',
      url: options.url,
      method: options.method,
      statusCode,
      statusText,
      tlsStatus: tls.tlsStatus,
      tlsProtocol: tls.tlsProtocol,
      headers,
      securityHeadersPresent: [...securityHeadersPresent],
      securityHeadersMissing: [...securityHeadersMissing],
      redirectTarget: location,
      redirectBlockedOutOfScope,
      bodySnippet: redactedBody,
      responseBytes,
      summary,
    },
    confidence,
    summary,
  };
}

export function parseDnsInspectionOutput(
  stdout: string,
  options: { resolver: string; queryName: string; recordType: string },
): ParsedToolOutcome {
  const answers: Array<{ name: string; type: string; value: string; ttl: number | null }> = [];
  let status: 'resolved' | 'nxdomain' | 'no-answer' | 'timeout' | 'unavailable' | 'error' = 'no-answer';

  const upper = stdout.toUpperCase();
  if (upper.includes('NO_SERVERS_TOOL_MISSING')) {
    const summary =
      'DNS inspection is unavailable: neither "dig" nor "nslookup" is installed inside the container.';
    return {
      structured: {
        kind: 'dns-inspection',
        resolver: options.resolver,
        queryName: options.queryName,
        recordType: options.recordType,
        status: 'unavailable',
        answers: [],
        summary,
      },
      confidence: 'unavailable',
      summary,
      missingDependency: 'dig / nslookup',
    };
  }
  if (upper.includes('NXDOMAIN')) {
    status = 'nxdomain';
  } else if (upper.includes('TIMED OUT') || upper.includes('CONNECTION TIMED OUT')) {
    status = 'timeout';
  } else if (upper.includes('NO SERVERS COULD BE REACHED') || upper.includes('CONNECTION REFUSED')) {
    status = 'unavailable';
  } else {
    for (const rawLine of stdout.split('\n')) {
      const line = rawLine.trim();
      if (line.startsWith('DNS|')) {
        const parts = line.split('|');
        const name = (parts[1] ?? options.queryName).trim().slice(0, 253);
        const type = (parts[2] ?? options.recordType).trim().toUpperCase().slice(0, 16);
        const value = redactString((parts[3] ?? '').trim()).slice(0, 512);
        const ttlVal = parts[4] ? Number.parseInt(parts[4], 10) : NaN;
        if (value) {
          answers.push({
            name,
            type,
            value,
            ttl: Number.isInteger(ttlVal) && ttlVal >= 0 ? ttlVal : null,
          });
        }
        continue;
      }
      // Fallback parser for standard `nslookup` / `dig +short` style output
      const addrMatch = line.match(/^Address:\s*([0-9a-fA-F.:]+)$/);
      if (addrMatch && !addrMatch[1]!.includes('#') && addrMatch[1] !== options.resolver) {
        answers.push({
          name: options.queryName,
          type: options.recordType,
          value: addrMatch[1]!,
          ttl: null,
        });
      }
    }
    if (answers.length > 0) {
      status = 'resolved';
    }
  }

  const confidence: FindingConfidence =
    status === 'resolved' || status === 'nxdomain'
      ? 'confirmed'
      : status === 'unavailable'
        ? 'unavailable'
        : 'inconclusive';

  const summary =
    status === 'resolved'
      ? `Resolved ${answers.length} ${options.recordType} record(s) for ${options.queryName} via ${options.resolver}.`
      : status === 'nxdomain'
        ? `Resolver ${options.resolver} returned NXDOMAIN for ${options.queryName}.`
        : status === 'unavailable'
          ? `Lab DNS resolver ${options.resolver} did not respond or is unavailable.`
          : `No ${options.recordType} answers obtained for ${options.queryName} via ${options.resolver}.`;

  return {
    structured: {
      kind: 'dns-inspection',
      resolver: options.resolver,
      queryName: options.queryName,
      recordType: options.recordType,
      status,
      answers,
      summary,
    },
    confidence,
    summary,
  };
}

export function evaluateWebSecurityChecks(
  rawHttp: string,
  options: {
    url: string;
    scheme: 'http' | 'https';
    checkHeaders: boolean;
    checkCookies: boolean;
    checkTlsMetadata: boolean;
    tlsProtocol?: string | null;
    stderr?: string;
    allowedCidrs: readonly string[];
    allowedHostnames: readonly string[];
    allowedPorts: readonly number[];
  },
): ParsedToolOutcome {
  const parsedHttp = parseHttpResponseBlock(rawHttp, {
    url: options.url,
    method: 'HEAD',
    scheme: options.scheme,
    stderr: options.stderr,
    tlsProtocol: options.tlsProtocol,
    allowedCidrs: options.allowedCidrs,
    allowedHostnames: options.allowedHostnames,
    allowedPorts: options.allowedPorts,
  });

  if (parsedHttp.structured.kind !== 'http-inspection') {
    throw new Error('Unexpected HTTP parse shape.');
  }

  const headers = parsedHttp.structured.headers;
  const headerMap = new Map<string, string[]>();
  for (const h of headers) {
    const existing = headerMap.get(h.name) ?? [];
    existing.push(h.value);
    headerMap.set(h.name, existing);
  }

  const findings: WebSecurityFinding[] = [];
  const hasHttpStatus = parsedHttp.structured.statusCode !== null;
  const tls = extractTlsInspectionDetails({
    scheme: options.scheme,
    hasHttpStatus,
    stderr: options.stderr,
    tlsProtocol: options.tlsProtocol,
  });

  if (!hasHttpStatus) {
    if (tls.tlsStatus === 'negotiation-failed') {
      findings.push({
        id: 'tls-negotiation-failed',
        title: 'TLS handshake or certificate verification failed',
        severity: 'high',
        confidence: 'confirmed',
        evidence:
          redactString((options.stderr ?? '').trim()).slice(0, 400) ||
          `TLS negotiation failed when connecting to ${options.url}.`,
        remediation:
          'Verify the target TLS listener, supported protocol versions, and certificate chain.',
      });
    } else {
      findings.push({
        id: 'http-response-missing',
        title: 'HTTP response could not be parsed',
        severity: 'info',
        confidence: 'inconclusive',
        evidence: 'No valid HTTP status line returned by the lab target.',
        remediation: 'Confirm the target web service is listening on the selected port.',
      });
    }
  } else {
    if (options.checkHeaders) {
      if (!headerMap.has('content-security-policy')) {
        findings.push({
          id: 'missing-csp',
          title: 'Missing Content-Security-Policy header',
          severity: 'medium',
          confidence: 'confirmed',
          evidence: `Response from ${options.url} omitted Content-Security-Policy.`,
          remediation: 'Define a restrictive Content-Security-Policy header appropriate for the application.',
        });
      }
      if (!headerMap.has('x-content-type-options')) {
        findings.push({
          id: 'missing-xcto',
          title: 'Missing X-Content-Type-Options header',
          severity: 'low',
          confidence: 'confirmed',
          evidence: 'Response omitted X-Content-Type-Options: nosniff.',
          remediation: 'Set X-Content-Type-Options: nosniff on HTTP responses.',
        });
      }
      if (!headerMap.has('x-frame-options')) {
        findings.push({
          id: 'missing-xfo',
          title: 'Missing X-Frame-Options header',
          severity: 'low',
          confidence: 'potential',
          evidence: 'Response omitted X-Frame-Options (clickjacking protection may rely on CSP frame-ancestors).',
          remediation: 'Configure X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.',
        });
      }
      if (options.scheme === 'https' && !headerMap.has('strict-transport-security')) {
        findings.push({
          id: 'missing-hsts',
          title: 'Missing Strict-Transport-Security header',
          severity: 'medium',
          confidence: 'confirmed',
          evidence: 'HTTPS response did not include Strict-Transport-Security.',
          remediation: 'Add Strict-Transport-Security with an appropriate max-age directive.',
        });
      }
      const serverVal = headerMap.get('server')?.[0];
      if (serverVal && /\d+\.\d+/.test(serverVal)) {
        findings.push({
          id: 'server-version-banner',
          title: 'Server header exposes version metadata',
          severity: 'info',
          confidence: 'potential',
          evidence: `Server header reported: ${redactString(serverVal).slice(0, 120)}`,
          remediation: 'Consider suppressing detailed server version tokens in production responses.',
        });
      }
    }

    if (options.checkCookies) {
      const cookies = headerMap.get('set-cookie') ?? [];
      for (let i = 0; i < cookies.length; i++) {
        const cookie = cookies[i]!;
        const lower = cookie.toLowerCase();
        const cookieName = cookie.split('=')[0]?.trim().slice(0, 48) || `cookie_${i + 1}`;
        if (!lower.includes('httponly')) {
          findings.push({
            id: `cookie-no-httponly-${i}`,
            title: `Cookie "${cookieName}" missing HttpOnly flag`,
            severity: 'low',
            confidence: 'potential',
            evidence: `Set-Cookie header for "${cookieName}" omitted HttpOnly attribute.`,
            remediation: 'Set HttpOnly on session or sensitive cookies unless client JS access is required.',
          });
        }
        if (options.scheme === 'https' && !lower.includes('secure')) {
          findings.push({
            id: `cookie-no-secure-${i}`,
            title: `Cookie "${cookieName}" missing Secure flag`,
            severity: 'medium',
            confidence: 'confirmed',
            evidence: `HTTPS Set-Cookie header for "${cookieName}" omitted Secure attribute.`,
            remediation: 'Add the Secure attribute to cookies transmitted over HTTPS.',
          });
        }
        if (!lower.includes('samesite')) {
          findings.push({
            id: `cookie-no-samesite-${i}`,
            title: `Cookie "${cookieName}" missing SameSite attribute`,
            severity: 'low',
            confidence: 'potential',
            evidence: `Set-Cookie header for "${cookieName}" did not declare SameSite.`,
            remediation: 'Specify SameSite=Lax or SameSite=Strict on session cookies.',
          });
        }
      }
    }

    if (options.checkTlsMetadata) {
      if (options.scheme === 'http') {
        findings.push({
          id: 'cleartext-http',
          title: 'Target inspected over unencrypted HTTP',
          severity: 'low',
          confidence: 'confirmed',
          evidence: `Endpoint ${options.url} uses HTTP without TLS transport encryption.`,
          remediation: 'Enable TLS/HTTPS for sensitive services outside isolated HTTP-only training labs.',
        });
      } else if (tls.tlsStatus === 'protocol-identified' && tls.tlsProtocol) {
        if (/^(TLSv1\.0|TLSv1\.1|SSLv)/i.test(tls.tlsProtocol)) {
          findings.push({
            id: 'deprecated-tls-protocol',
            title: `Deprecated TLS protocol negotiated (${tls.tlsProtocol})`,
            severity: 'high',
            confidence: 'confirmed',
            evidence: `HTTPS connection negotiated ${tls.tlsProtocol}, which is deprecated.`,
            remediation: 'Disable SSLv3, TLS 1.0, and TLS 1.1; require TLS 1.2 or TLS 1.3.',
          });
        }
      } else if (tls.tlsStatus === 'inconclusive') {
        findings.push({
          id: 'tls-metadata-inconclusive',
          title: 'TLS protocol version not confirmed from inspection output',
          severity: 'info',
          confidence: 'inconclusive',
          evidence: `HTTPS connection succeeded to ${options.url}, but the exact TLS protocol string was not reported in bounded tool output.`,
          remediation: 'Inspect verbose TLS handshake telemetry or target TLS configuration explicitly.',
        });
      }
    }
  }

  const hasConfirmed = findings.some((f) => f.confidence === 'confirmed');
  const confidence: FindingConfidence =
    !hasHttpStatus && tls.tlsStatus !== 'negotiation-failed'
      ? 'inconclusive'
      : hasConfirmed || findings.length === 0
        ? 'confirmed'
        : 'potential';

  const summary = hasHttpStatus
    ? `Completed safe web security checks on ${options.url}: ${findings.length} finding(s) recorded (TLS: ${
        tls.tlsProtocol ? `${tls.tlsProtocol} (${tls.tlsStatus})` : tls.tlsStatus
      }).`
    : tls.tlsStatus === 'negotiation-failed'
      ? `TLS negotiation failed on ${options.url}; ${findings.length} finding(s) recorded.`
      : `Web security check on ${options.url} was inconclusive (no valid HTTP response).`;

  return {
    structured: {
      kind: 'web-security-check',
      url: options.url,
      scheme: options.scheme,
      tlsAvailable: tls.tlsAvailable,
      tlsStatus: tls.tlsStatus,
      tlsProtocol: tls.tlsProtocol,
      findings,
      summary,
    },
    confidence,
    summary,
  };
}
