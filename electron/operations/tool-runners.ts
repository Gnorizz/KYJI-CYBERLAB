import type {
  DnsInspectionParams,
  HttpInspectionParams,
  NetworkDiscoveryParams,
  ServiceEnumerationParams,
  ToolId,
  WebSecurityCheckParams,
} from '@shared/contracts/operations';
import {
  isCidrSubsetOf,
  isIpInCidr,
  isNonPublicCidr,
  isNonPublicIp,
  parseCidr,
  parseIpAddress,
} from '../execution/network-matcher';
import {
  evaluateWebSecurityChecks,
  parseDnsInspectionOutput,
  parseHttpResponseBlock,
  parseNetworkDiscoveryOutput,
  parseServiceEnumerationOutput,
  type ParsedToolOutcome,
} from './result-parsers';
import type { ScopedOperationResult } from '../range/provider';

export interface ToolBuildContext {
  readonly toolId: ToolId;
  readonly params: Record<string, unknown>;
  readonly targetIp: string;
  readonly targetHostname: string | null;
  readonly labSubnetCidr: string;
  readonly allowedCidrs: readonly string[];
  readonly allowedHostnames: readonly string[];
  readonly allowedPorts: readonly number[];
}

export interface BuiltToolInvocation {
  readonly argv: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  readonly parse: (result: ScopedOperationResult) => ParsedToolOutcome;
}

/**
 * Generates up to `maxHosts` explicit IPv4 host addresses strictly inside a private CIDR.
 */
export function enumerateBoundedSubnetIps(subnetCidr: string, maxHosts: number): string[] {
  const parsed = parseCidr(subnetCidr);
  if (!parsed.ok || parsed.cidr.family !== 4) {
    throw new Error(`Invalid or unsupported subnet CIDR "${subnetCidr}".`);
  }
  const { network, prefix } = parsed.cidr;
  if (prefix < 24) {
    throw new Error('Subnet discovery is capped at /24 or smaller private lab subnets.');
  }
  const hostCount = Math.max(0, (1 << (32 - prefix)) - 2);
  const capped = Math.min(hostCount, Math.max(1, Math.min(maxHosts, 32)));
  const networkInt = Number(network & 0xffffffffn) >>> 0;
  const ips: string[] = [];
  for (let i = 1; i <= capped; i++) {
    const val = (networkInt + i) >>> 0;
    const ip = `${(val >>> 24) & 255}.${(val >>> 16) & 255}.${(val >>> 8) & 255}.${val & 255}`;
    const parsedIp = parseIpAddress(ip);
    if (parsedIp && isNonPublicIp(parsedIp) && isIpInCidr(parsedIp, parsed.cidr)) {
      ips.push(ip);
    }
  }
  return ips;
}

function assertSafeTargetIp(ip: string, allowedCidrs: readonly string[]): void {
  const parsed = parseIpAddress(ip);
  if (!parsed) {
    throw new Error(`Target IP "${ip}" is malformed.`);
  }
  if (!isNonPublicIp(parsed)) {
    throw new Error(`Public IP "${ip}" is strictly prohibited.`);
  }
  const matched = allowedCidrs.some((raw) => {
    const cidr = parseCidr(raw);
    return cidr.ok && isIpInCidr(parsed, cidr.cidr);
  });
  if (!matched) {
    throw new Error(`Target IP "${ip}" is outside the lab scope CIDR allowlist.`);
  }
}

function assertSafeArgToken(token: string, label: string): void {
  if (/[\0\r\n;|&$`<>\\]/.test(token)) {
    throw new Error(`Rejected unsafe control or metacharacter in ${label}.`);
  }
}

/**
 * Builds bounded, `shell: false`, injection-safe argv arrays executed strictly inside
 * an owned, running, isolated lab container via `LabProvider.runScopedOperation`.
 *
 * ZERO host fallback. ZERO arbitrary user strings interpolated into shell scripts.
 */
export function buildToolInvocation(ctx: ToolBuildContext): BuiltToolInvocation {
  assertSafeTargetIp(ctx.targetIp, ctx.allowedCidrs);

  switch (ctx.toolId) {
    case 'network-discovery': {
      const p = ctx.params as unknown as NetworkDiscoveryParams;
      const subnet = p.subnetCidr ?? ctx.labSubnetCidr;
      assertSafeArgToken(subnet, 'subnetCidr');
      const parsedSubnet = parseCidr(subnet);
      if (!parsedSubnet.ok) {
        throw new Error(`Invalid subnet CIDR "${subnet}".`);
      }
      if (!isNonPublicCidr(subnet)) {
        throw new Error(`Public or non-private discovery CIDR "${subnet}" is prohibited.`);
      }
      if (!isCidrSubsetOf(subnet, ctx.labSubnetCidr)) {
        throw new Error(
          `Discovery subnet CIDR "${subnet}" is not contained within the lab's isolated subnet "${ctx.labSubnetCidr}".`,
        );
      }
      const inScopeCidr = ctx.allowedCidrs.some((rawCidr) => isCidrSubsetOf(subnet, rawCidr));
      if (!inScopeCidr) {
        throw new Error(`Discovery subnet CIDR "${subnet}" is outside the lab scope CIDR allowlist.`);
      }

      const ips = enumerateBoundedSubnetIps(subnet, p.maxHosts).filter((ip) => {
        const parsed = parseIpAddress(ip);
        if (!parsed || !isNonPublicIp(parsed)) return false;
        return ctx.allowedCidrs.some((rawCidr) => {
          const parsedAllowed = parseCidr(rawCidr);
          return parsedAllowed.ok && isIpInCidr(parsed, parsedAllowed.cidr);
        });
      });
      if (ips.length === 0) {
        throw new Error(`No scannable private in-scope hosts found for discovery CIDR "${subnet}".`);
      }

      const timeoutSec = Math.max(1, Math.min(5, Math.ceil(p.probeTimeoutMs / 1000)));
      // Pass IPs strictly via positional argv arguments ("$@"), never interpolated into script text.
      const script =
        'if ! command -v ping >/dev/null 2>&1; then printf "PROBE_TOOL_MISSING|ping\\n"; exit 0; fi; ' +
        'for ip in "$@"; do ping -c 1 -W ' +
        String(timeoutSec) +
        ' "$ip" >/dev/null 2>&1; rc=$?; ' +
        'if [ "$rc" -eq 0 ]; then printf "HOST|%s|up||icmp\\n" "$ip"; ' +
        'elif [ "$rc" -eq 1 ]; then printf "HOST|%s|no-response||icmp\\n" "$ip"; ' +
        'elif [ "$rc" -eq 124 ] || [ "$rc" -eq 142 ]; then printf "HOST|%s|timeout||icmp\\n" "$ip"; ' +
        'else printf "HOST|%s|error||icmp-exit-%s\\n" "$ip" "$rc"; fi; done';
      return {
        argv: ['sh', '-c', script, 'kyji-discovery', ...ips],
        timeoutMs: Math.min(20_000, ips.length * timeoutSec * 1200 + 3000),
        maxOutputBytes: 32_768,
        parse: (result) => parseNetworkDiscoveryOutput(result.stdout, subnet),
      };
    }

    case 'service-enumeration': {
      const p = ctx.params as unknown as ServiceEnumerationParams;
      const ports = [...new Set(p.ports)].slice(0, 16);
      for (const port of ports) {
        if (ctx.allowedPorts.length > 0 && !ctx.allowedPorts.includes(port)) {
          throw new Error(`Port ${port} is not in the lab scope allowlist.`);
        }
      }
      const timeoutSec = Math.max(1, Math.min(5, Math.ceil(p.connectTimeoutMs / 1000)));
      // Pass targetIp as $1 and ports as remaining argv args — zero string interpolation.
      const script =
        'target="$1"; shift; for port in "$@"; do ' +
        'if command -v nc >/dev/null 2>&1; then ' +
        'if nc -z -w ' +
        String(timeoutSec) +
        ' "$target" "$port" >/dev/null 2>&1; then ' +
        (p.grabBanner
          ? 'banner=$(printf "\\r\\n" | nc -w ' +
            String(timeoutSec) +
            ' "$target" "$port" 2>/dev/null | head -c 160 | tr "\\r\\n|" "   "); ' +
            'printf "SVC|%s|open||%s\\n" "$port" "$banner"; '
          : 'printf "SVC|%s|open||\\n" "$port"; ') +
        'else printf "SVC|%s|closed||\\n" "$port"; fi; ' +
        'else printf "SVC|%s|unknown|nc-missing|\\n" "$port"; fi; done';
      return {
        argv: ['sh', '-c', script, 'kyji-enum', ctx.targetIp, ...ports.map(String)],
        timeoutMs: Math.min(20_000, ports.length * timeoutSec * 1500 + 3000),
        maxOutputBytes: 32_768,
        parse: (result) => parseServiceEnumerationOutput(result.stdout, ctx.targetIp, ports),
      };
    }

    case 'http-inspection': {
      const p = ctx.params as unknown as HttpInspectionParams;
      if (ctx.allowedPorts.length > 0 && !ctx.allowedPorts.includes(p.port)) {
        throw new Error(`Port ${p.port} is not in the lab scope allowlist.`);
      }
      assertSafeArgToken(p.path, 'path');
      const url = `${p.scheme}://${ctx.targetIp}:${p.port}${p.path}`;
      const args: string[] = [
        'curl',
        '-sS',
        ...(p.scheme === 'https' ? ['-v'] : []),
        '-D',
        '-',
        '--max-time',
        '10',
        '--max-filesize',
        String(p.maxResponseBytes),
      ];
      if (p.method === 'HEAD') {
        args.push('-I');
      }
      // Deliberately never pass -L so out-of-scope redirects cannot be followed blindly.
      args.push('--', url);

      return {
        argv: args,
        timeoutMs: 15_000,
        maxOutputBytes: Math.min(32_768, p.maxResponseBytes + 4096),
        parse: (result) =>
          parseHttpResponseBlock(result.stdout, {
            url,
            method: p.method,
            scheme: p.scheme,
            stderr: result.stderr,
            allowedCidrs: ctx.allowedCidrs,
            allowedHostnames: ctx.allowedHostnames,
            allowedPorts: ctx.allowedPorts,
          }),
      };
    }

    case 'dns-inspection': {
      const p = ctx.params as unknown as DnsInspectionParams;
      if (ctx.allowedPorts.length > 0 && !ctx.allowedPorts.includes(p.resolverPort)) {
        throw new Error(`Resolver port ${p.resolverPort} is not in the lab scope allowlist.`);
      }
      assertSafeArgToken(p.queryName, 'queryName');
      const resolver = `${ctx.targetIp}:${p.resolverPort}`;
      const script =
        'host="$1"; rtype="$2"; srv="$3"; ' +
        'if command -v dig >/dev/null 2>&1; then dig +time=3 +tries=1 +noall +answer @"$srv" -p ' +
        String(p.resolverPort) +
        ' "$host" "$rtype" 2>&1; ' +
        'elif command -v nslookup >/dev/null 2>&1; then nslookup -type="$rtype" "$host" "$srv" 2>&1; ' +
        'else echo "NO_SERVERS_TOOL_MISSING"; exit 127; fi';
      return {
        argv: ['sh', '-c', script, 'kyji-dns', p.queryName, p.recordType, ctx.targetIp],
        timeoutMs: 12_000,
        maxOutputBytes: 16_384,
        parse: (result) =>
          parseDnsInspectionOutput(result.stdout || result.stderr, {
            resolver,
            queryName: p.queryName,
            recordType: p.recordType,
          }),
      };
    }

    case 'web-security-check': {
      const p = ctx.params as unknown as WebSecurityCheckParams;
      if (ctx.allowedPorts.length > 0 && !ctx.allowedPorts.includes(p.port)) {
        throw new Error(`Port ${p.port} is not in the lab scope allowlist.`);
      }
      assertSafeArgToken(p.path, 'path');
      const url = `${p.scheme}://${ctx.targetIp}:${p.port}${p.path}`;
      const args = [
        'curl',
        '-sS',
        ...(p.scheme === 'https' && p.checkTlsMetadata ? ['-v'] : []),
        '-I',
        '-D',
        '-',
        '--max-time',
        '10',
        '--max-filesize',
        '16384',
        '--',
        url,
      ];
      return {
        argv: args,
        timeoutMs: 18_000,
        maxOutputBytes: 32_768,
        parse: (result) =>
          evaluateWebSecurityChecks(result.stdout, {
            url,
            scheme: p.scheme,
            checkHeaders: p.checkHeaders,
            checkCookies: p.checkCookies,
            checkTlsMetadata: p.checkTlsMetadata,
            stderr: result.stderr,
            allowedCidrs: ctx.allowedCidrs,
            allowedHostnames: ctx.allowedHostnames,
            allowedPorts: ctx.allowedPorts,
          }),
      };
    }
  }
}
