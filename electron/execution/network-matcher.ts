/**
 * Strict IPv4 / IPv6 / CIDR / hostname validation and matching using BigInt bitmath.
 *
 * Security invariants:
 * - No fragile string-prefix CIDR matching.
 * - Rejects malformed octets (including leading zeros), invalid IPv6 groups,
 *   /0 and wildcard network ranges.
 * - Normalizes IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to IPv4 so public
 *   addresses cannot bypass private-range enforcement.
 * - Rejects wildcard hostnames (*, *.domain).
 */

export interface ParsedIp {
  readonly family: 4 | 6;
  readonly value: bigint;
  readonly bits: 32 | 128;
  readonly normalized: string;
}

export interface ParsedCidr {
  readonly family: 4 | 6;
  readonly network: bigint;
  readonly prefix: number;
  readonly bits: 32 | 128;
  readonly raw: string;
}

export const MIN_SAFE_IPV4_PREFIX = 8;
export const MIN_SAFE_IPV6_PREFIX = 32;

export function parseIpv4(input: string): ParsedIp | null {
  const trimmed = input.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return null;

  let value = 0n;
  const octets: number[] = [];

  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return null;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return null;
    }
    octets.push(num);
    value = (value << 8n) | BigInt(num);
  }

  return {
    family: 4,
    value,
    bits: 32,
    normalized: octets.join('.'),
  };
}

export function parseIpv6(input: string): ParsedIp | null {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed || trimmed.includes('%') || trimmed.includes('/')) {
    return null;
  }

  // Handle trailing dotted IPv4 in IPv4-mapped IPv6 (e.g., ::ffff:192.0.2.1).
  let working = trimmed;
  if (working.includes('.')) {
    const lastColon = working.lastIndexOf(':');
    if (lastColon === -1) return null;
    const ipv4Tail = parseIpv4(working.slice(lastColon + 1));
    if (!ipv4Tail) return null;
    const high = ((ipv4Tail.value >> 16n) & 0xffffn).toString(16);
    const low = (ipv4Tail.value & 0xffffn).toString(16);
    working = `${working.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return null;

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    groups = working.split(':');
    if (groups.length !== 8) return null;
  }

  if (groups.length !== 8) return null;

  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) {
      return null;
    }
    value = (value << 16n) | BigInt(parseInt(group, 16));
  }

  // Normalize IPv4-mapped IPv6 (::ffff:0:0/96) to IPv4 so public IP checks always apply.
  if (value >> 32n === 0xffffn) {
    const ipv4Value = value & 0xffffffffn;
    const a = Number((ipv4Value >> 24n) & 0xffn);
    const b = Number((ipv4Value >> 16n) & 0xffn);
    const c = Number((ipv4Value >> 8n) & 0xffn);
    const d = Number(ipv4Value & 0xffn);
    return {
      family: 4,
      value: ipv4Value,
      bits: 32,
      normalized: `${a}.${b}.${c}.${d}`,
    };
  }

  const canonicalIpv6 =
    value === 0n
      ? '::'
      : value === 1n
        ? '::1'
        : groups.map((group) => group.replace(/^0+(?=.)/, '')).join(':');

  return {
    family: 6,
    value,
    bits: 128,
    normalized: canonicalIpv6,
  };
}

export function parseIpAddress(input: string): ParsedIp | null {
  return parseIpv4(input) ?? parseIpv6(input);
}

function prefixMask(bits: 32 | 128, prefix: number): bigint {
  if (prefix === 0) return 0n;
  const allOnes = (1n << BigInt(bits)) - 1n;
  return (allOnes << BigInt(bits - prefix)) & allOnes;
}

export function parseCidr(
  input: string,
): { ok: true; cidr: ParsedCidr } | { ok: false; reason: 'wildcard' | 'invalid' } {
  const trimmed = input.trim();
  if (!trimmed || trimmed.includes('*')) {
    return { ok: false, reason: 'wildcard' };
  }

  const parts = trimmed.split('/');
  if (parts.length !== 2) {
    return { ok: false, reason: 'invalid' };
  }

  const ipPart = parts[0];
  const prefixPart = parts[1];
  if (!ipPart || !prefixPart || !/^(0|[1-9][0-9]{0,2})$/.test(prefixPart)) {
    return { ok: false, reason: 'invalid' };
  }

  const ip = parseIpAddress(ipPart);
  if (!ip) {
    return { ok: false, reason: 'invalid' };
  }

  const prefix = Number(prefixPart);
  if (prefix < 0 || prefix > ip.bits) {
    return { ok: false, reason: 'invalid' };
  }

  // Reject overly broad wildcard CIDRs (e.g., 0.0.0.0/0, 10.0.0.0/4, ::/0).
  if (ip.family === 4 && prefix < MIN_SAFE_IPV4_PREFIX) {
    return { ok: false, reason: 'wildcard' };
  }
  if (ip.family === 6 && prefix < MIN_SAFE_IPV6_PREFIX) {
    return { ok: false, reason: 'wildcard' };
  }

  const mask = prefixMask(ip.bits, prefix);
  return {
    ok: true,
    cidr: {
      family: ip.family,
      network: ip.value & mask,
      prefix,
      bits: ip.bits,
      raw: trimmed,
    },
  };
}

export function isIpInCidr(ip: ParsedIp, cidr: ParsedCidr): boolean {
  if (ip.family !== cidr.family) {
    return false;
  }
  const mask = prefixMask(cidr.bits, cidr.prefix);
  return (ip.value & mask) === cidr.network;
}

const NON_PUBLIC_CIDRS: readonly ParsedCidr[] = [
  '10.0.0.0/8',
  '127.0.0.0/8',
  '100.64.0.0/10',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.2.0/24', // TEST-NET-1 (RFC 5737)
  '192.168.0.0/16',
  '198.18.0.0/15', // Benchmarking (RFC 2544)
  '198.51.100.0/24', // TEST-NET-2 (RFC 5737)
  '203.0.113.0/24', // TEST-NET-3 (RFC 5737)
  '::1/128', // IPv6 loopback
  'fc00::/7', // IPv6 ULA
  'fe80::/10', // IPv6 link-local
  '2001:db8::/32', // IPv6 documentation range
].map((raw) => {
  const parts = raw.split('/');
  const ip = parseIpAddress(parts[0]!)!;
  const prefix = Number(parts[1]!);
  const mask = prefixMask(ip.bits, prefix);
  return {
    family: ip.family,
    network: ip.value & mask,
    prefix,
    bits: ip.bits,
    raw,
  };
});

export function isNonPublicIp(ip: ParsedIp): boolean {
  return NON_PUBLIC_CIDRS.some((cidr) => isIpInCidr(ip, cidr));
}

export function isCidrSubsetOf(childCidrRaw: string, parentCidrRaw: string): boolean {
  const childParsed = parseCidr(childCidrRaw);
  const parentParsed = parseCidr(parentCidrRaw);
  if (!childParsed.ok || !parentParsed.ok) {
    return false;
  }
  const child = childParsed.cidr;
  const parent = parentParsed.cidr;
  if (child.family !== parent.family) {
    return false;
  }
  if (child.prefix < parent.prefix) {
    return false;
  }
  const parentMask = prefixMask(parent.bits, parent.prefix);
  return (child.network & parentMask) === parent.network;
}

export function isNonPublicCidr(cidrRaw: string): boolean {
  const parsed = parseCidr(cidrRaw);
  if (!parsed.ok) {
    return false;
  }
  return NON_PUBLIC_CIDRS.some((nonPublic) => isCidrSubsetOf(cidrRaw, nonPublic.raw));
}

export function isWildcardHostname(hostname: string): boolean {
  const trimmed = hostname.trim();
  return trimmed.includes('*') || trimmed.includes('?') || trimmed.length === 0;
}

function looksLikeAmbiguousNumericHost(hostname: string): boolean {
  // Single-label decimal/octal/hex integer representations (e.g. "134744072", "0x08080808").
  if (/^[0-9]+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname)) {
    return true;
  }
  // Dotted numeric-only or hex/octal IPv4-like forms (e.g. "010.0.0.1", "10.0.0.01", "0x7f.0.0.1", "127.1").
  const labels = hostname.split('.');
  if (labels.length >= 2 && labels.length <= 4) {
    const allNumericOrHex = labels.every(
      (label) => /^(?:0x[0-9a-f]+|[0-9]+)$/i.test(label),
    );
    if (allNumericOrHex) {
      return true;
    }
  }
  return false;
}

export function validateExplicitHostname(hostname: string): boolean {
  const trimmed = hostname.trim().toLowerCase();
  if (isWildcardHostname(trimmed) || trimmed.length > 253) {
    return false;
  }
  if (looksLikeAmbiguousNumericHost(trimmed)) {
    return false;
  }
  const labels = trimmed.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false;
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) return false;
  }
  return true;
}

const LAB_LOCAL_SUFFIXES = ['.lab', '.local', '.internal', '.test', '.example', '.kyji'] as const;

export function isPrivateLabHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  if (!validateExplicitHostname(normalized)) return false;
  if (normalized === 'localhost') return true;
  if (!normalized.includes('.')) return true; // single-label container/service name
  return LAB_LOCAL_SUFFIXES.some((suffix) => normalized.endsWith(suffix));
}
