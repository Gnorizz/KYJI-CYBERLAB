import { FORBIDDEN_CREDENTIAL_KEY_PATTERN } from '@shared/contracts/settings';

const REDACTED_VALUE = '[REDACTED]';

const SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /\b(AIza[0-9A-Za-z_-]{20,})\b/g,
  /\b(sk-[0-9A-Za-z_-]{16,})\b/g,
  /\b(gh[pousr]_[0-9A-Za-z]{20,})\b/g,
  /\b(github_pat_[0-9A-Za-z_]{20,})\b/g,
  /\b(glpat-[0-9A-Za-z_-]{20,})\b/g,
  /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
  /\b(hf_[0-9A-Za-z]{20,})\b/g,
  /\b(npm_[0-9A-Za-z]{20,})\b/g,
  /\b(ya29\.[0-9A-Za-z_-]{20,})\b/g,
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /\b(eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,})\b/g,
  /\b((?:Bearer|Basic)\s+[0-9A-Za-z._~+/=-]{8,})\b/gi,
  /\b([a-z][a-z0-9+.-]{0,16}:\/\/[^:\s/]{1,128}:)[^@\s/]{1,256}(@)/gi,
  /\b(x-goog-api-key\s*[:=]\s*["']?)[^\s"',;]{8,}/gi,
  /-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----/g,
  /\b([a-z0-9_.-]{0,32}(?:api[_-]?key|client[_-]?secret|access[_-]?key|secret[_-]?key|auth[_-]?token|password|passwd|secret|token)\s*[:=]\s*)(?:"[^"]{4,}"|'[^']{4,}'|[^\s"',;]{4,})/gi,
];

const MAX_DEPTH = 5;
const MAX_STRING_LENGTH = 2000;

export function redactSecretsText(input: string): string {
  let result = input;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    result = result.replace(pattern, (_match, prefix?: string, suffix?: string) => {
      if (prefix && suffix === '@') {
        return `${prefix}${REDACTED_VALUE}@`;
      }
      if (prefix && (prefix.includes(':') || prefix.includes('='))) {
        return `${prefix}${REDACTED_VALUE}`;
      }
      return REDACTED_VALUE;
    });
  }
  return result;
}

export function redactString(input: string): string {
  const redacted = redactSecretsText(input);
  return redacted.length > MAX_STRING_LENGTH
    ? `${redacted.slice(0, MAX_STRING_LENGTH)}...[truncated]`
    : redacted;
}

export function sanitizeContext(
  value: unknown,
  depth = 0,
  seen = new WeakSet<object>(),
): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactString(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (typeof value === 'bigint') return value.toString();

  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactString(value.message),
    };
  }

  if (depth >= MAX_DEPTH) {
    return '[MAX_DEPTH]';
  }

  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => sanitizeContext(item, depth + 1, seen));
  }

  if (typeof value === 'object') {
    if (seen.has(value)) {
      return '[CIRCULAR]';
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (FORBIDDEN_CREDENTIAL_KEY_PATTERN.test(key)) {
        out[key] = REDACTED_VALUE;
      } else {
        out[key] = sanitizeContext(entry, depth + 1, seen);
      }
    }
    return out;
  }

  return redactString(String(value));
}

export function sanitizeLogContext(context?: Record<string, unknown>): Record<string, unknown> | undefined {
  if (!context) return undefined;
  const sanitized = sanitizeContext(context);
  if (sanitized && typeof sanitized === 'object' && !Array.isArray(sanitized)) {
    return sanitized as Record<string, unknown>;
  }
  return undefined;
}
