/**
 * The audit tier: runtime-only depth on top of the parity-locked grammars.
 *
 * `audit*` functions return ALL findings (not first-wins). Each finding is
 * tagged with its engine: 'grammar' findings exist in both engines (the same
 * message the compiler shows on a literal); 'runtime' findings are checks
 * only runtime can perform — byte budgets, real date semantics, nonce
 * entropy, Content-Length vs. the actual body.
 */
import { parseSetCookie } from './cookies.js';
import { validateCacheControl } from './grammars/cache-control.runtime.js';
import { validateCsp } from './grammars/csp.runtime.js';
import { validateLink } from './grammars/link.runtime.js';
import { validateSetCookie } from './grammars/set-cookie.runtime.js';
import { validateHeaderName, validateHeaderValue } from './registry.js';
import type { ValidationResult } from './result.js';

export interface AuditFinding {
  severity: 'error' | 'warn';
  /**
   * Stable kebab-case rule id. For engine='grammar' findings this is the
   * grammar's error code (e.g. 'samesite-none-requires-secure'); for
   * engine='runtime' findings it names the audit rule ('size-limit',
   * 'nonce-entropy', …).
   */
  rule: string;
  message: string;
  /** 'grammar' findings exist in both engines; 'runtime' findings are audit-only. */
  engine: 'grammar' | 'runtime';
}

const err = (rule: string, message: string, engine: AuditFinding['engine']): AuditFinding => ({
  severity: 'error',
  rule,
  message,
  engine,
});
const warn = (rule: string, message: string): AuditFinding => ({
  severity: 'warn',
  rule,
  message,
  engine: 'runtime',
});

function grammarFinding(result: ValidationResult): AuditFinding[] {
  return result.ok ? [] : [err(result.error.code, result.error.message, 'grammar')];
}

const encoder = new TextEncoder();
const octets = (s: string): number => encoder.encode(s).byteLength;

// ── Set-Cookie ──────────────────────────────────────────────────────────────

const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** 400 days in seconds — the RFC 6265bis / Chrome cookie-lifetime cap. */
const FOUR_HUNDRED_DAYS_S = 34560000;

function auditExpires(expires: string): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const m = expires.match(/^(\w{3}), (\d{2}) (\w{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/);
  if (!m) return findings; // structurally invalid — the grammar finding covers it
  const [, weekday, dd, mon, yyyy, hh, mm, ss] = m as unknown as [
    string, string, string, string, string, string, string, string,
  ];
  const monthIndex = MONTHS.indexOf(mon);
  const day = Number(dd);
  const date = new Date(Date.UTC(Number(yyyy), monthIndex, day, Number(hh), Number(mm), Number(ss)));

  if (Number(hh) > 23 || Number(mm) > 59 || Number(ss) > 59) {
    findings.push(
      err('expires-date', `Expires time "${hh}:${mm}:${ss}" is out of range`, 'runtime'),
    );
  } else if (date.getUTCDate() !== day || date.getUTCMonth() !== monthIndex) {
    findings.push(
      err('expires-date', `Expires date "${dd} ${mon} ${yyyy}" does not exist`, 'runtime'),
    );
  } else if (WEEKDAYS[date.getUTCDay()] !== weekday) {
    findings.push(
      err(
        'expires-date',
        `Expires weekday is wrong — ${dd} ${mon} ${yyyy} is a ${WEEKDAYS[date.getUTCDay()]}, not ${weekday}`,
        'runtime',
      ),
    );
  }

  if (date.getTime() > Date.now() + FOUR_HUNDRED_DAYS_S * 1000) {
    findings.push(
      warn(
        'lifetime-cap',
        'Expires is more than 400 days out — browsers cap cookie lifetime at 400 days (RFC 6265bis)',
      ),
    );
  }
  return findings;
}

export function auditSetCookie(value: string): AuditFinding[] {
  const findings = grammarFinding(validateSetCookie(value));

  // Size check is safe regardless of grammar validity.
  const pair = value.split(';', 1)[0] ?? '';
  const size = octets(pair);
  if (size > 4096) {
    findings.push(
      err(
        'size-limit',
        `cookie name+value is ${size} bytes — browsers reject cookies over 4096 bytes (RFC 6265bis)`,
        'runtime',
      ),
    );
  }

  if (findings.some((f) => f.engine === 'grammar')) return findings;

  const parsed = parseSetCookie(value);
  if (parsed.expires !== undefined) findings.push(...auditExpires(parsed.expires));
  if (parsed.maxAge !== undefined && parsed.maxAge > FOUR_HUNDRED_DAYS_S) {
    findings.push(
      warn(
        'lifetime-cap',
        `Max-Age ${parsed.maxAge} exceeds 34560000 (400 days) — browsers cap cookie lifetime at 400 days (RFC 6265bis)`,
      ),
    );
  }
  return findings;
}

// ── Cache-Control ───────────────────────────────────────────────────────────

const INT32_MAX = 2147483647;

export function auditCacheControl(value: string): AuditFinding[] {
  const findings = grammarFinding(validateCacheControl(value));
  if (findings.length > 0) return findings;
  for (const directive of value.split(', ')) {
    const m = directive.match(/^(max-age|s-maxage|stale-while-revalidate|stale-if-error)=(\d+)$/);
    if (m && Number(m[2]) > INT32_MAX) {
      findings.push(
        warn(
          'delta-seconds-overflow',
          `${m[1]}=${m[2]} exceeds 2^31-1 — some caches clamp or overflow 32-bit delta-seconds`,
        ),
      );
    }
  }
  return findings;
}

// ── Content-Security-Policy ─────────────────────────────────────────────────

/** ~128 bits of base64 — the spec's recommended nonce entropy. */
const MIN_NONCE_B64_LENGTH = 22;

export function auditCsp(value: string): AuditFinding[] {
  const findings = grammarFinding(validateCsp(value));
  if (findings.length > 0) return findings;
  for (const directive of value.split('; ')) {
    const spaceAt = directive.indexOf(' ');
    if (spaceAt === -1) continue;
    const name = directive.slice(0, spaceAt);
    const sources = directive.slice(spaceAt + 1).split(' ');
    const seen = new Set<string>();
    for (const source of sources) {
      const nonce = source.match(/^'nonce-(.+)'$/);
      if (nonce && (nonce[1] as string).length < MIN_NONCE_B64_LENGTH) {
        findings.push(
          warn(
            'nonce-entropy',
            `nonce in "${name}" is ${(nonce[1] as string).length} base64 chars — use at least 128 bits (${MIN_NONCE_B64_LENGTH}+ chars)`,
          ),
        );
      }
      if (seen.has(source)) {
        findings.push(warn('duplicate-source', `duplicate source "${source}" in "${name}"`));
      }
      seen.add(source);
    }
  }
  return findings;
}

// ── Link ────────────────────────────────────────────────────────────────────

export function auditLink(value: string): AuditFinding[] {
  const findings = grammarFinding(validateLink(value));
  if (findings.length > 0) return findings;
  for (const linkValue of value.split(', ')) {
    const target = linkValue.match(/^<([^>]*)>/)?.[1];
    if (target !== undefined && target.includes('://')) {
      try {
        new URL(target);
      } catch {
        findings.push(err('link-url', `link target "${target}" is not a parseable URL`, 'runtime'));
      }
    }
  }
  return findings;
}

// ── dispatch ────────────────────────────────────────────────────────────────

const auditors: Record<string, (value: string) => AuditFinding[]> = {
  'set-cookie': auditSetCookie,
  'cache-control': auditCacheControl,
  'cdn-cache-control': auditCacheControl,
  'content-security-policy': auditCsp,
  'content-security-policy-report-only': auditCsp,
  link: auditLink,
};

/**
 * Audit one header value: the deep auditor for its grammar when one exists,
 * otherwise the plain grammar check via the registry.
 */
export function auditHeaderValue(name: string, value: string): AuditFinding[] {
  const auditor = auditors[name.toLowerCase()];
  if (auditor) return auditor(value);
  return grammarFinding(validateHeaderValue(name, value));
}

// ── response-level ──────────────────────────────────────────────────────────

/** Total-header budget many proxies and CDNs enforce (8–16 KB is common). */
const HEADER_BUDGET_BYTES = 16384;

export interface AuditResponseInput {
  status?: number;
  headers?: Record<string, string>;
  /** Provide the body to enable the Content-Length cross-check. */
  body?: string | Uint8Array | null;
}

export function auditResponse(input: AuditResponseInput): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const headers = input.headers ?? {};

  let totalBytes = 0;
  for (const [name, value] of Object.entries(headers)) {
    const nameResult = validateHeaderName(name);
    if (!nameResult.ok) {
      findings.push(err(nameResult.error.code, `${name}: ${nameResult.error.message}`, 'grammar'));
    }
    for (const finding of auditHeaderValue(name, value)) {
      findings.push({ ...finding, message: `${name}: ${finding.message}` });
    }
    totalBytes += octets(name) + octets(value) + 4; // ": " + CRLF framing
  }

  if (totalBytes > HEADER_BUDGET_BYTES) {
    findings.push(
      warn(
        'header-budget',
        `response headers total ${totalBytes} bytes — many proxies cap headers at 8-16 KB`,
      ),
    );
  }

  const declared = Object.entries(headers).find(
    ([name]) => name.toLowerCase() === 'content-length',
  )?.[1];
  if (declared !== undefined && input.body !== undefined && input.body !== null) {
    const actual = typeof input.body === 'string' ? octets(input.body) : input.body.byteLength;
    if (Number(declared) !== actual) {
      findings.push(
        err(
          'content-length-mismatch',
          `Content-Length is ${declared} but the body is ${actual} bytes`,
          'runtime',
        ),
      );
    }
  }

  return findings;
}
