import { auditHeaderValue } from './audit.js';
import {
  type HeaderNameIssue,
  type HeaderValueIssue,
  validateHeaderName,
  validateHeaderValue,
} from './registry.js';

export type AuditMode = 'off' | 'warn' | 'error';

export interface StrictOptions {
  /**
   * Run the audit tier (runtime-only depth: byte budgets, date semantics,
   * nonce entropy) on top of grammar enforcement. 'warn' logs findings via
   * console.warn; 'error' additionally throws on error-severity findings.
   * Default 'off'.
   */
  audit?: AuditMode;
}

/** @internal shared by strictHeaders and strictResponse */
export function runAudit(mode: AuditMode | undefined, headers: Record<string, string>): void {
  if (mode === undefined || mode === 'off') return;
  for (const [name, value] of Object.entries(headers)) {
    for (const finding of auditHeaderValue(name, value)) {
      if (finding.engine === 'grammar') continue; // already enforced with a throw
      if (mode === 'error' && finding.severity === 'error') {
        throw new TypeError(`${name}: ${finding.message}`);
      }
      console.warn(`[strict-http] ${name}: ${finding.message}`);
    }
  }
}

/**
 * Maps a header record to itself, replacing any invalid name or value with
 * its error message — so the compiler error lands on the exact property:
 *
 *   strictHeaders({ 'Cache-Control': 'no-store, max-age=60' })
 *   // Type '"no-store, max-age=60"' is not assignable to
 *   // type '"✗ "no-store" contradicts "max-age" — …"'
 */
export type StrictHeadersCheck<H extends Record<string, string>> = {
  [K in keyof H & string]: [HeaderNameIssue<K>] extends [never]
    ? [HeaderValueIssue<K, H[K]>] extends [never]
      ? H[K]
      : `✗ ${HeaderValueIssue<K, H[K]>}`
    : `✗ ${HeaderNameIssue<K>}`;
};

/**
 * Identity function for a header record. Literal values are validated at
 * compile time against each header's registered grammar; every value —
 * literal or dynamic — is validated at runtime with the same rules and
 * messages (throws TypeError on the first invalid entry).
 *
 * The return value is the same plain object, assignable anywhere a
 * HeadersInit record is accepted.
 */
export function strictHeaders<const H extends Record<string, string>>(
  headers: H & StrictHeadersCheck<H>,
  options?: StrictOptions,
): H {
  for (const [name, value] of Object.entries(headers as Record<string, string>)) {
    const nameResult = validateHeaderName(name);
    if (!nameResult.ok) throw new TypeError(nameResult.error.message);
    const valueResult = validateHeaderValue(name, value);
    if (!valueResult.ok) throw new TypeError(`${name}: ${valueResult.error.message}`);
  }
  runAudit(options?.audit, headers as Record<string, string>);
  return headers;
}
