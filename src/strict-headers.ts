import {
  type HeaderNameIssue,
  type HeaderValueIssue,
  validateHeaderName,
  validateHeaderValue,
} from './registry.js';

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
): H {
  for (const [name, value] of Object.entries(headers as Record<string, string>)) {
    const nameResult = validateHeaderName(name);
    if (!nameResult.valid) throw new TypeError(nameResult.issue);
    const valueResult = validateHeaderValue(name, value);
    if (!valueResult.valid) throw new TypeError(`${name}: ${valueResult.issue}`);
  }
  return headers;
}
