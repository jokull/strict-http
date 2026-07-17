import type { CspIssue } from './grammars/csp.js';
import { validateCsp } from './grammars/csp.runtime.js';

type JoinChunks<Chunks extends readonly string[], Hole extends string> = Chunks extends readonly [
  infer Head extends string,
  ...infer Tail extends readonly string[],
]
  ? Tail extends readonly []
    ? Head
    : `${Head}${Hole}${JoinChunks<Tail, Hole>}`
  : '';

/**
 * When the chunks are literal, validate the static skeleton with every hole
 * replaced by a benign token ("A1" is valid base64ish, host-char and
 * path-char material, so it stands in for any sane interpolation).
 *
 * TypeScript does not currently infer literal types for tagged-template
 * chunks (microsoft/TypeScript#33304), so today Chunks is `readonly string[]`
 * and this resolves to unknown — the runtime check below carries the
 * contract. If literal chunk inference ever ships, skeleton errors surface
 * at compile time with no API change.
 */
type CspChunksCheck<Chunks extends readonly string[]> = string extends Chunks[number]
  ? unknown
  : [CspIssue<JoinChunks<Chunks, 'A1'>>] extends [never]
    ? unknown
    : `✗ ${CspIssue<JoinChunks<Chunks, 'A1'>> & string}`;

/**
 * Tagged-template builder for Content-Security-Policy values with runtime
 * interpolation — the nonce case:
 *
 *   const policy = csp`default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`;
 *
 * The fully-joined policy is validated with the same grammar and messages as
 * `strictCsp`, and throws TypeError on the first issue. That includes hole
 * breakouts: a nonce containing a space, quote or other non-base64 character
 * fails the `'nonce-<base64>'` shape check.
 *
 * For fully-literal policies prefer `strictCsp('…')`, which reports problems
 * at compile time.
 */
export function csp<const Chunks extends readonly string[]>(
  strings: Chunks & TemplateStringsArray & CspChunksCheck<Chunks>,
  ...values: Array<string | number>
): string {
  let policy = strings[0] ?? '';
  for (let i = 0; i < values.length; i++) {
    policy += String(values[i]) + (strings[i + 1] ?? '');
  }
  const result = validateCsp(policy);
  if (!result.ok) throw new TypeError(`Content-Security-Policy: ${result.error.message}`);
  return policy;
}
