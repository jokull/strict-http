import type { ContainedChars, CtlChar, CtlMessage, Digit, IsAllDigits } from '../internal.js';
import type { IsImfFixdate } from './set-cookie.js';

/**
 * Response `Retry-After` grammar (RFC 9110 §10.2.3).
 *
 * The value is EITHER a non-negative `delta-seconds` (all ASCII digits) OR an
 * IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT". The date shape is reused
 * from the Set-Cookie `Expires` validator via `IsImfFixdate`. First-error-wins,
 * with the same wide-string guard and CTL screen as the other grammars.
 */

/** True when S begins with an ASCII digit. */
type StartsWithDigit<S extends string> = S extends `${Digit}${string}` ? true : false;

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Retry-After header value. Wide strings pass (they can
 * only be checked at runtime).
 */
export type RetryAfterIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? RetryAfterGrammarIssue<S>
      : CtlMessage;

type RetryAfterGrammarIssue<S extends string> =
  S extends ''
    ? 'Retry-After must be delta-seconds or an IMF-fixdate'
    : IsAllDigits<S> extends true
      ? never
      : StartsWithDigit<S> extends true
        ? `Retry-After delta-seconds must be a non-negative integer — got "${S}"`
        : IsImfFixdate<S> extends true
          ? never
          : `Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "${S}"`;

export type IsValidRetryAfter<S extends string> =
  [RetryAfterIssue<S>] extends [never] ? true : false;
