/**
 * Granular validated identity functions — the zero-cost tier. Each returns
 * its argument typed as the literal, so it slots into any API that accepts a
 * string (`c.header(...)`, next.config `{key, value}`, `new Headers({...})`).
 *
 * These are compile-time only: wide (dynamic) strings pass through
 * unchecked by design, keeping the functions pure identities with zero
 * runtime cost. To check dynamic values, use the `validate*` runtime
 * mirrors or the composite `strictHeaders` / `strictResponse` tier.
 */
import type { CacheControlIssue } from './grammars/cache-control.js';
import type { HstsIssue } from './grammars/hsts.js';
import type { SetCookieIssue } from './grammars/set-cookie.js';

type Checked<S extends string, Issue> = [Issue] extends [never] ? S : `✗ ${Issue & string}`;

/** Validated identity for a Set-Cookie header value. */
export function strictSetCookie<const S extends string>(
  value: S & Checked<S, SetCookieIssue<S>>,
): S {
  return value;
}

/** Validated identity for a Cache-Control (or CDN-Cache-Control) value. */
export function strictCacheControl<const S extends string>(
  value: S & Checked<S, CacheControlIssue<S>>,
): S {
  return value;
}

/** Validated identity for a Strict-Transport-Security value. */
export function strictHsts<const S extends string>(value: S & Checked<S, HstsIssue<S>>): S {
  return value;
}
