/**
 * Granular validated identity functions. One contract across the library:
 * literal values are proven at compile time (the error appears in your
 * editor), and the same rules run once at runtime — so dynamic strings get
 * identical enforcement with identical messages (TypeError on the first
 * issue). For a literal the runtime pass is redundant by construction; it
 * costs microseconds on a short string and keeps the guarantee unconditional.
 *
 * Each function returns its argument typed as the literal, so it slots into
 * any API that accepts a string (`c.header(...)`, next.config `{key, value}`,
 * `new Headers({...})`).
 */
import type { CacheControlIssue } from './grammars/cache-control.js';
import type { ContentTypeIssue } from './grammars/content-type.js';
import { validateContentType } from './grammars/content-type.runtime.js';
import { validateCacheControl } from './grammars/cache-control.runtime.js';
import type { CspIssue } from './grammars/csp.js';
import { validateCsp } from './grammars/csp.runtime.js';
import type { ETagIssue } from './grammars/etag.js';
import { validateETag } from './grammars/etag.runtime.js';
import type { HstsIssue } from './grammars/hsts.js';
import { validateHsts } from './grammars/hsts.runtime.js';
import type { LinkIssue } from './grammars/link.js';
import { validateLink } from './grammars/link.runtime.js';
import type { PermissionsPolicyIssue } from './grammars/permissions-policy.js';
import { validatePermissionsPolicy } from './grammars/permissions-policy.runtime.js';
import type { RetryAfterIssue } from './grammars/retry-after.js';
import { validateRetryAfter } from './grammars/retry-after.runtime.js';
import type { VaryIssue } from './grammars/vary.js';
import { validateVary } from './grammars/vary.runtime.js';
import type { SetCookieIssue } from './grammars/set-cookie.js';
import { validateSetCookie } from './grammars/set-cookie.runtime.js';
import type { ValidationResult } from './grammars/set-cookie.runtime.js';

type Checked<S extends string, Issue> = [Issue] extends [never] ? S : `✗ ${Issue & string}`;

function enforce(header: string, result: ValidationResult): void {
  if (!result.valid) throw new TypeError(`${header}: ${result.issue}`);
}

/** Validated identity for a Set-Cookie header value. */
export function strictSetCookie<const S extends string>(
  value: S & Checked<S, SetCookieIssue<S>>,
): S {
  enforce('Set-Cookie', validateSetCookie(value));
  return value;
}

/** Validated identity for a Cache-Control (or CDN-Cache-Control) value. */
export function strictCacheControl<const S extends string>(
  value: S & Checked<S, CacheControlIssue<S>>,
): S {
  enforce('Cache-Control', validateCacheControl(value));
  return value;
}

/** Validated identity for a Strict-Transport-Security value. */
export function strictHsts<const S extends string>(value: S & Checked<S, HstsIssue<S>>): S {
  enforce('Strict-Transport-Security', validateHsts(value));
  return value;
}

/** Validated identity for an ETag value. */
export function strictETag<const S extends string>(value: S & Checked<S, ETagIssue<S>>): S {
  enforce('ETag', validateETag(value));
  return value;
}

/** Validated identity for a Link header value. */
export function strictLink<const S extends string>(value: S & Checked<S, LinkIssue<S>>): S {
  enforce('Link', validateLink(value));
  return value;
}

/** Validated identity for a Content-Security-Policy value. */
export function strictCsp<const S extends string>(value: S & Checked<S, CspIssue<S>>): S {
  enforce('Content-Security-Policy', validateCsp(value));
  return value;
}

/** Validated identity for a Content-Type value. */
export function strictContentType<const S extends string>(
  value: S & Checked<S, ContentTypeIssue<S>>,
): S {
  enforce('Content-Type', validateContentType(value));
  return value;
}

/** Validated identity for a Retry-After value (delta-seconds or IMF-fixdate). */
export function strictRetryAfter<const S extends string>(
  value: S & Checked<S, RetryAfterIssue<S>>,
): S {
  enforce('Retry-After', validateRetryAfter(value));
  return value;
}

/** Validated identity for a Vary value. */
export function strictVary<const S extends string>(value: S & Checked<S, VaryIssue<S>>): S {
  enforce('Vary', validateVary(value));
  return value;
}

/** Validated identity for a Permissions-Policy value. */
export function strictPermissionsPolicy<const S extends string>(
  value: S & Checked<S, PermissionsPolicyIssue<S>>,
): S {
  enforce('Permissions-Policy', validatePermissionsPolicy(value));
  return value;
}
