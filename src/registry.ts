/**
 * Grammar registry: maps a (case-insensitive) header name to the type-level
 * issue detector and runtime mirror for its value grammar. Headers without a
 * registered grammar pass through unchecked.
 */
import type { FirstDisallowedChar, TokenChar } from './internal.js';
import type { CacheControlIssue } from './grammars/cache-control.js';
import { validateCacheControl } from './grammars/cache-control.runtime.js';
import type { CookieHeaderIssue } from './grammars/cookie-header.js';
import type { CspIssue } from './grammars/csp.js';
import { validateCsp } from './grammars/csp.runtime.js';
import type { ETagIssue } from './grammars/etag.js';
import { validateETag } from './grammars/etag.runtime.js';
import type { HstsIssue } from './grammars/hsts.js';
import { validateHsts } from './grammars/hsts.runtime.js';
import type { LinkIssue } from './grammars/link.js';
import { validateLink } from './grammars/link.runtime.js';
import type { SetCookieIssue } from './grammars/set-cookie.js';
import { validateCookieHeader, validateSetCookie } from './grammars/set-cookie.runtime.js';
import type { ValidationResult } from './grammars/set-cookie.runtime.js';

/**
 * The first problem in header Name's Value, or never when the value is valid
 * or the header has no registered grammar. Wide string values pass (they are
 * checked by the runtime mirror instead).
 */
export type HeaderValueIssue<Name extends string, Value extends string> =
  string extends Value
    ? never
    : Lowercase<Name> extends 'cookie'
      ? CookieHeaderIssue<Value>
      : Lowercase<Name> extends 'set-cookie'
        ? SetCookieIssue<Value>
      : Lowercase<Name> extends 'cache-control' | 'cdn-cache-control'
        ? CacheControlIssue<Value>
        : Lowercase<Name> extends 'strict-transport-security'
          ? HstsIssue<Value>
          : Lowercase<Name> extends 'etag'
            ? ETagIssue<Value>
            : Lowercase<Name> extends 'link'
              ? LinkIssue<Value>
              : Lowercase<Name> extends
                    | 'content-security-policy'
                    | 'content-security-policy-report-only'
                ? CspIssue<Value>
                : never;

/** Header field names are RFC 9110 tokens. */
export type HeaderNameIssue<Name extends string> =
  string extends Name
    ? never
    : Name extends ''
      ? 'header name must not be empty'
      : [FirstDisallowedChar<Name, TokenChar>] extends [never]
        ? never
        : `invalid character "${FirstDisallowedChar<Name, TokenChar>}" in header name "${Name}"`;

const grammars: Record<string, (value: string) => ValidationResult> = {
  cookie: validateCookieHeader,
  'set-cookie': validateSetCookie,
  'cache-control': validateCacheControl,
  'cdn-cache-control': validateCacheControl,
  'strict-transport-security': validateHsts,
  etag: validateETag,
  link: validateLink,
  'content-security-policy': validateCsp,
  'content-security-policy-report-only': validateCsp,
};

/**
 * Runtime mirror of HeaderValueIssue: validates a header value against its
 * registered grammar. Headers without a grammar always pass.
 */
export function validateHeaderValue(name: string, value: string): ValidationResult {
  const grammar = grammars[name.toLowerCase()];
  return grammar ? grammar(value) : { valid: true };
}

const TOKEN = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;

/** Runtime mirror of HeaderNameIssue. */
export function validateHeaderName(name: string): ValidationResult {
  if (name === '') return { valid: false, issue: 'header name must not be empty' };
  for (const ch of name) {
    if (!TOKEN.test(ch)) {
      return { valid: false, issue: `invalid character "${ch}" in header name "${name}"` };
    }
  }
  return { valid: true };
}
