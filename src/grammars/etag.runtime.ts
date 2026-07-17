/**
 * Runtime mirror of the type-level validator in ./etag.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `ETagIssue<S>` exactly (RFC 9110 §8.8.3).
 * Dependency-free, ES2022.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import type { ValidationResult } from './set-cookie.runtime.js';

const ok: ValidationResult = { valid: true };
const fail = (issue: string): ValidationResult => ({ valid: false, issue });

/**
 * Needle order matches the type-level `FirstBadEtagChar` union: DQUOTE, space,
 * comma. The first needle that occurs anywhere (not the leftmost character) is
 * reported. Mirrors internal.ts `ContainedChars` semantics.
 */
const FORBIDDEN_ETAG_CHARS = ['"', ' ', ','];

/** Mirrors `CheckOpaqueInner<Inner>`: null when clean, else the message. */
function checkOpaqueInner(inner: string): string | null {
  for (const needle of FORBIDDEN_ETAG_CHARS) {
    if (inner.includes(needle)) {
      return `invalid character "${needle}" in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)`;
    }
  }
  return null;
}

/** Mirrors `CheckOpaque<V>`: null when a valid opaque-tag, else the message. */
function checkOpaque(v: string): string | null {
  const startsWithQuote = v.startsWith('"');
  const endsWithQuote = v.endsWith('"');
  // A full opaque-tag: DQUOTE *etagc DQUOTE, length >= 2 (`""` is legal).
  if (startsWithQuote && endsWithQuote && v.length >= 2) {
    return checkOpaqueInner(v.slice(1, -1));
  }
  if (startsWithQuote) {
    return `ETag "${v}" is missing its closing DQUOTE`;
  }
  if (endsWithQuote) {
    return `ETag "${v}" is missing its opening DQUOTE`;
  }
  return `ETag values must be quoted — write "${v}" (RFC 9110 entity-tag)`;
}

/**
 * Runtime equivalent of `ETagIssue<S>` — validates an ETag header value and
 * returns the first problem found (or `{ valid: true }`).
 */
export function validateETag(value: string): ValidationResult {
  if (hasCtl(value)) return fail(CTL_MESSAGE);
  if (value === '') return fail('ETag must not be empty');

  if (value.startsWith('w/')) {
    const rest = value.slice('w/'.length);
    return fail(
      `the weak indicator must be uppercase "W/" — write "W/${rest}", not "w/${rest}"`,
    );
  }

  const opaque = value.startsWith('W/') ? value.slice('W/'.length) : value;
  const issue = checkOpaque(opaque);
  if (issue !== null) return fail(issue);

  return ok;
}
