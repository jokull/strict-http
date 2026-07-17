/**
 * Runtime mirror of the type-level validator in ./etag.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `ETagIssue<S>` exactly (RFC 9110 §8.8.3).
 * Dependency-free, ES2022.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import { fail, ok, type ValidationResult } from '../result.js';

/** A carried defect: stable code plus the parity-locked message. */
type Issue = { code: string; msg: string };

/**
 * Needle order matches the type-level `FirstBadEtagChar` union: DQUOTE, space,
 * comma. The first needle that occurs anywhere (not the leftmost character) is
 * reported. Mirrors internal.ts `ContainedChars` semantics.
 */
const FORBIDDEN_ETAG_CHARS = ['"', ' ', ','];

/** Mirrors `CheckOpaqueInner<Inner>`: null when clean, else the issue. */
function checkOpaqueInner(inner: string): Issue | null {
  for (const needle of FORBIDDEN_ETAG_CHARS) {
    if (inner.includes(needle)) {
      return {
        code: 'invalid-etag-character',
        msg: `invalid character "${needle}" in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)`,
      };
    }
  }
  return null;
}

/** Mirrors `CheckOpaque<V>`: null when a valid opaque-tag, else the issue. */
function checkOpaque(v: string): Issue | null {
  const startsWithQuote = v.startsWith('"');
  const endsWithQuote = v.endsWith('"');
  // A full opaque-tag: DQUOTE *etagc DQUOTE, length >= 2 (`""` is legal).
  if (startsWithQuote && endsWithQuote && v.length >= 2) {
    return checkOpaqueInner(v.slice(1, -1));
  }
  if (startsWithQuote) {
    return { code: 'missing-closing-quote', msg: `ETag "${v}" is missing its closing DQUOTE` };
  }
  if (endsWithQuote) {
    return { code: 'missing-opening-quote', msg: `ETag "${v}" is missing its opening DQUOTE` };
  }
  return {
    code: 'unquoted-etag',
    msg: `ETag values must be quoted — write "${v}" (RFC 9110 entity-tag)`,
  };
}

/**
 * Runtime equivalent of `ETagIssue<S>` — validates an ETag header value and
 * returns the first problem found (or `{ ok: true }`).
 */
export function validateETag(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'ETag must not be empty');

  if (value.startsWith('w/')) {
    const rest = value.slice('w/'.length);
    return fail(
      'weak-prefix-casing',
      `the weak indicator must be uppercase "W/" — write "W/${rest}", not "w/${rest}"`,
    );
  }

  const opaque = value.startsWith('W/') ? value.slice('W/'.length) : value;
  const issue = checkOpaque(opaque);
  if (issue !== null) return fail(issue.code, issue.msg);

  return ok;
}
