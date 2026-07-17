/**
 * Type-level validator for the ETag header value grammar (RFC 9110 §8.8.3):
 *
 *   entity-tag = [ weak ] opaque-tag
 *   weak       = "W/"
 *   opaque-tag = DQUOTE *etagc DQUOTE
 *   etagc      = %x21 / %x23-7E        ; printable ASCII, DQUOTE excluded
 *
 * Same conventions as ./set-cookie.ts and ./hsts.ts: the first problem found
 * wins, messages interpolate the offending value in quotes, and wide `string`
 * passes straight through (it can only be checked at runtime). The headline
 * diagnostic is the classic unquoted ETag (`etag: abc123`), which gets a
 * didactic "write it quoted" message.
 */

import type { ContainedChars, CtlChar, CtlMessage } from '../internal.js';

/**
 * The characters an opaque-tag may NOT contain once the surrounding DQUOTEs are
 * stripped. DQUOTE would terminate the tag early; whitespace and comma are
 * excluded so a bare tag can never be confused with list syntax or folding.
 * Mirrors internal.ts `ContainedChars`, but reports the first needle in this
 * fixed order (DQUOTE, space, comma) that occurs anywhere — not the leftmost
 * character — and stays non-recursive so long opaque tags don't blow the stack.
 */
type FirstBadEtagChar<S extends string> =
  S extends `${string}"${string}` ? '"'
    : S extends `${string} ${string}` ? ' '
      : S extends `${string},${string}` ? ','
        : never;

/** Inner content (DQUOTEs already stripped): never when clean, else a message. */
type CheckOpaqueInner<Inner extends string> =
  FirstBadEtagChar<Inner> extends infer Bad
    ? [Bad] extends [never]
      ? never
      : `invalid character "${Bad & string}" in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)`
    : never;

/**
 * The opaque-tag portion (weak prefix, if any, already removed). Must start and
 * end with DQUOTE; `""` is a legal empty opaque-tag.
 */
type CheckOpaque<V extends string> =
  V extends `"${infer Inner}"`
    ? CheckOpaqueInner<Inner>
    : V extends `"${string}`
      ? `ETag "${V}" is missing its closing DQUOTE`
      : V extends `${string}"`
        ? `ETag "${V}" is missing its opening DQUOTE`
        : `ETag values must be quoted — write "${V}" (RFC 9110 entity-tag)`;

/**
 * The first problem in S, as a human-readable string literal type — or never
 * when S is a valid ETag header value. Wide strings pass (runtime-checked).
 */
export type ETagIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? ETagGrammarIssue<S>
      : CtlMessage;

type ETagGrammarIssue<S extends string> =
  S extends ''
    ? 'ETag must not be empty'
    : S extends `w/${infer Rest}`
      ? `the weak indicator must be uppercase "W/" — write "W/${Rest}", not "w/${Rest}"`
      : S extends `W/${infer Rest}`
        ? CheckOpaque<Rest>
        : CheckOpaque<S>;

export type IsValidETag<S extends string> =
  [ETagIssue<S>] extends [never] ? true : false;
