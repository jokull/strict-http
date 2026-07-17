import type { ContainedChars, CtlChar, CtlMessage, IsAllDigits } from '../internal.js';

/**
 * Response `Cache-Control` grammar (also used verbatim for `CDN-Cache-Control`).
 *
 * Directives are separated by exactly ", " (comma + one space). Each directive
 * is either a boolean flag or a `key=value` pair whose value is a non-negative
 * integer number of seconds. Everything is checked first-error-wins, in the
 * same shape as the Set-Cookie validator: per-directive problems first, then
 * cross-directive contradictions.
 */

/** Boolean (valueless) directives, in canonical lowercase form. */
type FlagDirective =
  | 'public'
  | 'private'
  | 'no-cache'
  | 'no-store'
  | 'no-transform'
  | 'must-revalidate'
  | 'proxy-revalidate'
  | 'must-understand'
  | 'immutable';

/** Directives that take a delta-seconds value, in canonical lowercase form. */
type ValuedDirective = 'max-age' | 's-maxage' | 'stale-while-revalidate' | 'stale-if-error';

/** Every canonical directive name. */
type CanonicalDirective = FlagDirective | ValuedDirective;

/** Split on every "," — separator well-formedness is checked downstream. */
type SplitComma<S extends string> =
  S extends `${infer Head},${infer Tail}` ? [Head, ...SplitComma<Tail>] : [S];

/** Part before the first "=", or the whole string. */
type RawKeyOf<D extends string> = D extends `${infer K}=${string}` ? K : D;

/** Canonical (lowercase) name for D's key, or never when unrecognized. */
type CanonicalDirectiveName<D extends string> =
  Lowercase<RawKeyOf<D>> extends infer L extends string
    ? L extends CanonicalDirective
      ? L
      : never
    : never;

type UnknownDirective<D extends string> =
  CanonicalDirectiveName<D> extends infer K
    ? [K] extends [never]
      ? ['err', `unknown directive "${D}" — expected one of: public, private, no-cache, no-store, no-transform, must-revalidate, proxy-revalidate, must-understand, immutable, max-age, s-maxage, stale-while-revalidate, stale-if-error`]
      : K extends RawKeyOf<D>
        ? K extends FlagDirective
          ? ['err', `"${K & string}" is a flag directive and takes no value — write just "${K & string}"`]
          : ['err', `"${K & string}" requires a value — write "${K & string}=…"`]
        : ['err', `directive names use canonical (lowercase) casing — write "${K & string}", not "${RawKeyOf<D>}"`]
    : never;

/** A bare directive (no leading space, non-empty). */
type CheckDirective<D extends string> =
  D extends FlagDirective
    ? ['ok', D]
    : D extends `max-age=${infer N}`
      ? IsAllDigits<N> extends true
        ? ['ok', 'max-age']
        : ['err', `max-age must be a non-negative integer number of seconds — got "${N}"`]
      : D extends `s-maxage=${infer N}`
        ? IsAllDigits<N> extends true
          ? ['ok', 's-maxage']
          : ['err', `s-maxage must be a non-negative integer number of seconds — got "${N}"`]
        : D extends `stale-while-revalidate=${infer N}`
          ? IsAllDigits<N> extends true
            ? ['ok', 'stale-while-revalidate']
            : ['err', `stale-while-revalidate must be a non-negative integer number of seconds — got "${N}"`]
          : D extends `stale-if-error=${infer N}`
            ? IsAllDigits<N> extends true
              ? ['ok', 'stale-if-error']
              : ['err', `stale-if-error must be a non-negative integer number of seconds — got "${N}"`]
            : UnknownDirective<D>;

/** The first directive carries no leading separator. */
type HeadResult<Head extends string> =
  Head extends ''
    ? ['err', 'empty directive — remove the leading ","']
    : Head extends ` ${string}`
      ? ['err', `unexpected leading whitespace in "${Head}"`]
      : CheckDirective<Head>;

/** Every directive after the first must carry exactly one leading space. */
type TailPieceResult<Piece extends string> =
  Piece extends ` ${infer D}`
    ? D extends ''
      ? ['err', 'empty directive — remove the stray ","']
      : D extends ` ${string}`
        ? ['err', `directives are separated by exactly ", " (one space) — extra whitespace before "${D}"`]
        : CheckDirective<D>
    : Piece extends ''
      ? ['err', 'empty directive — remove the doubled ","']
      : ['err', `directives are separated by ", " (comma + space) — found ",${Piece}"`];

type CheckTailPieces<Pieces extends string[], Seen extends string> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? TailPieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : TailPieceResult<Head> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate directive "${Key}"`
          : CheckTailPieces<Tail, Seen | Key>
        : never
    : true;

// ── cross-directive contradictions ──────────────────────────────────────────

/** Strip the single leading separator space each tail piece carries. */
type NormalizePiece<P extends string> = P extends ` ${infer R}` ? R : P;

type CanonicalKeyOf<D extends string> =
  CheckDirective<D> extends ['ok', infer K extends string] ? K : never;

/** Union of the canonical keys present across all (already-valid) pieces. */
type PresentKeys<Pieces extends string[]> = CanonicalKeyOf<NormalizePiece<Pieces[number]>>;

/**
 * The first co-directive from Others that is also present, in list order — used
 * to report which directive no-store contradicts.
 */
type NoStoreConflict<Keys extends string, Others extends string[]> =
  Others extends [infer O extends string, ...infer Rest extends string[]]
    ? O extends Keys
      ? `"no-store" contradicts "${O}" — no-store forbids caching entirely`
      : NoStoreConflict<Keys, Rest>
    : never;

type Rule1<Keys extends string> =
  'no-store' extends Keys
    ? NoStoreConflict<
        Keys,
        ['max-age', 's-maxage', 'public', 'private', 'immutable', 'no-cache', 'must-revalidate', 'stale-while-revalidate', 'stale-if-error']
      >
    : never;

type Rule2<Keys extends string> =
  'public' extends Keys
    ? 'private' extends Keys
      ? '"public" and "private" are mutually exclusive'
      : never
    : never;

type Rule3<Keys extends string> =
  'no-cache' extends Keys
    ? 'immutable' extends Keys
      ? '"no-cache" contradicts "immutable" — no-cache forces revalidation on every use'
      : never
    : never;

type Rule4<Keys extends string> =
  'private' extends Keys
    ? 's-maxage' extends Keys
      ? '"s-maxage" has no effect with "private" — s-maxage only applies to shared caches'
      : never
    : never;

type CrossChecks<Keys extends string> =
  [Rule1<Keys>] extends [never]
    ? [Rule2<Keys>] extends [never]
      ? [Rule3<Keys>] extends [never]
        ? [Rule4<Keys>] extends [never]
          ? never
          : Rule4<Keys>
        : Rule3<Keys>
      : Rule2<Keys>
    : Rule1<Keys>;

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Cache-Control header value. Wide strings pass (they
 * can only be checked at runtime).
 */
export type CacheControlIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? CacheControlGrammarIssue<S>
      : CtlMessage;

type CacheControlGrammarIssue<S extends string> =
  S extends ''
    ? 'Cache-Control must contain at least one directive'
    : SplitComma<S> extends [infer Head extends string, ...infer Tail extends string[]]
        ? HeadResult<Head> extends ['err', infer M extends string]
          ? M
          : HeadResult<Head> extends ['ok', infer K extends string]
            ? CheckTailPieces<Tail, K> extends infer TR
              ? TR extends string
                ? TR
                : CrossChecks<PresentKeys<SplitComma<S>>> extends infer CR
                  ? CR extends string
                    ? CR
                    : never
                  : never
              : never
            : never
        : never;

export type IsValidCacheControl<S extends string> =
  [CacheControlIssue<S>] extends [never] ? true : false;
