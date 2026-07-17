import type {
  ContainedChars,
  CtlChar,
  CtlMessage,
  IsAllDigits,
  SplitSemi,
  StripLeadingSpace,
} from '../internal.js';

/**
 * Type-level validator for the Strict-Transport-Security header value grammar
 * (HSTS, RFC 6797). Mirrors the shape of ./set-cookie.ts: directives are
 * separated by exactly "; ", each piece is checked with the same separator
 * error taxonomy, duplicates are accumulated in a `Seen` union, the first
 * error wins, and miscased spellings produce canonical-casing suggestions.
 */

// ── numeric comparison (lexicographic on digit strings) ─────────────────────

/** For a digit key D, the union of digits strictly less than D. */
type DigitLt = {
  '0': never;
  '1': '0';
  '2': '0' | '1';
  '3': '0' | '1' | '2';
  '4': '0' | '1' | '2' | '3';
  '5': '0' | '1' | '2' | '3' | '4';
  '6': '0' | '1' | '2' | '3' | '4' | '5';
  '7': '0' | '1' | '2' | '3' | '4' | '5' | '6';
  '8': '0' | '1' | '2' | '3' | '4' | '5' | '6' | '7';
  '9': '0' | '1' | '2' | '3' | '4' | '5' | '6' | '7' | '8';
};

type DigitGt<A extends string, B extends string> =
  A extends keyof DigitLt ? (B extends DigitLt[A] ? true : false) : false;
type DigitLess<A extends string, B extends string> =
  B extends keyof DigitLt ? (A extends DigitLt[B] ? true : false) : false;

/** A >= B for two equal-length ASCII digit strings (compare left to right). */
type DigitsGte<A extends string, B extends string> =
  A extends `${infer Ah}${infer At}`
    ? B extends `${infer Bh}${infer Bt}`
      ? DigitGt<Ah, Bh> extends true
        ? true
        : DigitLess<Ah, Bh> extends true
          ? false
          : DigitsGte<At, Bt>
      : true
    : true;

/** Compare digit-count of S against 8: 'gt' | 'eq' | 'lt'. */
type CmpLen8<S extends string, C extends 1[] = []> =
  C['length'] extends 8
    ? S extends ''
      ? 'eq'
      : 'gt'
    : S extends `${string}${infer T}`
      ? CmpLen8<T, [...C, 1]>
      : 'lt';

/** N >= 31536000, on a non-empty ASCII digit string N. */
type GteYear<N extends string> =
  CmpLen8<N> extends 'gt'
    ? true
    : CmpLen8<N> extends 'lt'
      ? false
      : DigitsGte<N, '31536000'>;

// ── per-directive checks ────────────────────────────────────────────────────

type RawKeyOf<A extends string> = A extends `${infer K}=${string}` ? K : A;

type CanonicalDirName<A extends string> =
  Lowercase<RawKeyOf<A>> extends 'max-age' ? 'max-age'
    : Lowercase<RawKeyOf<A>> extends 'includesubdomains' ? 'includeSubDomains'
      : Lowercase<RawKeyOf<A>> extends 'preload' ? 'preload'
        : never;

type UnknownDirective<A extends string> =
  CanonicalDirName<A> extends infer K
    ? [K] extends [never]
      ? ['err', `unknown directive "${A}" — expected max-age, includeSubDomains or preload`]
      : K extends RawKeyOf<A>
        ? K extends 'includeSubDomains' | 'preload'
          ? ['err', `"${K & string}" is a boolean flag and takes no value — write just "${K & string}"`]
          : ['err', `"${K & string}" requires a value — write "${K & string}=…"`]
        : ['err', `directive names use canonical casing — write "${K & string}", not "${RawKeyOf<A>}"`]
    : never;

/** A directive with its leading space already stripped. */
type CheckDirective<A extends string> =
  A extends 'includeSubDomains' | 'preload'
    ? ['ok', A]
    : A extends `max-age=${infer N}`
      ? IsAllDigits<N> extends true
        ? ['ok', 'max-age']
        : ['err', `max-age must be a non-negative integer — got "${N}"`]
      : UnknownDirective<A>;

/**
 * The first piece carries no leading space; every later piece carries the
 * single space from the "; " separator. Same taxonomy as set-cookie.ts.
 */
type PieceResult<Piece extends string, IsFirst extends boolean> =
  IsFirst extends true
    ? Piece extends ''
      ? ['err', 'empty directive — remove the leading ";"']
      : Piece extends ` ${infer A}`
        ? ['err', `directives are separated by exactly "; " (one space) — extra whitespace before "${A}"`]
        : CheckDirective<Piece>
    : Piece extends ` ${infer A}`
      ? A extends ''
        ? ['err', 'empty directive — remove the stray ";"']
        : A extends ` ${string}`
          ? ['err', `directives are separated by exactly "; " (one space) — extra whitespace before "${A}"`]
          : CheckDirective<A>
      : Piece extends ''
        ? ['err', 'empty directive — remove the doubled ";"']
        : ['err', `directives are separated by "; " (semicolon + space) — found ";${Piece}"`];

type CheckDirectivePieces<
  Pieces extends string[],
  IsFirst extends boolean = true,
  Seen extends string = never,
> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? PieceResult<Head, IsFirst> extends ['err', infer Msg extends string]
      ? Msg
      : PieceResult<Head, IsFirst> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate directive "${Key}"`
          : CheckDirectivePieces<Tail, false, Seen | Key>
        : never
    : true;

// ── cross-directive checks ──────────────────────────────────────────────────

type Has<Ds extends string[], V extends string> = V extends Ds[number] ? true : false;

type MaxAgeEntry<Ds extends string[]> = Extract<Ds[number], `max-age=${string}`>;
type HasMaxAge<Ds extends string[]> = [MaxAgeEntry<Ds>] extends [never] ? false : true;
type MaxAgeValue<Ds extends string[]> =
  MaxAgeEntry<Ds> extends `max-age=${infer N}` ? N : never;

type CrossChecks<Ds extends string[]> =
  HasMaxAge<Ds> extends false
    ? 'Strict-Transport-Security requires a max-age directive'
    : Has<Ds, 'preload'> extends true
      ? Has<Ds, 'includeSubDomains'> extends false
        ? '"preload" requires "includeSubDomains" (hstspreload.org submission requirements)'
        : GteYear<MaxAgeValue<Ds>> extends false
          ? `"preload" requires max-age of at least 31536000 (one year) — got "${MaxAgeValue<Ds>}"`
          : true
      : true;

// ── public API ──────────────────────────────────────────────────────────────

/**
 * The first problem in S, as a human-readable string literal type — or never
 * when S is a valid Strict-Transport-Security header value. Wide strings pass
 * (they can only be checked at runtime).
 */
export type HstsIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? HstsGrammarIssue<S>
      : CtlMessage;

type HstsGrammarIssue<S extends string> =
  S extends ''
    ? 'Strict-Transport-Security must contain max-age'
    : CheckDirectivePieces<SplitSemi<S>> extends infer PieceRes
        ? PieceRes extends string
          ? PieceRes
          : CrossChecks<StripLeadingSpace<SplitSemi<S>>> extends infer Cross
            ? Cross extends string
              ? Cross
              : never
            : never
        : never;

export type IsValidHsts<S extends string> =
  [HstsIssue<S>] extends [never] ? true : false;
