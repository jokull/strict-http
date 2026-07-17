import type {
  Alpha,
  ContainedChars,
  CtlChar,
  CtlMessage,
  Digit,
  FirstDisallowedChar,
} from '../internal.js';

/**
 * `Permissions-Policy` grammar (structured-header dictionary subset — the
 * response-header form, not the iframe `allow=` attribute form).
 *
 * A policy is a list of entries separated by exactly ", " (comma + one space) —
 * the same separator taxonomy as Cache-Control. Each entry is
 * `feature=allowlist`, where the allowlist is either the bare `*`, the bare
 * `()` (empty — deny all), or a parenthesized, space-separated list of items.
 *
 * The core value is the *inverse* of CSP: Permissions-Policy keywords (`self`,
 * `src`) are written UNQUOTED and only origins take double quotes. The classic
 * bug — brought over from CSP muscle memory — is quoting `self`, so that gets a
 * didactic message pointing the other way.
 */

// ── feature-name charset ─────────────────────────────────────────────────────

/** Allowed characters in a (lowercase) feature name. */
type FeatureChar = Lowercase<Alpha> | Digit | '-';

/** Feature charset plus uppercase — used to separate "miscased" from "invalid". */
type FeatureCharLoose = Alpha | Digit | '-';

/**
 * Charset-only feature validation (features evolve, so we keep no closed list).
 * A truly-invalid character is reported first; a valid-but-uppercased name gets
 * the casing nudge.
 */
type CheckFeature<F extends string> =
  F extends ''
    ? 'feature name must not be empty'
    : [FirstDisallowedChar<F, FeatureCharLoose>] extends [never]
      ? Lowercase<F> extends F
        ? true
        : `feature names are lowercase — write "${Lowercase<F>}", not "${F}"`
      : `invalid character "${FirstDisallowedChar<F, FeatureCharLoose>}" in feature name "${F}" — features are lowercase letters, digits and "-"`;

// ── allowlist items ──────────────────────────────────────────────────────────

/** Split on every " " — an allowlist body is a space-separated item list. */
type SplitSpace<S extends string> =
  S extends `${infer H} ${infer T}` ? [H, ...SplitSpace<T>] : [S];

/**
 * A double-quoted origin, after the quotes are stripped. Loosely validated:
 * must be an absolute http(s) origin (starts `http`, contains `://`) with no
 * spaces.
 */
type CheckOrigin<Q extends string> =
  Q extends `http${string}`
    ? Q extends `${string}://${string}`
      ? [ContainedChars<Q, ' '>] extends [never]
        ? true
        : `origin "${Q}" must not contain spaces`
      : `origin "${Q}" must include a scheme — write e.g. "https://example.com"`
    : `origin "${Q}" must be an absolute http(s) origin — write e.g. "https://example.com"`;

/** One space-separated allowlist item. `true` when acceptable, else the message. */
type CheckItem<Item extends string, Feature extends string> =
  Item extends ''
    ? `extra whitespace in allowlist of "${Feature}"`
    : Item extends 'self' | 'src'
      ? true
      : Item extends `'${infer K}'`
        ? `Permissions-Policy uses unquoted keywords — write ${K}, not '${K}' (the opposite of CSP)`
        : Item extends `"${infer Q}"`
          ? Q extends 'self' | 'src'
            ? `${Q} is a keyword — write it unquoted; only origins take double quotes`
            : CheckOrigin<Q>
          : Item extends `${string}://${string}`
            ? `origins must be double-quoted — write "\"${Item}\"", not "${Item}"`
            : Item extends `${string}'${string}`
              ? `stray "'" in "${Item}" — Permissions-Policy keywords are unquoted (self, src)`
              : `invalid allowlist item "${Item}" in "${Feature}" — expected self, src or a double-quoted origin`;

type IterItems<Items extends string[], Feature extends string> =
  Items extends [infer H extends string, ...infer T extends string[]]
    ? CheckItem<H, Feature> extends infer R
      ? R extends string
        ? R
        : IterItems<T, Feature>
      : never
    : true;

/**
 * The allowlist of a single entry. Two bare forms are accepted — `*` and `()`
 * (empty = deny all); everything else must be parenthesized.
 */
type CheckAllowlist<Allow extends string, Feature extends string> =
  Allow extends '*'
    ? true
    : Allow extends '()'
      ? true
      : Allow extends `(${infer Inner})`
        ? IterItems<SplitSpace<Inner>, Feature>
        : Allow extends `(${string}`
          ? `unterminated allowlist "${Allow}" — add the closing ")"`
          : `allowlists are parenthesized — write "${Feature}=(${Allow})"`;

// ── entry ────────────────────────────────────────────────────────────────────

/** A bare entry (no leading separator space, non-empty). */
type CheckEntry<D extends string> =
  D extends `${infer Feature}=${infer Allow}`
    ? CheckFeature<Feature> extends infer FR
      ? FR extends string
        ? ['err', FR]
        : CheckAllowlist<Allow, Feature> extends infer AR
          ? AR extends string
            ? ['err', AR]
            : ['ok', Feature]
          : never
      : never
    : ['err', `entry must be "feature=allowlist" — got "${D}"`];

// ── separator taxonomy (mirrors Cache-Control's ", " handling) ───────────────

/** Split on every "," — separator well-formedness is checked downstream. */
type SplitComma<S extends string> =
  S extends `${infer Head},${infer Tail}` ? [Head, ...SplitComma<Tail>] : [S];

/** The first entry carries no leading separator. */
type HeadResult<Head extends string> =
  Head extends ''
    ? ['err', 'empty entry — remove the leading ","']
    : Head extends ` ${string}`
      ? ['err', `unexpected leading whitespace in "${Head}"`]
      : CheckEntry<Head>;

/** Every entry after the first must carry exactly one leading space. */
type TailPieceResult<Piece extends string> =
  Piece extends ` ${infer D}`
    ? D extends ''
      ? ['err', 'empty entry — remove the stray ","']
      : D extends ` ${string}`
        ? ['err', `entries are separated by exactly ", " (one space) — extra whitespace before "${D}"`]
        : CheckEntry<D>
    : Piece extends ''
      ? ['err', 'empty entry — remove the doubled ","']
      : ['err', `entries are separated by ", " (comma + space) — found ",${Piece}"`];

type CheckTailPieces<Pieces extends string[], Seen extends string> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? TailPieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : TailPieceResult<Head> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate feature "${Key}"`
          : CheckTailPieces<Tail, Seen | Key>
        : never
    : true;

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Permissions-Policy header value. Wide strings pass
 * (they can only be checked at runtime).
 */
export type PermissionsPolicyIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? PermissionsPolicyGrammarIssue<S>
      : CtlMessage;

type PermissionsPolicyGrammarIssue<S extends string> =
  S extends ''
    ? 'Permissions-Policy must contain at least one entry'
    : SplitComma<S> extends [infer Head extends string, ...infer Tail extends string[]]
      ? HeadResult<Head> extends ['err', infer M extends string]
        ? M
        : HeadResult<Head> extends ['ok', infer K extends string]
          ? CheckTailPieces<Tail, K> extends infer TR
            ? TR extends string
              ? TR
              : never
            : never
          : never
      : never;

export type IsValidPermissionsPolicy<S extends string> =
  [PermissionsPolicyIssue<S>] extends [never] ? true : false;
