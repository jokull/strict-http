import type {
  ContainedChars,
  CtlChar,
  CtlMessage,
  FirstDisallowedChar,
  TokenChar,
} from '../internal.js';

/**
 * Response `Vary` grammar (RFC 9110 §12.5.5).
 *
 * The value is EITHER exactly `*`, OR a ", "-separated list of header-name
 * tokens. Header names are case-insensitive, so duplicates are detected after
 * lowercasing. Same separator taxonomy as Cache-Control (comma + one space),
 * first-error-wins, with the shared wide-string guard and CTL screen.
 */

/** Split on every "," — separator well-formedness is checked downstream. */
type SplitComma<S extends string> =
  S extends `${infer Head},${infer Tail}` ? [Head, ...SplitComma<Tail>] : [S];

/** A bare header name (no leading space, non-empty). */
type CheckName<D extends string> =
  [FirstDisallowedChar<D, TokenChar>] extends [never]
    ? ['ok', D]
    : ['err', `invalid character "${FirstDisallowedChar<D, TokenChar>}" in header name "${D}" — names are RFC 9110 tokens (letters, digits and ! # $ % & ' * + - . ^ _ \` | ~)`];

/** The first name carries no leading separator. */
type HeadResult<Head extends string> =
  Head extends ''
    ? ['err', 'empty header name — remove the leading ","']
    : Head extends ` ${string}`
      ? ['err', `unexpected leading whitespace in "${Head}"`]
      : CheckName<Head>;

/** Every name after the first must carry exactly one leading space. */
type TailPieceResult<Piece extends string> =
  Piece extends ` ${infer D}`
    ? D extends ''
      ? ['err', 'empty header name — remove the stray ","']
      : D extends ` ${string}`
        ? ['err', `header names are separated by exactly ", " (one space) — extra whitespace before "${D}"`]
        : CheckName<D>
    : Piece extends ''
      ? ['err', 'empty header name — remove the doubled ","']
      : ['err', `header names are separated by ", " (comma + space) — found ",${Piece}"`];

type CheckTailPieces<Pieces extends string[], Seen extends string> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? TailPieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : TailPieceResult<Head> extends ['ok', infer Name extends string]
        ? Lowercase<Name> extends Seen
          ? `duplicate header name "${Name}" in Vary`
          : CheckTailPieces<Tail, Seen | Lowercase<Name>>
        : never
    : true;

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Vary header value. Wide strings pass (they can only
 * be checked at runtime).
 */
export type VaryIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? VaryGrammarIssue<S>
      : CtlMessage;

type VaryGrammarIssue<S extends string> =
  S extends ''
    ? 'Vary must list header names or be "*"'
    : S extends '*'
      ? never
      : [ContainedChars<S, '*'>] extends [never]
        ? SplitComma<S> extends [infer Head extends string, ...infer Tail extends string[]]
          ? HeadResult<Head> extends ['err', infer M extends string]
            ? M
            : HeadResult<Head> extends ['ok', infer Name extends string]
              ? CheckTailPieces<Tail, Lowercase<Name>> extends infer TR
                ? TR extends string
                  ? TR
                  : never
                : never
              : never
          : never
        : '"*" must be the only member of Vary';

export type IsValidVary<S extends string> =
  [VaryIssue<S>] extends [never] ? true : false;
