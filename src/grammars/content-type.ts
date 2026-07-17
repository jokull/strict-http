import type {
  Alpha,
  ContainedChars,
  CtlChar,
  CtlMessage,
  Digit,
  FirstDisallowedChar,
  SplitSemi,
  TokenChar,
} from '../internal.js';

/**
 * Response `Content-Type` grammar (RFC 9110 §8.3).
 *
 * The value is a `type/subtype` media type followed by zero or more parameters,
 * each preceded by exactly "; ". `charset` and `boundary` are the recognized
 * parameters; both take a token value. Media types and `charset` values are
 * case-insensitive per the RFC but linted to lowercase here. First-error-wins,
 * with the shared wide-string guard and CTL screen.
 */

/** Characters allowed in a media type/subtype: letters, digits and - + . */
type MediaTypeChar = Alpha | Digit | '-' | '+' | '.';

// ── media type ──────────────────────────────────────────────────────────────

type CheckMediaType<M extends string> =
  M extends `${infer T}/${infer Sub}`
    ? Sub extends `${string}/${string}`
      ? ['err', `media type must be "type/subtype" with a single "/" — got "${M}"`]
      : T extends ''
        ? ['err', `media type is missing a type before "/" — got "${M}"`]
        : Sub extends ''
          ? ['err', `media type is missing a subtype after "/" — got "${M}"`]
          : [FirstDisallowedChar<T, MediaTypeChar>] extends [never]
            ? [FirstDisallowedChar<Sub, MediaTypeChar>] extends [never]
              ? M extends Lowercase<M>
                ? ['ok']
                : ['err', `media types are lowercase — write "${Lowercase<M>}", not "${M}"`]
              : ['err', `invalid character "${FirstDisallowedChar<Sub, MediaTypeChar>}" in media subtype "${Sub}" — subtypes are letters, digits and - + .`]
            : ['err', `invalid character "${FirstDisallowedChar<T, MediaTypeChar>}" in media type "${T}" — types are letters, digits and - + .`]
    : ['err', `media type must be "type/subtype" — got "${M}"`];

// ── parameters ──────────────────────────────────────────────────────────────

/** Part before the first "=", or the whole string. */
type RawKeyOf<A extends string> = A extends `${infer K}=${string}` ? K : A;

type CanonicalParamName<A extends string> =
  Lowercase<RawKeyOf<A>> extends 'charset' ? 'charset'
    : Lowercase<RawKeyOf<A>> extends 'boundary' ? 'boundary'
      : never;

type UnknownParam<A extends string> =
  CanonicalParamName<A> extends infer K
    ? [K] extends [never]
      ? ['err', `unknown parameter "${A}" — Content-Type accepts charset and boundary`]
      : K extends RawKeyOf<A>
        ? ['err', `"${K & string}" requires a value — write "${K & string}=…"`]
        : ['err', `parameter names are lowercase — write "${K & string}", not "${RawKeyOf<A>}"`]
    : never;

type CheckCharset<V extends string> =
  V extends ''
    ? ['err', '"charset" requires a value — write "charset=…"']
    : [FirstDisallowedChar<V, TokenChar>] extends [never]
      ? V extends Lowercase<V>
        ? ['ok', 'charset']
        : ['err', `charset values are lowercase — write "charset=${Lowercase<V>}", not "charset=${V}"`]
      : ['err', `invalid character "${FirstDisallowedChar<V, TokenChar>}" in charset "${V}" — charset is an RFC 9110 token`];

type CheckBoundary<V extends string> =
  V extends ''
    ? ['err', '"boundary" requires a value — write "boundary=…"']
    : [FirstDisallowedChar<V, TokenChar>] extends [never]
      ? ['ok', 'boundary']
      : ['err', `invalid character "${FirstDisallowedChar<V, TokenChar>}" in boundary "${V}" — boundary is an RFC 9110 token`];

/** A bare parameter (no leading space, non-empty). */
type CheckParam<A extends string> =
  A extends `charset=${infer V}`
    ? CheckCharset<V>
    : A extends `boundary=${infer V}`
      ? CheckBoundary<V>
      : UnknownParam<A>;

/** Each parameter after the media type must carry exactly one leading space. */
type ParamPieceResult<Piece extends string> =
  Piece extends ` ${infer A}`
    ? A extends ''
      ? ['err', 'empty parameter — remove the stray ";"']
      : A extends ` ${string}`
        ? ['err', `parameters are separated by exactly "; " (one space) — extra whitespace before "${A}"`]
        : CheckParam<A>
    : Piece extends ''
      ? ['err', 'empty parameter — remove the doubled ";"']
      : ['err', `parameters are separated by "; " (semicolon + space) — found ";${Piece}"`];

type CheckParamPieces<Pieces extends string[], Seen extends string = never> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? ParamPieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : ParamPieceResult<Head> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate parameter "${Key}"`
          : CheckParamPieces<Tail, Seen | Key>
        : never
    : true;

// ── public API ──────────────────────────────────────────────────────────────

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Content-Type header value. Wide strings pass (they
 * can only be checked at runtime).
 */
export type ContentTypeIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? ContentTypeGrammarIssue<S>
      : CtlMessage;

type ContentTypeGrammarIssue<S extends string> =
  S extends ''
    ? 'Content-Type must be a media type like "text/html"'
    : SplitSemi<S> extends [infer Media extends string, ...infer Params extends string[]]
      ? CheckMediaType<Media> extends ['err', infer M extends string]
        ? M
        : CheckParamPieces<Params> extends infer PR
          ? PR extends string
            ? PR
            : never
          : never
      : never;

export type IsValidContentType<S extends string> =
  [ContentTypeIssue<S>] extends [never] ? true : false;
