import type {
  Alpha,
  ContainedChars,
  CtlChar,
  CtlMessage,
  Digit,
  FirstDisallowedChar,
  IsAllDigits,
  TokenChar,
} from '../internal.js';

/**
 * CORS response-header grammars. Five independent headers, each checked
 * first-error-wins in the same shape as the other grammars: a wide-string
 * guard, then the shared control-character screen, then the header's own
 * rules. Every message is mirrored byte-for-byte in ./cors.runtime.ts.
 */

// ── Access-Control-Allow-Origin ─────────────────────────────────────────────

/** Host characters: letters, digits, hyphens and dots (no scheme/port/path). */
type OriginHostChar = Alpha | Digit | '-' | '.';

type CheckOriginHostPort<HostPort extends string, S extends string> =
  HostPort extends `${infer Host}:${infer Port}`
    ? Host extends ''
      ? `Access-Control-Allow-Origin has an empty host — got "${S}"`
      : [FirstDisallowedChar<Host, OriginHostChar>] extends [never]
        ? IsAllDigits<Port> extends true
          ? never
          : `Access-Control-Allow-Origin port must be digits — got "${Port}"`
        : `invalid character "${FirstDisallowedChar<Host, OriginHostChar>}" in Allow-Origin host "${Host}" — hosts are letters, digits, hyphens and dots`
    : HostPort extends ''
      ? `Access-Control-Allow-Origin has an empty host — got "${S}"`
      : [FirstDisallowedChar<HostPort, OriginHostChar>] extends [never]
        ? never
        : `invalid character "${FirstDisallowedChar<HostPort, OriginHostChar>}" in Allow-Origin host "${HostPort}" — hosts are letters, digits, hyphens and dots`;

type CheckOriginBody<Rest extends string, S extends string> =
  Rest extends `${infer HostPort}/${infer After}`
    ? After extends ''
      ? 'Allow-Origin is a bare origin — drop the trailing "/"'
      : `Access-Control-Allow-Origin is an origin, not a URL — remove the path from "${S}"`
    : CheckOriginHostPort<Rest, S>;

type CheckOrigin<S extends string> =
  S extends `https://${infer Rest}`
    ? CheckOriginBody<Rest, S>
    : S extends `http://${infer Rest}`
      ? CheckOriginBody<Rest, S>
      : `Access-Control-Allow-Origin must be a full origin like "https://example.com" or "*" — got "${S}"`;

type AllowOriginGrammar<S extends string> =
  S extends ''
    ? 'Access-Control-Allow-Origin must not be empty'
    : [ContainedChars<S, ',' | ' '>] extends [never]
      ? S extends '*'
        ? never
        : S extends 'null'
          ? '"null" is a dangerous Allow-Origin — any sandboxed document matches it; echo a specific origin instead'
          : CheckOrigin<S>
      : 'Access-Control-Allow-Origin takes a single origin or "*" — a list is not valid (browsers reject it); echo the matching origin per-request instead';

export type AllowOriginIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? AllowOriginGrammar<S>
      : CtlMessage;

export type IsValidAllowOrigin<S extends string> =
  [AllowOriginIssue<S>] extends [never] ? true : false;

// ── shared list separator taxonomy ──────────────────────────────────────────

/** Split on every "," — separator well-formedness is checked downstream. */
type SplitComma<S extends string> =
  S extends `${infer Head},${infer Tail}` ? [Head, ...SplitComma<Tail>] : [S];

// ── Access-Control-Allow-Methods ────────────────────────────────────────────

type Method = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'OPTIONS';

type CheckMethod<M extends string> =
  M extends '*'
    ? ['err', '"*" must be the only member']
    : M extends Method
      ? ['ok', M]
      : Uppercase<M> extends Method
        ? ['err', `methods are uppercase — write "${Uppercase<M>}", not "${M}"`]
        : ['err', `"${M}" is not a valid method — expected GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS`];

type MethodHeadResult<Head extends string> =
  Head extends ''
    ? ['err', 'empty method — remove the leading ","']
    : Head extends ` ${string}`
      ? ['err', `unexpected leading whitespace in "${Head}"`]
      : CheckMethod<Head>;

type MethodTailPieceResult<Piece extends string> =
  Piece extends ` ${infer D}`
    ? D extends ''
      ? ['err', 'empty method — remove the stray ","']
      : D extends ` ${string}`
        ? ['err', `methods are separated by exactly ", " (one space) — extra whitespace before "${D}"`]
        : CheckMethod<D>
    : Piece extends ''
      ? ['err', 'empty method — remove the doubled ","']
      : ['err', `methods are separated by ", " (comma + space) — found ",${Piece}"`];

type CheckMethodPieces<Pieces extends string[], Seen extends string> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? MethodTailPieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : MethodTailPieceResult<Head> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate method "${Key}"`
          : CheckMethodPieces<Tail, Seen | Key>
        : never
    : true;

type AllowMethodsGrammar<S extends string> =
  S extends ''
    ? 'Access-Control-Allow-Methods must not be empty'
    : S extends '*'
      ? never
      : SplitComma<S> extends [infer Head extends string, ...infer Tail extends string[]]
        ? MethodHeadResult<Head> extends ['err', infer M extends string]
          ? M
          : MethodHeadResult<Head> extends ['ok', infer K extends string]
            ? CheckMethodPieces<Tail, K> extends infer TR
              ? TR extends string
                ? TR
                : never
              : never
            : never
        : never;

export type AllowMethodsIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? AllowMethodsGrammar<S>
      : CtlMessage;

export type IsValidAllowMethods<S extends string> =
  [AllowMethodsIssue<S>] extends [never] ? true : false;

// ── Access-Control-Allow-Headers / Access-Control-Expose-Headers ────────────

type CheckHeaderName<H extends string> =
  H extends '*'
    ? ['err', '"*" must be the only member']
    : [FirstDisallowedChar<H, TokenChar>] extends [never]
      ? ['ok', H]
      : ['err', `invalid character "${FirstDisallowedChar<H, TokenChar>}" in header name "${H}" — names are RFC 2616 tokens (letters, digits and ! # $ % & ' * + - . ^ _ \` | ~)`];

type HeaderHeadResult<Head extends string> =
  Head extends ''
    ? ['err', 'empty header name — remove the leading ","']
    : Head extends ` ${string}`
      ? ['err', `unexpected leading whitespace in "${Head}"`]
      : CheckHeaderName<Head>;

type HeaderTailPieceResult<Piece extends string> =
  Piece extends ` ${infer D}`
    ? D extends ''
      ? ['err', 'empty header name — remove the stray ","']
      : D extends ` ${string}`
        ? ['err', `header names are separated by exactly ", " (one space) — extra whitespace before "${D}"`]
        : CheckHeaderName<D>
    : Piece extends ''
      ? ['err', 'empty header name — remove the doubled ","']
      : ['err', `header names are separated by ", " (comma + space) — found ",${Piece}"`];

type CheckHeaderPieces<Pieces extends string[], Seen extends string> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? HeaderTailPieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : HeaderTailPieceResult<Head> extends ['ok', infer Name extends string]
        ? Lowercase<Name> extends Seen
          ? `duplicate header name "${Name}"`
          : CheckHeaderPieces<Tail, Seen | Lowercase<Name>>
        : never
    : true;

type AllowHeadersGrammar<S extends string> =
  S extends ''
    ? 'Access-Control-Allow-Headers must not be empty'
    : S extends '*'
      ? never
      : SplitComma<S> extends [infer Head extends string, ...infer Tail extends string[]]
        ? HeaderHeadResult<Head> extends ['err', infer M extends string]
          ? M
          : HeaderHeadResult<Head> extends ['ok', infer K extends string]
            ? CheckHeaderPieces<Tail, Lowercase<K>> extends infer TR
              ? TR extends string
                ? TR
                : never
              : never
            : never
        : never;

export type AllowHeadersIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? AllowHeadersGrammar<S>
      : CtlMessage;

export type IsValidAllowHeaders<S extends string> =
  [AllowHeadersIssue<S>] extends [never] ? true : false;

// ── Access-Control-Allow-Credentials ────────────────────────────────────────

type AllowCredentialsGrammar<S extends string> =
  S extends ''
    ? 'Access-Control-Allow-Credentials must not be empty'
    : S extends 'true'
      ? never
      : S extends 'false'
        ? 'Access-Control-Allow-Credentials has no "false" value — omit the header instead'
        : Lowercase<S> extends 'true'
          ? `Access-Control-Allow-Credentials is lowercase "true" — write "true", not "${S}"`
          : `Access-Control-Allow-Credentials must be exactly "true" — got "${S}"`;

export type AllowCredentialsIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? AllowCredentialsGrammar<S>
      : CtlMessage;

export type IsValidAllowCredentials<S extends string> =
  [AllowCredentialsIssue<S>] extends [never] ? true : false;

// ── Access-Control-Max-Age ──────────────────────────────────────────────────

type CorsMaxAgeGrammar<S extends string> =
  S extends ''
    ? 'Access-Control-Max-Age must not be empty'
    : IsAllDigits<S> extends true
      ? never
      : S extends '-1'
        ? never
        : `Access-Control-Max-Age must be a non-negative integer number of seconds (or -1) — got "${S}"`;

export type CorsMaxAgeIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? CorsMaxAgeGrammar<S>
      : CtlMessage;

export type IsValidCorsMaxAge<S extends string> =
  [CorsMaxAgeIssue<S>] extends [never] ? true : false;
