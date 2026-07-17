import type {
  Alpha,
  ContainedChars,
  CtlChar,
  CtlMessage,
  Digit,
  FirstDisallowedChar,
  IsAllDigits,
  IsNDigits,
  SplitSemi,
  StripLeadingSpace,
  TokenChar,
  Unquote,
} from '../internal.js';

export type SameSiteValue = 'Strict' | 'Lax' | 'None';
export type PriorityValue = 'Low' | 'Medium' | 'High';

type Weekday = 'Mon' | 'Tue' | 'Wed' | 'Thu' | 'Fri' | 'Sat' | 'Sun';
type MonthName =
  | 'Jan' | 'Feb' | 'Mar' | 'Apr' | 'May' | 'Jun'
  | 'Jul' | 'Aug' | 'Sep' | 'Oct' | 'Nov' | 'Dec';

/**
 * RFC 6265 cookie-octet excludes CTLs, whitespace, DQUOTE, comma, semicolon
 * and backslash. CTLs can't be enumerated at the type level; the rest can.
 */
type ForbiddenValueChar = ' ' | '"' | ',' | ';' | '\\';

/** @internal — exported for reuse by the Cookie request-header validator. */
export type CheckName<Name extends string> =
  Name extends ''
    ? 'cookie name must not be empty'
    : [FirstDisallowedChar<Name, TokenChar>] extends [never]
      ? true
      : `invalid character "${FirstDisallowedChar<Name, TokenChar>}" in cookie name "${Name}" — names are RFC 2616 tokens (letters, digits and ! # $ % & ' * + - . ^ _ \` | ~)`;

/** @internal — exported for reuse by the Cookie request-header validator. */
export type CheckValue<Value extends string, Name extends string> =
  [ContainedChars<Unquote<Value>, ForbiddenValueChar>] extends [never]
    ? true
    : `invalid character "${ContainedChars<Unquote<Value>, ForbiddenValueChar>}" in the value of cookie "${Name}" — whitespace, DQUOTE, comma, semicolon and backslash must be percent-encoded (RFC 6265 cookie-octet)`;

/**
 * IMF-fixdate: "Wed, 21 Oct 2026 07:28:00 GMT". Exported for reuse by other
 * grammars that accept HTTP dates (Retry-After).
 */
export type IsImfFixdate<S extends string> = IsCookieDate<S>;

type IsCookieDate<S extends string> =
  S extends `${Weekday}, ${infer R1}`
    ? R1 extends `${infer DD} ${infer R2}`
      ? IsNDigits<DD, 2> extends true
        ? R2 extends `${MonthName} ${infer R3}`
          ? R3 extends `${infer Y} ${infer Time}`
            ? IsNDigits<Y, 4> extends true
              ? Time extends `${infer HH}:${infer MM}:${infer SS} GMT`
                ? [IsNDigits<HH, 2>, IsNDigits<MM, 2>, IsNDigits<SS, 2>] extends [true, true, true]
                  ? true
                  : false
                : false
              : false
            : false
          : false
        : false
      : false
    : false;

type IsInteger<S extends string> =
  S extends `-${infer Rest}` ? IsAllDigits<Rest> : IsAllDigits<S>;

type DomainChar = Alpha | Digit | '-' | '.';

type CheckDomain<D extends string> =
  D extends ''
    ? ['err', 'Domain must not be empty']
    : D extends `.${infer Rest}`
      ? ['err', `drop the leading dot — write "Domain=${Rest}" (RFC 6265 ignores it)`]
      : [FirstDisallowedChar<D, DomainChar>] extends [never]
        ? ['ok', 'Domain']
        : ['err', `invalid character "${FirstDisallowedChar<D, DomainChar>}" in Domain "${D}" — host names are letters, digits, hyphens and dots (no scheme, port or spaces)`];

type CheckPath<P extends string> =
  P extends `/${string}`
    ? [ContainedChars<P, ' '>] extends [never]
      ? ['ok', 'Path']
      : ['err', `Path "${P}" must not contain spaces`]
    : ['err', `Path must start with "/" — got "${P}"`];

type RawKeyOf<A extends string> = A extends `${infer K}=${string}` ? K : A;

type CanonicalAttrName<A extends string> =
  Lowercase<RawKeyOf<A>> extends 'secure' ? 'Secure'
    : Lowercase<RawKeyOf<A>> extends 'httponly' ? 'HttpOnly'
      : Lowercase<RawKeyOf<A>> extends 'partitioned' ? 'Partitioned'
        : Lowercase<RawKeyOf<A>> extends 'expires' ? 'Expires'
          : Lowercase<RawKeyOf<A>> extends 'max-age' ? 'Max-Age'
            : Lowercase<RawKeyOf<A>> extends 'domain' ? 'Domain'
              : Lowercase<RawKeyOf<A>> extends 'path' ? 'Path'
                : Lowercase<RawKeyOf<A>> extends 'samesite' ? 'SameSite'
                  : Lowercase<RawKeyOf<A>> extends 'priority' ? 'Priority'
                    : never;

type UnknownAttr<A extends string> =
  CanonicalAttrName<A> extends infer K
    ? [K] extends [never]
      ? ['err', `unknown attribute "${A}" — expected Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite, Priority or Partitioned`]
      : K extends RawKeyOf<A>
        ? K extends 'Secure' | 'HttpOnly' | 'Partitioned'
          ? ['err', `"${K & string}" is a boolean flag and takes no value — write just "${K & string}"`]
          : ['err', `"${K & string}" requires a value — write "${K & string}=…"`]
        : ['err', `attribute names use canonical casing — write "${K & string}", not "${RawKeyOf<A>}"`]
    : never;

type CheckAttr<A extends string> =
  A extends 'Secure' | 'HttpOnly' | 'Partitioned'
    ? ['ok', A]
    : A extends `Expires=${infer D}`
      ? IsCookieDate<D> extends true
        ? ['ok', 'Expires']
        : ['err', `Expires must be an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "${D}"`]
      : A extends `Max-Age=${infer N}`
        ? IsInteger<N> extends true
          ? ['ok', 'Max-Age']
          : ['err', `Max-Age must be an integer number of seconds — got "${N}"`]
        : A extends `Domain=${infer D}`
          ? CheckDomain<D>
          : A extends `Path=${infer P}`
            ? CheckPath<P>
            : A extends `SameSite=${infer V}`
              ? V extends SameSiteValue
                ? ['ok', 'SameSite']
                : ['err', `SameSite must be "Strict", "Lax" or "None" — got "${V}"`]
              : A extends `Priority=${infer V}`
                ? V extends PriorityValue
                  ? ['ok', 'Priority']
                  : ['err', `Priority must be "Low", "Medium" or "High" — got "${V}"`]
                : UnknownAttr<A>;

type PieceResult<Piece extends string> =
  Piece extends ` ${infer A}`
    ? A extends ''
      ? ['err', 'empty attribute — remove the stray ";"']
      : A extends ` ${string}`
        ? ['err', `attributes are separated by exactly "; " (one space) — extra whitespace before "${A}"`]
        : CheckAttr<A>
    : Piece extends ''
      ? ['err', 'empty attribute — remove the doubled ";"']
      : ['err', `attributes are separated by "; " (semicolon + space) — found ";${Piece}"`];

type CheckAttrPieces<Pieces extends string[], Seen extends string = never> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? PieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : PieceResult<Head> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate attribute "${Key}"`
          : CheckAttrPieces<Tail, Seen | Key>
        : never
    : true;

type Has<Attrs extends string[], V extends string> = V extends Attrs[number] ? true : false;

type HasDomain<Attrs extends string[]> =
  [Extract<Attrs[number], `Domain=${string}`>] extends [never] ? false : true;

type CrossChecks<Name extends string, Attrs extends string[]> =
  [Has<Attrs, 'SameSite=None'>, Has<Attrs, 'Secure'>] extends [true, false]
    ? 'SameSite=None requires Secure — browsers reject SameSite=None cookies without it'
    : [Has<Attrs, 'Partitioned'>, Has<Attrs, 'Secure'>] extends [true, false]
      ? 'Partitioned (CHIPS) cookies require Secure'
      : Name extends `__Host-${string}`
        ? Has<Attrs, 'Secure'> extends false
          ? '"__Host-" cookies require Secure'
          : Has<Attrs, 'Path=/'> extends false
            ? '"__Host-" cookies require exactly "Path=/"'
            : HasDomain<Attrs> extends true
              ? '"__Host-" cookies must not set Domain'
              : true
        : Name extends `__Secure-${string}`
          ? Has<Attrs, 'Secure'> extends false
            ? '"__Secure-" cookies require Secure'
            : true
          : true;

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Set-Cookie header value. Wide strings pass (they
 * can only be checked at runtime).
 */
export type SetCookieIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? SetCookieGrammarIssue<S>
      : CtlMessage;

type SetCookieGrammarIssue<S extends string> =
  SplitSemi<S> extends [infer Pair extends string, ...infer RawAttrs extends string[]]
      ? Pair extends `${infer Name}=${infer Value}`
        ? CheckName<Name> extends infer NameResult
          ? NameResult extends string
            ? NameResult
            : CheckValue<Value, Name> extends infer ValueResult
              ? ValueResult extends string
                ? ValueResult
                : CheckAttrPieces<RawAttrs> extends infer AttrResult
                  ? AttrResult extends string
                    ? AttrResult
                    : CrossChecks<Name, StripLeadingSpace<RawAttrs>> extends infer CrossResult
                      ? CrossResult extends string
                        ? CrossResult
                        : never
                      : never
                  : never
              : never
          : never
        : `missing "=" between cookie name and value — got "${Pair}"`
      : never;

export type IsValidSetCookie<S extends string> =
  [SetCookieIssue<S>] extends [never] ? true : false;

/**
 * Resolves to S when S is a valid Set-Cookie string; otherwise to the error
 * message, so assignments fail with the diagnostic in the compiler output.
 */
export type ValidSetCookie<S extends string> =
  [SetCookieIssue<S>] extends [never] ? S : `✗ ${SetCookieIssue<S>}`;
