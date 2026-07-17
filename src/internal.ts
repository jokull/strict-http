/** Character-level primitives shared by the validators and parsers. */

export type Digit = '0' | '1' | '2' | '3' | '4' | '5' | '6' | '7' | '8' | '9';

type Lower =
  | 'a' | 'b' | 'c' | 'd' | 'e' | 'f' | 'g' | 'h' | 'i' | 'j' | 'k' | 'l' | 'm'
  | 'n' | 'o' | 'p' | 'q' | 'r' | 's' | 't' | 'u' | 'v' | 'w' | 'x' | 'y' | 'z';

export type Alpha = Lower | Uppercase<Lower>;

/** RFC 2616 `token` characters — the only characters allowed in a cookie name. */
export type TokenChar =
  | Alpha
  | Digit
  | '!' | '#' | '$' | '%' | '&' | "'" | '*' | '+' | '-' | '.' | '^' | '_' | '`' | '|' | '~';

/** First character of S that is not in Allowed; never when S is clean. */
export type FirstDisallowedChar<S extends string, Allowed extends string> =
  S extends `${infer Head}${infer Tail}`
    ? Head extends Allowed
      ? FirstDisallowedChar<Tail, Allowed>
      : Head
    : never;

/**
 * Union of the characters from Needles that occur somewhere in S; never when
 * none do. Non-recursive, so it works on values of any length.
 */
export type ContainedChars<S extends string, Needles extends string> =
  Needles extends unknown
    ? S extends `${string}${Needles}${string}`
      ? Needles
      : never
    : never;

export type IsAllDigits<S extends string> =
  S extends '' ? false : [FirstDisallowedChar<S, Digit>] extends [never] ? true : false;

/** True when S is exactly N ASCII digits. */
export type IsNDigits<S extends string, N extends number, Count extends 1[] = []> =
  S extends `${infer Head}${infer Tail}`
    ? Head extends Digit
      ? IsNDigits<Tail, N, [...Count, 1]>
      : false
    : Count['length'] extends N
      ? true
      : false;

/** Split on every ";" — separator well-formedness is checked downstream. */
export type SplitSemi<S extends string> =
  S extends `${infer Head};${infer Tail}` ? [Head, ...SplitSemi<Tail>] : [S];

/** Drop the single leading space each well-formed attribute piece carries. */
export type StripLeadingSpace<T extends string[]> = {
  [K in keyof T]: T[K] extends ` ${infer A}` ? A : T[K];
};

/** Cookie values may be wrapped in a single pair of double quotes. */
export type Unquote<V extends string> = V extends `"${infer Inner}"` ? Inner : V;

export type Prettify<T> = { [K in keyof T]: T[K] } & {};
