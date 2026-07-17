import type { ContainedChars, CtlChar, CtlMessage, Prettify, Unquote } from '../internal.js';
import type { CheckName, CheckValue } from './set-cookie.js';

/** Cookie request-header pairs are separated by exactly "; ". */
type SplitPairs<S extends string> =
  S extends `${infer Head}; ${infer Tail}` ? [Head, ...SplitPairs<Tail>] : [S];

type CheckPairs<Pairs extends string[], Seen extends string = never> =
  Pairs extends [infer Head extends string, ...infer Tail extends string[]]
    ? Head extends `${infer Name}=${infer Value}`
      ? CheckName<Name> extends infer NameResult
        ? NameResult extends string
          ? NameResult
          : CheckValue<Value, Name> extends infer ValueResult
            ? ValueResult extends string
              ? ValueResult
              : Name extends Seen
                ? `duplicate cookie "${Name}"`
                : CheckPairs<Tail, Seen | Name>
            : never
        : never
      : `missing "=" in cookie pair "${Head}" — the Cookie header is "name=value" pairs separated by "; "`
    : true;

/**
 * The first problem found in a Cookie request-header string, or never when
 * it is valid.
 */
export type CookieHeaderIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? CheckPairs<SplitPairs<S>> extends infer Result
        ? Result extends string
          ? Result
          : never
        : never
      : CtlMessage;

export type IsValidCookieHeader<S extends string> =
  [CookieHeaderIssue<S>] extends [never] ? true : false;

/** Resolves to S when valid; otherwise to the error message. */
export type ValidCookieHeader<S extends string> =
  [CookieHeaderIssue<S>] extends [never] ? S : `✗ ${CookieHeaderIssue<S>}`;

type PairsToObject<Pairs extends string[]> =
  Pairs extends [infer Head extends string, ...infer Tail extends string[]]
    ? (Head extends `${infer Name}=${infer Value}` ? { [K in Name]: Unquote<Value> } : {}) &
        PairsToObject<Tail>
    : {};

/**
 * Parse a Cookie request-header literal into an exact object type:
 *
 *   ParseCookieHeader<"session=abc; theme=dark">
 *   // { session: "abc"; theme: "dark" }
 */
export type ParseCookieHeader<S extends string> =
  string extends S ? Record<string, string> : Prettify<PairsToObject<SplitPairs<S>>>;
