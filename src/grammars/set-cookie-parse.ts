import type { Prettify, SplitSemi, StripLeadingSpace, Unquote } from '../internal.js';
import type { PriorityValue, SameSiteValue } from './set-cookie.js';

/** Widened shape returned when the input is a plain (non-literal) string. */
export interface SetCookieRecord {
  name: string;
  value: string;
  expires?: string;
  maxAge?: number;
  domain?: string;
  path?: string;
  secure?: boolean;
  httpOnly?: boolean;
  partitioned?: boolean;
  sameSite?: SameSiteValue;
  priority?: PriorityValue;
}

type AttrField<A extends string> =
  A extends 'Secure' ? { secure: true }
    : A extends 'HttpOnly' ? { httpOnly: true }
      : A extends 'Partitioned' ? { partitioned: true }
        : A extends `Max-Age=${infer N extends number}` ? { maxAge: N }
          : A extends `Expires=${infer D}` ? { expires: D }
            : A extends `Domain=${infer D}` ? { domain: D }
              : A extends `Path=${infer P}` ? { path: P }
                : A extends `SameSite=${infer V extends SameSiteValue}` ? { sameSite: V }
                  : A extends `Priority=${infer V extends PriorityValue}` ? { priority: V }
                    : {};

type ParseAttrs<Attrs extends string[]> =
  Attrs extends [infer Head extends string, ...infer Tail extends string[]]
    ? AttrField<Head> & ParseAttrs<Tail>
    : {};

/**
 * Parse a Set-Cookie string literal into an exact object type:
 *
 *   ParseSetCookie<"id=a3f; Path=/; Secure; Max-Age=3600">
 *   // { name: "id"; value: "a3f"; path: "/"; secure: true; maxAge: 3600 }
 */
export type ParseSetCookie<S extends string> =
  string extends S
    ? SetCookieRecord
    : SplitSemi<S> extends [infer Pair extends string, ...infer RawAttrs extends string[]]
      ? Pair extends `${infer Name}=${infer Value}`
        ? Prettify<{ name: Name; value: Unquote<Value> } & ParseAttrs<StripLeadingSpace<RawAttrs>>>
        : never
      : never;
