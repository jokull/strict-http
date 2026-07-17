/**
 * Type-only helpers for retrofitting Set-Cookie validation onto a Headers
 * object (Fetch API, undici, workers — anything shaped like it):
 *
 *   import type { WithTypedSetCookie } from 'cookie-ts-const/headers';
 *
 *   const headers = new Headers() as WithTypedSetCookie<Headers>;
 *   headers.append('Set-Cookie', 'id=1; SameSite=None');
 *   // ✗ SameSite=None requires Secure — …
 *
 * Why a cast type instead of a global `declare global` augmentation: merged
 * overloads can never hard-fail, because overload resolution falls through
 * to the built-in `append(name: string, value: string)` signature when the
 * stricter one rejects. This type *removes* append/set and replaces them
 * with single signatures whose value type is conditional on the header
 * name — nothing to fall through to.
 *
 * Header names are case-insensitive, so 'set-cookie' and 'SET-COOKIE' are
 * validated too. Non-literal names and values fall back to plain strings.
 */
import type { ValidSetCookie } from './grammars/set-cookie.js';

type SetCookieValue<N extends string, V extends string> =
  Lowercase<N> extends 'set-cookie' ? ValidSetCookie<V> : unknown;

export type WithTypedSetCookie<H> = Omit<H, 'append' | 'set'> & {
  append<const N extends string, const V extends string>(
    name: N,
    value: V & SetCookieValue<N, V>,
  ): void;
  set<const N extends string, const V extends string>(
    name: N,
    value: V & SetCookieValue<N, V>,
  ): void;
};

/** Identity cast — sugar for `headers as WithTypedSetCookie<Headers>`. */
export function withTypedSetCookie<H>(headers: H): WithTypedSetCookie<H> {
  return headers as WithTypedSetCookie<H>;
}
