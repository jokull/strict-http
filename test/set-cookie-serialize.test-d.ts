import { expectTypeOf } from 'vitest';
import { serializeSetCookie } from '../src/index.js';
import type { SerializeSetCookie } from '../src/index.js';

// ===========================================================================
// SerializeSetCookie — exact literal strings in canonical attribute order:
// Domain, Path, Expires, Max-Age, Secure, HttpOnly, SameSite, Priority, Partitioned
// ===========================================================================

// bare pair
expectTypeOf<SerializeSetCookie<{ name: 'sid'; value: 'x' }>>().toEqualTypeOf<'sid=x'>();

// small subset from the demo
expectTypeOf<
  SerializeSetCookie<{ name: 'sid'; value: 'x'; path: '/'; secure: true }>
>().toEqualTypeOf<'sid=x; Path=/; Secure'>();

// kitchen sink in canonical order — note fields declared out of order still
// serialize in canonical order
expectTypeOf<
  SerializeSetCookie<{
    partitioned: true;
    priority: 'High';
    sameSite: 'Lax';
    httpOnly: true;
    secure: true;
    maxAge: 3600;
    expires: 'Wed, 21 Oct 2026 07:28:00 GMT';
    path: '/';
    domain: 'example.com';
    name: 'id';
    value: 'a';
  }>
>().toEqualTypeOf<'id=a; Domain=example.com; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Secure; HttpOnly; SameSite=Lax; Priority=High; Partitioned'>();

// maxAge numeric literal renders in the string
expectTypeOf<
  SerializeSetCookie<{ name: 'id'; value: 'a'; maxAge: 0 }>
>().toEqualTypeOf<'id=a; Max-Age=0'>();

// secure: false and httpOnly: false omit the flag
expectTypeOf<
  SerializeSetCookie<{ name: 'id'; value: 'a'; secure: false }>
>().toEqualTypeOf<'id=a'>();

// ===========================================================================
// serializeSetCookie runtime helper — exact return type for valid inits
// ===========================================================================

const s = serializeSetCookie({ name: 'sid', value: 'x', path: '/', secure: true });
expectTypeOf(s).toEqualTypeOf<'sid=x; Path=/; Secure'>();

const secure = serializeSetCookie({ name: 'a', value: 'b', secure: true, sameSite: 'None' });
expectTypeOf(secure).toEqualTypeOf<'a=b; Secure; SameSite=None'>();

// ===========================================================================
// CookieInitIssue — bad inits are rejected at the call site
// ===========================================================================

// @ts-expect-error space in name serializes to an invalid Set-Cookie string
serializeSetCookie({ name: 'a b', value: 'x' });

// @ts-expect-error SameSite=None without secure: true is rejected by the cross-check
serializeSetCookie({ name: 'sid', value: 'x', sameSite: 'None' });

// @ts-expect-error Partitioned (partitioned: true) without secure: true is rejected
serializeSetCookie({ name: 'sid', value: 'x', partitioned: true });

// @ts-expect-error __Host- prefix without Path=/ is rejected
serializeSetCookie({ name: '__Host-id', value: '1', secure: true });

// @ts-expect-error bad Expires string is rejected
serializeSetCookie({ name: 'id', value: 'a', expires: 'tomorrow' });
