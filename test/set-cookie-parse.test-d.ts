import { expectTypeOf } from 'vitest';
import type {
  ParseCookieHeader,
  ParseSetCookie,
  SetCookieRecord,
} from '../src/index.js';

// ===========================================================================
// ParseSetCookie — exact object shapes with literal fields
// ===========================================================================

// kitchen sink: every attribute, maxAge as numeric literal, canonical fields
expectTypeOf<
  ParseSetCookie<'__Secure-id=a3f; Domain=example.com; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Secure; HttpOnly; SameSite=Lax; Priority=High; Partitioned'>
>().toEqualTypeOf<{
  name: '__Secure-id';
  value: 'a3f';
  domain: 'example.com';
  path: '/';
  expires: 'Wed, 21 Oct 2026 07:28:00 GMT';
  maxAge: 3600;
  secure: true;
  httpOnly: true;
  sameSite: 'Lax';
  priority: 'High';
  partitioned: true;
}>();

// bare pair
expectTypeOf<ParseSetCookie<'id=a3f'>>().toEqualTypeOf<{ name: 'id'; value: 'a3f' }>();

// maxAge is a numeric literal, not a string
expectTypeOf<ParseSetCookie<'id=a; Max-Age=3600'>>().toEqualTypeOf<{
  name: 'id';
  value: 'a';
  maxAge: 3600;
}>();

// quoted value is unquoted in the parsed type
expectTypeOf<ParseSetCookie<'a="quoted"'>>().toEqualTypeOf<{ name: 'a'; value: 'quoted' }>();

// a moderate subset
expectTypeOf<
  ParseSetCookie<'sid=x; Domain=example.com; SameSite=Strict'>
>().toEqualTypeOf<{
  name: 'sid';
  value: 'x';
  domain: 'example.com';
  sameSite: 'Strict';
}>();

// ===========================================================================
// ParseCookieHeader — exact object shapes
// ===========================================================================

expectTypeOf<ParseCookieHeader<'session=abc; theme=dark'>>().toEqualTypeOf<{
  session: 'abc';
  theme: 'dark';
}>();

expectTypeOf<ParseCookieHeader<'session=abc; theme=dark; locale=en'>>().toEqualTypeOf<{
  session: 'abc';
  theme: 'dark';
  locale: 'en';
}>();

// quoted values are unquoted
expectTypeOf<ParseCookieHeader<'a="q"'>>().toEqualTypeOf<{ a: 'q' }>();

// ===========================================================================
// Wide strings degrade to the widened record shapes
// ===========================================================================

expectTypeOf<ParseSetCookie<string>>().toEqualTypeOf<SetCookieRecord>();
expectTypeOf<ParseCookieHeader<string>>().toEqualTypeOf<Record<string, string>>();
