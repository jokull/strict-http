import { expectTypeOf } from 'vitest';
import { strictSetCookie } from '../src/index.js';
import type { IsValidSetCookie, SetCookieIssue } from '../src/index.js';

// ===========================================================================
// VALID Set-Cookie strings — IsValidSetCookie<S> is true, SetCookieIssue never
// ===========================================================================

// bare name=value pair
expectTypeOf<IsValidSetCookie<'a=b'>>().toEqualTypeOf<true>();

// each attribute individually --------------------------------------------------
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Max-Age=3600'>>().toEqualTypeOf<true>(); // positive
expectTypeOf<IsValidSetCookie<'a=b; Max-Age=-1'>>().toEqualTypeOf<true>(); // negative
expectTypeOf<IsValidSetCookie<'a=b; Max-Age=0'>>().toEqualTypeOf<true>(); // zero
expectTypeOf<IsValidSetCookie<'a=b; Domain=example.com'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Path=/'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Path=/deep/path'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Secure'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; HttpOnly'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Secure; Partitioned'>>().toEqualTypeOf<true>(); // Partitioned WITH Secure
expectTypeOf<IsValidSetCookie<'a=b; SameSite=Strict'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; SameSite=Lax'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Secure; SameSite=None'>>().toEqualTypeOf<true>(); // SameSite=None WITH Secure
expectTypeOf<IsValidSetCookie<'a=b; Priority=Low'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Priority=Medium'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Priority=High'>>().toEqualTypeOf<true>();

// all-attributes kitchen sink
expectTypeOf<
  IsValidSetCookie<'__Secure-id=a3f; Domain=example.com; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Secure; HttpOnly; SameSite=Lax; Priority=High; Partitioned'>
>().toEqualTypeOf<true>();

// prefixes
expectTypeOf<IsValidSetCookie<'__Secure-id=1; Secure'>>().toEqualTypeOf<true>(); // __Secure- WITH Secure
expectTypeOf<IsValidSetCookie<'__Host-id=1; Secure; Path=/'>>().toEqualTypeOf<true>(); // __Host- WITH Secure+Path=/

// value shapes
expectTypeOf<IsValidSetCookie<'a="quoted"'>>().toEqualTypeOf<true>(); // quoted value
expectTypeOf<IsValidSetCookie<'jwt=header.payload.sig==; Path=/'>>().toEqualTypeOf<true>(); // '=' and '.' in value
expectTypeOf<IsValidSetCookie<'a='>>().toEqualTypeOf<true>(); // empty value

// name with token symbols
expectTypeOf<IsValidSetCookie<'a.b-c_d=1'>>().toEqualTypeOf<true>();

// every weekday in Expires
expectTypeOf<IsValidSetCookie<'a=b; Expires=Mon, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Tue, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Thu, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Fri, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Sat, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Sun, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();

// a few months in Expires
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 21 Jan 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 21 Jun 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 21 Dec 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();

// strictSetCookie accepts the valid literals at the call site
strictSetCookie('session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax');
strictSetCookie('__Host-id=1; Secure; Path=/');

// ===========================================================================
// INVALID Set-Cookie strings — IsValidSetCookie<S> is false
// ===========================================================================

expectTypeOf<IsValidSetCookie<'session'>>().toEqualTypeOf<false>(); // missing "="
expectTypeOf<IsValidSetCookie<'=b'>>().toEqualTypeOf<false>(); // empty name
expectTypeOf<IsValidSetCookie<'a b=c'>>().toEqualTypeOf<false>(); // space in name
expectTypeOf<IsValidSetCookie<'a@b=c'>>().toEqualTypeOf<false>(); // "@" in name
expectTypeOf<IsValidSetCookie<'a=b c'>>().toEqualTypeOf<false>(); // space in value
expectTypeOf<IsValidSetCookie<'a=b,c'>>().toEqualTypeOf<false>(); // comma in value
expectTypeOf<IsValidSetCookie<'a=b"c'>>().toEqualTypeOf<false>(); // double-quote in unquoted value

// bad Expires
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wes, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<false>(); // wrong weekday
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 1 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<false>(); // 1-digit day
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 21 Oct 2026 07:28:00'>>().toEqualTypeOf<false>(); // missing GMT
expectTypeOf<IsValidSetCookie<'a=b; Expires=Wed, 21-Oct-2015 07:28:00 GMT'>>().toEqualTypeOf<false>(); // dashes

// bad Max-Age
expectTypeOf<IsValidSetCookie<'a=b; Max-Age=1.5'>>().toEqualTypeOf<false>(); // float
expectTypeOf<IsValidSetCookie<'a=b; Max-Age=abc'>>().toEqualTypeOf<false>(); // non-numeric
expectTypeOf<IsValidSetCookie<'a=b; Max-Age='>>().toEqualTypeOf<false>(); // empty

// bad Domain
expectTypeOf<IsValidSetCookie<'a=b; Domain=.example.com'>>().toEqualTypeOf<false>(); // leading dot
expectTypeOf<IsValidSetCookie<'a=b; Domain=example.com/path'>>().toEqualTypeOf<false>(); // "/" in domain
expectTypeOf<IsValidSetCookie<'a=b; Domain='>>().toEqualTypeOf<false>(); // empty

// bad Path
expectTypeOf<IsValidSetCookie<'a=b; Path=foo'>>().toEqualTypeOf<false>(); // no leading "/"

// bad SameSite / Priority
expectTypeOf<IsValidSetCookie<'a=b; SameSite=none'>>().toEqualTypeOf<false>(); // lowercase value
expectTypeOf<IsValidSetCookie<'a=b; SameSite=Bogus'>>().toEqualTypeOf<false>();
expectTypeOf<IsValidSetCookie<'a=b; Priority=Urgent'>>().toEqualTypeOf<false>();

// attribute mistakes
expectTypeOf<IsValidSetCookie<'a=b; MaxAge=5'>>().toEqualTypeOf<false>(); // unknown attribute
expectTypeOf<IsValidSetCookie<'a=b; secure'>>().toEqualTypeOf<false>(); // lowercase attribute name
expectTypeOf<IsValidSetCookie<'a=b; Secure=true'>>().toEqualTypeOf<false>(); // flag takes no value
expectTypeOf<IsValidSetCookie<'a=b; Expires'>>().toEqualTypeOf<false>(); // attribute needs a value

// duplicates
expectTypeOf<IsValidSetCookie<'a=b; Secure; Secure'>>().toEqualTypeOf<false>(); // duplicate Secure
expectTypeOf<IsValidSetCookie<'a=b; Path=/; Path=/x'>>().toEqualTypeOf<false>(); // duplicate Path

// separator well-formedness
expectTypeOf<IsValidSetCookie<'a=b;Path=/'>>().toEqualTypeOf<false>(); // ";" without space
expectTypeOf<IsValidSetCookie<'a=b;  Path=/'>>().toEqualTypeOf<false>(); // ";  " double space
expectTypeOf<IsValidSetCookie<'a=b;'>>().toEqualTypeOf<false>(); // trailing ";"
expectTypeOf<IsValidSetCookie<'a=b; '>>().toEqualTypeOf<false>(); // trailing "; "

// cross-checks
expectTypeOf<IsValidSetCookie<'a=b; SameSite=None'>>().toEqualTypeOf<false>(); // SameSite=None without Secure
expectTypeOf<IsValidSetCookie<'a=b; Partitioned'>>().toEqualTypeOf<false>(); // Partitioned without Secure
expectTypeOf<IsValidSetCookie<'__Host-id=1; Secure'>>().toEqualTypeOf<false>(); // __Host- missing Path=/
expectTypeOf<IsValidSetCookie<'__Host-id=1; Secure; Path=/; Domain=example.com'>>().toEqualTypeOf<false>(); // __Host- with Domain
expectTypeOf<IsValidSetCookie<'__Host-id=1; Path=/'>>().toEqualTypeOf<false>(); // __Host- without Secure
expectTypeOf<IsValidSetCookie<'__Secure-id=1'>>().toEqualTypeOf<false>(); // __Secure- without Secure

// strictSetCookie rejects invalid literals at the call site
// @ts-expect-error missing "="
strictSetCookie('session');
// @ts-expect-error space in cookie name
strictSetCookie('my session=abc');
// @ts-expect-error canonical casing
strictSetCookie('id=a; samesite=Lax');
// @ts-expect-error SameSite=None requires Secure
strictSetCookie('id=a; SameSite=None');
// @ts-expect-error __Host- requires Path=/
strictSetCookie('__Host-id=1; Secure');

// ===========================================================================
// Exact issue messages — SetCookieIssue<S> has no "✗ " prefix
// ===========================================================================

expectTypeOf<SetCookieIssue<'session'>>().toEqualTypeOf<
  'missing "=" between cookie name and value — got "session"'
>();
expectTypeOf<SetCookieIssue<'=b'>>().toEqualTypeOf<'cookie name must not be empty'>();
expectTypeOf<SetCookieIssue<'a b=c'>>().toEqualTypeOf<
  'invalid character " " in cookie name "a b" — names are RFC 2616 tokens (letters, digits and ! # $ % & \' * + - . ^ _ ` | ~)'
>();
expectTypeOf<SetCookieIssue<'a=b c'>>().toEqualTypeOf<
  'invalid character " " in the value of cookie "a" — whitespace, DQUOTE, comma, semicolon and backslash must be percent-encoded (RFC 6265 cookie-octet)'
>();
expectTypeOf<SetCookieIssue<'a=b; Expires=tomorrow'>>().toEqualTypeOf<
  'Expires must be an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "tomorrow"'
>();
expectTypeOf<SetCookieIssue<'a=b; Max-Age=1.5'>>().toEqualTypeOf<
  'Max-Age must be an integer number of seconds — got "1.5"'
>();
expectTypeOf<SetCookieIssue<'a=b; Domain=.example.com'>>().toEqualTypeOf<
  'drop the leading dot — write "Domain=example.com" (RFC 6265 ignores it)'
>();
expectTypeOf<SetCookieIssue<'a=b; Path=foo'>>().toEqualTypeOf<
  'Path must start with "/" — got "foo"'
>();
expectTypeOf<SetCookieIssue<'a=b; SameSite=none'>>().toEqualTypeOf<
  'SameSite must be "Strict", "Lax" or "None" — got "none"'
>();
expectTypeOf<SetCookieIssue<'a=b; Priority=Urgent'>>().toEqualTypeOf<
  'Priority must be "Low", "Medium" or "High" — got "Urgent"'
>();
expectTypeOf<SetCookieIssue<'a=b; MaxAge=5'>>().toEqualTypeOf<
  'unknown attribute "MaxAge=5" — expected Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite, Priority or Partitioned'
>();
expectTypeOf<SetCookieIssue<'a=b; secure'>>().toEqualTypeOf<
  'attribute names use canonical casing — write "Secure", not "secure"'
>();
expectTypeOf<SetCookieIssue<'a=b; Secure=true'>>().toEqualTypeOf<
  '"Secure" is a boolean flag and takes no value — write just "Secure"'
>();
expectTypeOf<SetCookieIssue<'a=b; Expires'>>().toEqualTypeOf<
  '"Expires" requires a value — write "Expires=…"'
>();
expectTypeOf<SetCookieIssue<'a=b; Secure; Secure'>>().toEqualTypeOf<
  'duplicate attribute "Secure"'
>();
expectTypeOf<SetCookieIssue<'a=b;Path=/'>>().toEqualTypeOf<
  'attributes are separated by "; " (semicolon + space) — found ";Path=/"'
>();
expectTypeOf<SetCookieIssue<'a=b;  Path=/'>>().toEqualTypeOf<
  'attributes are separated by exactly "; " (one space) — extra whitespace before " Path=/"'
>();
expectTypeOf<SetCookieIssue<'a=b;'>>().toEqualTypeOf<'empty attribute — remove the doubled ";"'>();
expectTypeOf<SetCookieIssue<'a=b; '>>().toEqualTypeOf<'empty attribute — remove the stray ";"'>();
expectTypeOf<SetCookieIssue<'a=b; SameSite=None'>>().toEqualTypeOf<
  'SameSite=None requires Secure — browsers reject SameSite=None cookies without it'
>();
expectTypeOf<SetCookieIssue<'a=b; Partitioned'>>().toEqualTypeOf<
  'Partitioned (CHIPS) cookies require Secure'
>();
expectTypeOf<SetCookieIssue<'__Host-id=1; Secure'>>().toEqualTypeOf<
  '"__Host-" cookies require exactly "Path=/"'
>();
expectTypeOf<SetCookieIssue<'__Host-id=1; Path=/'>>().toEqualTypeOf<'"__Host-" cookies require Secure'>();
expectTypeOf<SetCookieIssue<'__Host-id=1; Secure; Path=/; Domain=example.com'>>().toEqualTypeOf<
  '"__Host-" cookies must not set Domain'
>();
expectTypeOf<SetCookieIssue<'__Secure-id=1'>>().toEqualTypeOf<'"__Secure-" cookies require Secure'>();

// ===========================================================================
// Wide strings pass through
// ===========================================================================

expectTypeOf<IsValidSetCookie<string>>().toEqualTypeOf<true>();
expectTypeOf<SetCookieIssue<string>>().toEqualTypeOf<never>();
