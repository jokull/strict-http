import { describe, expectTypeOf, it } from 'vitest';
import { strictHeaders, strictResponse, strictSetCookie } from '../src/index.js';
import type { HeaderNameIssue, HeaderValueIssue } from '../src/index.js';

declare const dynamic: string;

describe('HeaderValueIssue dispatch', () => {
  it('routes by lowercased header name', () => {
    expectTypeOf<HeaderValueIssue<'Set-Cookie', 'id=1; Secure'>>().toEqualTypeOf<never>();
    expectTypeOf<HeaderValueIssue<'set-cookie', 'id=1; SameSite=None'>>().toEqualTypeOf<
      'SameSite=None requires Secure — browsers reject SameSite=None cookies without it'
    >();
    // unregistered headers never error
    expectTypeOf<HeaderValueIssue<'X-Custom', 'anything; goes'>>().toEqualTypeOf<never>();
    // wide values pass
    expectTypeOf<HeaderValueIssue<'Set-Cookie', string>>().toEqualTypeOf<never>();
  });

  it('rejects control characters in any value — header injection', () => {
    expectTypeOf<HeaderValueIssue<'X-Custom', 'evil\r\nSet-Cookie: pwned=1'>>().toEqualTypeOf<
      'value must not contain control characters — header-injection risk'
    >();
    expectTypeOf<HeaderValueIssue<'Set-Cookie', 'a=b\r\nX: y'>>().toEqualTypeOf<
      'value must not contain control characters — header-injection risk'
    >();
    // HTAB is legal in unregistered field-values (RFC 9110)…
    expectTypeOf<HeaderValueIssue<'X-Custom', 'a\tb'>>().toEqualTypeOf<never>();
    // …but not inside cookie grammar values
    expectTypeOf<HeaderValueIssue<'Set-Cookie', 'a=b\tc'>>().toEqualTypeOf<
      'value must not contain control characters — header-injection risk'
    >();
  });

  it('checks header names as tokens', () => {
    expectTypeOf<HeaderNameIssue<'X-Total-Count'>>().toEqualTypeOf<never>();
    expectTypeOf<HeaderNameIssue<'Cache Control'>>().toEqualTypeOf<
      'invalid character " " in header name "Cache Control"'
    >();
  });
});

describe('strictHeaders', () => {
  it('accepts valid records and preserves the literal type', () => {
    const h = strictHeaders({
      'Content-Type': 'application/json',
      'Set-Cookie': 'id=1; Secure; HttpOnly',
      'X-Custom': 'unregistered headers pass',
    });
    expectTypeOf(h['Set-Cookie']).toEqualTypeOf<'id=1; Secure; HttpOnly'>();
  });

  it('rejects invalid values on the exact property', () => {
    // @ts-expect-error SameSite=None requires Secure
    strictHeaders({ 'Set-Cookie': 'id=1; SameSite=None' });
    // @ts-expect-error space in header name
    strictHeaders({ 'Bad Name': 'x' });
  });

  it('lets dynamic values through to the runtime check', () => {
    strictHeaders({ 'Set-Cookie': dynamic });
  });
});

describe('strictResponse cross-checks', () => {
  it('accepts coherent responses', () => {
    strictResponse('ok', { status: 200, headers: { 'Cache-Control': 'no-store' } });
    strictResponse(null, { status: 204 });
    strictResponse(null, { status: 302, headers: { Location: '/next' } });
    strictResponse('ok', {
      headers: { 'Cache-Control': 'private, max-age=60', 'Set-Cookie': 'id=1; Secure' },
    });
  });

  it('rejects redirects without Location', () => {
    // @ts-expect-error 301 requires a Location header
    strictResponse(null, { status: 301, headers: { 'Cache-Control': 'no-store' } });
  });

  it('rejects bodies on null-body statuses', () => {
    // @ts-expect-error 204 must have a null body
    strictResponse('content', { status: 204 });
  });

  it('rejects Set-Cookie on publicly-cacheable responses', () => {
    strictResponse('ok', {
      // @ts-expect-error public + Set-Cookie
      headers: { 'Cache-Control': 'public, max-age=600', 'Set-Cookie': 'id=1; Secure' },
    });
  });

  it('rejects credentials with wildcard origin', () => {
    strictResponse('ok', {
      // @ts-expect-error ACAC true + ACAO *
      headers: {
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Allow-Origin': '*',
      },
    });
  });
});

describe('granular identity functions', () => {
  it('return the literal', () => {
    expectTypeOf(strictSetCookie('theme=dark; Max-Age=31536000')).toEqualTypeOf<
      'theme=dark; Max-Age=31536000'
    >();
    // @ts-expect-error duplicate attribute
    strictSetCookie('id=1; Secure; Secure');
    // dynamic passes (compile-time-only tier)
    strictSetCookie(dynamic);
  });
});
