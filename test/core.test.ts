import { describe, expect, it } from 'vitest';
import {
  strictCacheControl,
  strictHeaders,
  strictResponse,
  strictSetCookie,
  validateHeaderName,
  validateHeaderValue,
} from '../src/index.js';

describe('runtime validateHeaderValue', () => {
  it('dispatches by lowercased name', () => {
    expect(validateHeaderValue('SET-COOKIE', 'id=1; Secure')).toEqual({ ok: true });
    expect(validateHeaderValue('Cookie', 'a=1; b=2')).toEqual({ ok: true });
    expect(validateHeaderValue('Cookie', 'a=1; a=2')).toMatchObject({
      ok: false,
      error: { message: 'duplicate cookie "a"' },
    });
    expect(validateHeaderValue('set-cookie', 'id=1; SameSite=None')).toMatchObject({
      ok: false,
      error: { message: 'SameSite=None requires Secure — browsers reject SameSite=None cookies without it' },
    });
    expect(validateHeaderValue('X-Custom', 'anything; goes')).toEqual({ ok: true });
  });

  it('rejects control characters in any value — header injection', () => {
    const ctl = { ok: false, error: { code: 'control-character', message: 'value must not contain control characters — header-injection risk' } };
    expect(validateHeaderValue('X-Custom', 'evil\r\nSet-Cookie: pwned=1')).toEqual(ctl);
    expect(validateHeaderValue('Set-Cookie', 'a=b\r\nX: y')).toEqual(ctl);
    expect(validateHeaderValue('Set-Cookie', 'a=b\u0000')).toEqual(ctl);
    expect(validateHeaderValue('X-Custom', 'a\tb')).toEqual({ ok: true });
    expect(validateHeaderValue('Set-Cookie', 'a=b\tc')).toEqual(ctl);
  });

  it('validates header names', () => {
    expect(validateHeaderName('X-Total-Count')).toEqual({ ok: true });
    expect(validateHeaderName('Cache Control')).toMatchObject({
      ok: false,
      error: { message: 'invalid character " " in header name "Cache Control"' },
    });
    expect(validateHeaderName('')).toMatchObject({
      ok: false,
      error: { message: 'header name must not be empty' },
    });
  });
});

describe('strictHeaders runtime', () => {
  it('returns the record when valid', () => {
    const h = { 'Content-Type': 'text/plain', 'X-N': '1' };
    expect(strictHeaders(h)).toBe(h);
  });

  it('throws on invalid dynamic values with the grammar message', () => {
    const bad: Record<string, string> = { 'Set-Cookie': 'id=1; SameSite=None' };
    expect(() => strictHeaders(bad)).toThrowError(
      'Set-Cookie: SameSite=None requires Secure — browsers reject SameSite=None cookies without it',
    );
  });
});

describe('granular functions enforce at runtime (the last mile)', () => {
  it('return valid values unchanged', () => {
    expect(strictSetCookie('id=1; Secure')).toBe('id=1; Secure');
    expect(strictCacheControl('private, max-age=60')).toBe('private, max-age=60');
  });

  it('throw on invalid dynamic strings with the type-level message', () => {
    const dynamic: string = 'id=1; SameSite=None';
    expect(() => strictSetCookie(dynamic)).toThrowError(
      'Set-Cookie: SameSite=None requires Secure — browsers reject SameSite=None cookies without it',
    );
    const cc: string = 'no-store, max-age=3600';
    expect(() => strictCacheControl(cc)).toThrowError(
      'Cache-Control: "no-store" contradicts "max-age" — no-store forbids caching entirely',
    );
  });
});

describe('strictResponse runtime', () => {
  it('builds a real Response', async () => {
    const res = strictResponse('hello', {
      status: 201,
      headers: { 'Content-Type': 'text/plain' },
    });
    expect(res).toBeInstanceOf(Response);
    expect(res.status).toBe(201);
    expect(res.headers.get('content-type')).toBe('text/plain');
    expect(await res.text()).toBe('hello');
  });

  it('mirrors the cross-checks at runtime for dynamic inputs', () => {
    const status = 301 as number;
    expect(() => strictResponse(null, { status })).toThrowError(
      'status 301 is a redirect — a Location header is required',
    );

    const headers: Record<string, string> = {
      'Cache-Control': 'public, max-age=600',
      'Set-Cookie': 'id=1; Secure',
    };
    expect(() => strictResponse('ok', { headers })).toThrowError(
      /publicly-cacheable response/,
    );

    const cors: Record<string, string> = {
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Origin': '*',
    };
    expect(() => strictResponse('ok', { headers: cors })).toThrowError(
      /browsers reject "\*" with credentials/,
    );
  });

  it('accepts a redirect with Location', () => {
    const res = strictResponse(null, { status: 302, headers: { Location: '/next' } });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/next');
  });
});
