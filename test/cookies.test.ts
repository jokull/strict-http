import { describe, expect, it } from 'vitest';
import {
  getCookie,
  parseCookieHeader,
  parseSetCookie,
  serializeSetCookie,
  strictSetCookie,
} from '../src/index.js';

describe('parseSetCookie', () => {
  it('parses a kitchen-sink Set-Cookie string into the correct object', () => {
    const parsed = parseSetCookie(
      '__Secure-id=a3f; Domain=example.com; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Secure; HttpOnly; SameSite=Lax; Priority=High; Partitioned',
    );
    expect(parsed).toEqual({
      name: '__Secure-id',
      value: 'a3f',
      domain: 'example.com',
      path: '/',
      expires: 'Wed, 21 Oct 2026 07:28:00 GMT',
      maxAge: 3600,
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      priority: 'High',
      partitioned: true,
    });
  });

  it('parses a bare pair', () => {
    expect(parseSetCookie('id=a3f')).toEqual({ name: 'id', value: 'a3f' });
  });

  it('parses Max-Age into a number', () => {
    const parsed = parseSetCookie('id=a; Max-Age=3600');
    expect(parsed.maxAge).toBe(3600);
    expect(typeof parsed.maxAge).toBe('number');
  });

  it('unquotes a quoted value at runtime', () => {
    expect(parseSetCookie('a="quoted"').value).toBe('quoted');
  });

  it('keeps "=" and "." inside values intact', () => {
    const parsed = parseSetCookie('jwt=header.payload.sig==; Path=/');
    expect(parsed.value).toBe('header.payload.sig==');
    expect(parsed.path).toBe('/');
  });
});

describe('serializeSetCookie', () => {
  it('serializes in canonical attribute order', () => {
    const str = serializeSetCookie({
      name: 'id',
      value: 'a',
      domain: 'example.com',
      path: '/',
      expires: 'Wed, 21 Oct 2026 07:28:00 GMT',
      maxAge: 3600,
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      priority: 'High',
      partitioned: true,
    });
    expect(str).toBe(
      'id=a; Domain=example.com; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Secure; HttpOnly; SameSite=Lax; Priority=High; Partitioned',
    );
  });

  it('round-trips with parseSetCookie', () => {
    const str = serializeSetCookie({
      name: 'sid',
      value: 'x',
      path: '/',
      secure: true,
      sameSite: 'Lax',
      maxAge: 3600,
    });
    expect(str).toBe('sid=x; Path=/; Max-Age=3600; Secure; SameSite=Lax');
    expect(parseSetCookie(str)).toEqual({
      name: 'sid',
      value: 'x',
      path: '/',
      secure: true,
      sameSite: 'Lax',
      maxAge: 3600,
    });
  });
});

describe('parseCookieHeader', () => {
  it('parses a Cookie request header into an object', () => {
    expect(parseCookieHeader('session=abc; theme=dark; locale=en')).toEqual({
      session: 'abc',
      theme: 'dark',
      locale: 'en',
    });
  });

  it('unquotes quoted values', () => {
    expect(parseCookieHeader('a="q"; b=plain')).toEqual({ a: 'q', b: 'plain' });
  });
});

describe('getCookie', () => {
  it('looks up a single cookie value', () => {
    expect(getCookie('session=abc; theme=dark; locale=en', 'theme')).toBe('dark');
  });

  it('returns the first pair value', () => {
    expect(getCookie('session=abc; theme=dark', 'session')).toBe('abc');
  });
});

describe('strictSetCookie', () => {
  it('is an identity function that returns its argument', () => {
    expect(strictSetCookie('session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax')).toBe(
      'session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax',
    );
  });
});
