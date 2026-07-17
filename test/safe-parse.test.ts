import { describe, expect, it } from 'vitest';
import {
  safeParseCookieHeader,
  safeParseSetCookie,
  safeSerializeSetCookie,
} from '../src/index.js';

declare const dynamic: string;

describe('safeParseSetCookie', () => {
  it('returns ok with the parsed value', () => {
    const r = safeParseSetCookie('id=a3f; Path=/; Secure; Max-Age=3600');
    expect(r).toEqual({
      ok: true,
      value: { name: 'id', value: 'a3f', path: '/', secure: true, maxAge: 3600 },
    });
    if (r.ok) {
      // literal input → exact types survive the Result wrapper
      const _name: 'id' = r.value.name;
      const _maxAge: 3600 = r.value.maxAge;
    }
  });

  it('returns a coded error instead of throwing', () => {
    const r = safeParseSetCookie('id=1; SameSite=None' as string);
    expect(r).toEqual({
      ok: false,
      error: {
        code: 'samesite-none-requires-secure',
        message:
          'SameSite=None requires Secure — browsers reject SameSite=None cookies without it',
      },
    });
  });

  it('never throws on garbage', () => {
    expect(safeParseSetCookie('').ok).toBe(false);
    expect(safeParseSetCookie('a=b\r\nX: y').ok).toBe(false);
  });
});

describe('safeParseCookieHeader', () => {
  it('parses valid headers', () => {
    expect(safeParseCookieHeader('session=abc; theme=dark')).toEqual({
      ok: true,
      value: { session: 'abc', theme: 'dark' },
    });
  });

  it('reports duplicates with a code', () => {
    const r = safeParseCookieHeader('a=1; a=2' as string);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.message).toBe('duplicate cookie "a"');
      expect(r.error.code).toMatch(/duplicate/);
    }
  });
});

describe('safeSerializeSetCookie', () => {
  it('builds valid strings', () => {
    expect(safeSerializeSetCookie({ name: 'sid', value: 'x', path: '/', secure: true })).toEqual({
      ok: true,
      value: 'sid=x; Path=/; Secure',
    });
  });

  it('returns the issue for invalid dynamic inits', () => {
    const r = safeSerializeSetCookie({ name: 'bad name', value: 'x' });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.message).toContain('invalid character " " in cookie name');
  });
});
