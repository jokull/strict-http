import { describe, expect, it } from 'vitest';
import { validateCacheControl } from '../src/grammars/cache-control.runtime.js';

const issue = (v: string): string | null => {
  const r = validateCacheControl(v);
  return r.ok ? null : r.error.message;
};

const code = (v: string): string | null => {
  const r = validateCacheControl(v);
  return r.ok ? null : r.error.code;
};

describe('validateCacheControl — valid values', () => {
  it('accepts each flag directive', () => {
    for (const flag of [
      'public',
      'private',
      'no-cache',
      'no-store',
      'no-transform',
      'must-revalidate',
      'proxy-revalidate',
      'must-understand',
      'immutable',
    ]) {
      expect(validateCacheControl(flag)).toEqual({ ok: true });
    }
  });

  it('accepts each valued directive', () => {
    expect(validateCacheControl('max-age=0')).toEqual({ ok: true });
    expect(validateCacheControl('s-maxage=600')).toEqual({ ok: true });
    expect(validateCacheControl('stale-while-revalidate=10')).toEqual({ ok: true });
    expect(validateCacheControl('stale-if-error=86400')).toEqual({ ok: true });
  });

  it('accepts realistic combinations', () => {
    expect(validateCacheControl('public, max-age=31536000, immutable')).toEqual({ ok: true });
    expect(validateCacheControl('private, no-cache')).toEqual({ ok: true });
    expect(validateCacheControl('max-age=0, must-revalidate')).toEqual({ ok: true });
    expect(validateCacheControl('public, s-maxage=600, stale-while-revalidate=30')).toEqual({
      ok: true,
    });
  });
});

describe('validateCacheControl — separator & structural errors', () => {
  it('rejects empty input', () => {
    expect(issue('')).toBe('Cache-Control must contain at least one directive');
  });

  it('rejects comma without a following space (shows the offending piece)', () => {
    expect(issue('public,private')).toBe(
      'directives are separated by ", " (comma + space) — found ",private"',
    );
  });

  it('rejects a doubled comma (empty directive)', () => {
    expect(issue('public,, private')).toBe('empty directive — remove the doubled ","');
  });

  it('rejects a stray comma+space (empty directive)', () => {
    expect(issue('public, , private')).toBe('empty directive — remove the stray ","');
  });

  it('rejects a trailing comma+space', () => {
    expect(issue('public, ')).toBe('empty directive — remove the stray ","');
  });

  it('rejects a leading comma', () => {
    expect(issue(',public')).toBe('empty directive — remove the leading ","');
  });

  it('rejects leading whitespace on the first directive', () => {
    expect(issue(' public')).toBe('unexpected leading whitespace in " public"');
  });

  it('rejects extra whitespace between directives', () => {
    expect(issue('public,  private')).toBe(
      'directives are separated by exactly ", " (one space) — extra whitespace before " private"',
    );
  });
});

describe('validateCacheControl — per-directive errors', () => {
  it('flags wrong casing with the canonical form', () => {
    expect(issue('Public')).toBe(
      'directive names use canonical (lowercase) casing — write "public", not "Public"',
    );
    expect(issue('Max-Age=3')).toBe(
      'directive names use canonical (lowercase) casing — write "max-age", not "Max-Age"',
    );
    expect(issue('No-Store')).toBe(
      'directive names use canonical (lowercase) casing — write "no-store", not "No-Store"',
    );
  });

  it('flags a canonical-cased flag given a value', () => {
    expect(issue('public=5')).toBe(
      '"public" is a flag directive and takes no value — write just "public"',
    );
    expect(issue('immutable=1')).toBe(
      '"immutable" is a flag directive and takes no value — write just "immutable"',
    );
  });

  it('flags a canonical-cased valued directive missing its value', () => {
    expect(issue('max-age')).toBe('"max-age" requires a value — write "max-age=…"');
    expect(issue('s-maxage')).toBe('"s-maxage" requires a value — write "s-maxage=…"');
  });

  it('rejects bad values and shows them', () => {
    expect(issue('max-age=-5')).toBe(
      'max-age must be a non-negative integer number of seconds — got "-5"',
    );
    expect(issue('max-age=3.5')).toBe(
      'max-age must be a non-negative integer number of seconds — got "3.5"',
    );
    expect(issue('s-maxage=')).toBe(
      's-maxage must be a non-negative integer number of seconds — got ""',
    );
    expect(issue('stale-if-error=+1')).toBe(
      'stale-if-error must be a non-negative integer number of seconds — got "+1"',
    );
  });

  it('rejects an unknown directive with the valid set', () => {
    expect(issue('foobar')).toBe(
      'unknown directive "foobar" — expected one of: public, private, no-cache, no-store, no-transform, must-revalidate, proxy-revalidate, must-understand, immutable, max-age, s-maxage, stale-while-revalidate, stale-if-error',
    );
  });

  it('rejects a duplicate directive by canonical key', () => {
    expect(issue('public, public')).toBe('duplicate directive "public"');
    expect(issue('max-age=1, max-age=2')).toBe('duplicate directive "max-age"');
  });
});

describe('validateCacheControl — cross-directive rules', () => {
  it('no-store contradicts the first present co-directive in order', () => {
    expect(issue('no-store, max-age=0')).toBe(
      '"no-store" contradicts "max-age" — no-store forbids caching entirely',
    );
    // max-age not present → next in order is public
    expect(issue('no-store, public')).toBe(
      '"no-store" contradicts "public" — no-store forbids caching entirely',
    );
    expect(issue('no-store, no-cache')).toBe(
      '"no-store" contradicts "no-cache" — no-store forbids caching entirely',
    );
  });

  it('public and private are mutually exclusive', () => {
    expect(issue('public, private')).toBe('"public" and "private" are mutually exclusive');
  });

  it('no-cache contradicts immutable', () => {
    expect(issue('no-cache, immutable')).toBe(
      '"no-cache" contradicts "immutable" — no-cache forces revalidation on every use',
    );
  });

  it('s-maxage has no effect with private', () => {
    expect(issue('private, s-maxage=60')).toBe(
      '"s-maxage" has no effect with "private" — s-maxage only applies to shared caches',
    );
  });

  it('checks cross rules only after per-directive checks', () => {
    // bad value wins over the public/private contradiction
    expect(issue('public, private, max-age=x')).toBe(
      'max-age must be a non-negative integer number of seconds — got "x"',
    );
  });
});

describe('validateCacheControl — control characters', () => {
  const CTL = 'value must not contain control characters — header-injection risk';

  it('rejects CR/LF (header injection), before any grammar rule', () => {
    expect(validateCacheControl('no-store\r\nX: y')).toMatchObject({
      ok: false,
      error: { message: CTL },
    });
  });

  it('rejects a bare CR and a bare LF', () => {
    expect(validateCacheControl('no-store\r')).toMatchObject({ ok: false, error: { message: CTL } });
    expect(validateCacheControl('no-store\n')).toMatchObject({ ok: false, error: { message: CTL } });
  });

  it('rejects a tab (strict grammar form disallows HTAB)', () => {
    expect(validateCacheControl('no-store\t')).toMatchObject({ ok: false, error: { message: CTL } });
  });
});

// ── type/runtime parity: identical messages returned at runtime ─────────────

describe('type-level ↔ runtime parity (exact messages)', () => {
  const parity: Array<[string, string]> = [
    ['Public', 'directive names use canonical (lowercase) casing — write "public", not "Public"'],
    [
      'Max-Age=3',
      'directive names use canonical (lowercase) casing — write "max-age", not "Max-Age"',
    ],
    ['public=5', '"public" is a flag directive and takes no value — write just "public"'],
    ['max-age', '"max-age" requires a value — write "max-age=…"'],
    ['max-age=-5', 'max-age must be a non-negative integer number of seconds — got "-5"'],
    [
      'foobar',
      'unknown directive "foobar" — expected one of: public, private, no-cache, no-store, no-transform, must-revalidate, proxy-revalidate, must-understand, immutable, max-age, s-maxage, stale-while-revalidate, stale-if-error',
    ],
    ['public,private', 'directives are separated by ", " (comma + space) — found ",private"'],
    ['no-store, max-age=0', '"no-store" contradicts "max-age" — no-store forbids caching entirely'],
    ['public, private', '"public" and "private" are mutually exclusive'],
    [
      'no-cache, immutable',
      '"no-cache" contradicts "immutable" — no-cache forces revalidation on every use',
    ],
    ['no-store\r\nX: y', 'value must not contain control characters — header-injection risk'],
  ];

  it.each(parity)('validateCacheControl(%j) === type message', (input, message) => {
    expect(issue(input)).toBe(message);
  });
});

describe('error codes are stable', () => {
  // Pins the runtime-only `error.code` (never part of the type-level parity
  // surface) so downstream branching/telemetry can rely on these ids.
  const cases: Array<[string, string]> = [
    ['no-store\r\nX: y', 'control-character'], // CTL screen
    ['', 'empty-value'],
    ['Public', 'canonical-casing'], // casing code
    ['public=5', 'flag-takes-no-value'],
    ['max-age', 'requires-value'],
    ['max-age=-5', 'invalid-delta-seconds'],
    ['foobar', 'unknown-directive'],
    ['public,private', 'bad-separator'],
    ['public, public', 'duplicate-directive'], // duplicate code
    ['no-store, max-age=0', 'no-store-contradiction'], // cross-check code
    ['public, private', 'public-private-conflict'],
  ];

  it.each(cases)('codes validateCacheControl(%j) as %s', (input, expected) => {
    expect(code(input)).toBe(expected);
  });
});
