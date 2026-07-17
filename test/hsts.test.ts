import { describe, it, expect } from 'vitest';
import { validateHsts } from '../src/grammars/hsts.runtime.js';

/** Small helpers for terse assertions. */
function issue(value: string): string | null {
  const r = validateHsts(value);
  return r.ok ? null : r.error.message;
}
function code(value: string): string | null {
  const r = validateHsts(value);
  return r.ok ? null : r.error.code;
}
function isValid(value: string): boolean {
  return validateHsts(value).ok;
}

describe('validateHsts — accepts valid values', () => {
  it('accepts a bare max-age', () => {
    expect(isValid('max-age=31536000')).toBe(true);
  });
  it('accepts max-age=0', () => {
    expect(isValid('max-age=0')).toBe(true);
  });
  it('accepts includeSubDomains without preload', () => {
    expect(isValid('max-age=31536000; includeSubDomains')).toBe(true);
  });
  it('accepts the full preload triple', () => {
    expect(isValid('max-age=63072000; includeSubDomains; preload')).toBe(true);
  });
  it('accepts preload exactly at the one-year boundary', () => {
    expect(isValid('max-age=31536000; includeSubDomains; preload')).toBe(true);
  });
  it('accepts a huge 10-digit max-age with preload', () => {
    expect(isValid('max-age=1000000000; includeSubDomains; preload')).toBe(true);
  });
  it('is order-independent', () => {
    expect(isValid('includeSubDomains; max-age=31536000')).toBe(true);
    expect(isValid('preload; includeSubDomains; max-age=31536000')).toBe(true);
  });
});

describe('validateHsts — rejects invalid values', () => {
  it('rejects the empty string with the distinct message', () => {
    expect(issue('')).toBe('Strict-Transport-Security must contain max-age');
  });
  it('rejects a missing max-age', () => {
    expect(issue('includeSubDomains')).toBe(
      'Strict-Transport-Security requires a max-age directive',
    );
    expect(issue('preload; includeSubDomains')).toBe(
      'Strict-Transport-Security requires a max-age directive',
    );
  });
  it('rejects a bare max-age with no value', () => {
    expect(issue('max-age')).toBe('"max-age" requires a value — write "max-age=…"');
  });
  it('rejects an empty max-age value', () => {
    expect(issue('max-age=')).toBe('max-age must be a non-negative integer — got ""');
  });
  it('rejects a negative max-age', () => {
    expect(issue('max-age=-1')).toBe('max-age must be a non-negative integer — got "-1"');
  });
  it('rejects a decimal max-age', () => {
    expect(issue('max-age=1.5')).toBe('max-age must be a non-negative integer — got "1.5"');
  });
  it('rejects an unknown directive', () => {
    expect(issue('max-age=31536000; foo')).toBe(
      'unknown directive "foo" — expected max-age, includeSubDomains or preload',
    );
  });
  it('rejects a miscased flag with a canonical suggestion', () => {
    expect(issue('max-age=31536000; includesubdomains')).toBe(
      'directive names use canonical casing — write "includeSubDomains", not "includesubdomains"',
    );
    expect(issue('max-age=31536000; Preload')).toBe(
      'directive names use canonical casing — write "preload", not "Preload"',
    );
    expect(issue('MAX-AGE=31536000')).toBe(
      'directive names use canonical casing — write "max-age", not "MAX-AGE"',
    );
  });
  it('rejects a value on a boolean flag', () => {
    expect(issue('max-age=31536000; includeSubDomains=1')).toBe(
      '"includeSubDomains" is a boolean flag and takes no value — write just "includeSubDomains"',
    );
  });
  it('rejects a duplicate directive', () => {
    expect(issue('max-age=1; max-age=2')).toBe('duplicate directive "max-age"');
    expect(issue('max-age=1; includeSubDomains; includeSubDomains')).toBe(
      'duplicate directive "includeSubDomains"',
    );
  });
  it('rejects a missing separator space', () => {
    expect(issue('max-age=100;preload')).toBe(
      'directives are separated by "; " (semicolon + space) — found ";preload"',
    );
  });
  it('rejects extra whitespace after the separator', () => {
    expect(issue('max-age=100;  preload')).toBe(
      'directives are separated by exactly "; " (one space) — extra whitespace before " preload"',
    );
  });
  it('rejects a stray trailing separator', () => {
    expect(issue('max-age=100; ')).toBe('empty directive — remove the stray ";"');
  });
  it('rejects a doubled separator', () => {
    expect(issue('max-age=100;;preload')).toBe('empty directive — remove the doubled ";"');
  });
  it('rejects preload without includeSubDomains', () => {
    expect(issue('max-age=31536000; preload')).toBe(
      '"preload" requires "includeSubDomains" (hstspreload.org submission requirements)',
    );
  });
  it('rejects preload with sub-year max-age', () => {
    expect(issue('max-age=31535999; includeSubDomains; preload')).toBe(
      '"preload" requires max-age of at least 31536000 (one year) — got "31535999"',
    );
  });
});

describe('validateHsts — control characters', () => {
  const CTL = 'value must not contain control characters — header-injection risk';

  it('rejects CR/LF (header injection), before any grammar rule', () => {
    expect(issue('max-age=0\r\nX: y')).toBe(CTL);
  });

  it('rejects a bare CR and a bare LF', () => {
    expect(issue('max-age=0\r')).toBe(CTL);
    expect(issue('max-age=0\n')).toBe(CTL);
  });

  it('rejects a tab (strict grammar form disallows HTAB)', () => {
    expect(issue('max-age=0\t')).toBe(CTL);
  });
});

/**
 * Parity block: the runtime must return the exact same message string the type
 * level produces for the same input. Each `expected` here is copied verbatim
 * from an `expectTypeOf<HstsIssue<...>>` assertion in hsts.test-d.ts.
 */
describe('validateHsts — type/runtime message parity', () => {
  const cases: Array<{ input: string; expected: string }> = [
    {
      input: 'max-age=31535999; includeSubDomains; preload',
      expected: '"preload" requires max-age of at least 31536000 (one year) — got "31535999"',
    },
    {
      input: 'max-age=31536000; includesubdomains',
      expected:
        'directive names use canonical casing — write "includeSubDomains", not "includesubdomains"',
    },
    {
      input: 'max-age=31536000; foo',
      expected: 'unknown directive "foo" — expected max-age, includeSubDomains or preload',
    },
    { input: 'max-age=1; max-age=2', expected: 'duplicate directive "max-age"' },
    {
      input: 'includeSubDomains',
      expected: 'Strict-Transport-Security requires a max-age directive',
    },
    {
      input: 'max-age=100;preload',
      expected: 'directives are separated by "; " (semicolon + space) — found ";preload"',
    },
    { input: 'max-age=-1', expected: 'max-age must be a non-negative integer — got "-1"' },
    { input: '', expected: 'Strict-Transport-Security must contain max-age' },
    {
      input: 'max-age=0\r\nX: y',
      expected: 'value must not contain control characters — header-injection risk',
    },
  ];

  for (const { input, expected } of cases) {
    it(`matches the type-level message for ${JSON.stringify(input)}`, () => {
      expect(issue(input)).toBe(expected);
    });
  }

  it('agrees on both sides of the one-year boundary', () => {
    // reject just below, accept exactly at the threshold
    expect(isValid('max-age=31535999; includeSubDomains; preload')).toBe(false);
    expect(isValid('max-age=31536000; includeSubDomains; preload')).toBe(true);
  });

  it('agrees on an 8-digit vs 9-digit comparison', () => {
    // 8 digits, below the threshold → rejected
    expect(isValid('max-age=00000001; includeSubDomains; preload')).toBe(false);
    // 8 digits, at/above the threshold → accepted
    expect(isValid('max-age=99999999; includeSubDomains; preload')).toBe(true);
    // 9 digits → always above the 8-digit threshold → accepted
    expect(isValid('max-age=100000000; includeSubDomains; preload')).toBe(true);
  });
});

/**
 * Codes are the stable, runtime-only enrichment on the new Result shape. Unlike
 * `error.message` (parity-locked to the type level), `error.code` is pinned only
 * here — a rename is a breaking change for programmatic consumers.
 */
describe('validateHsts — error codes are stable', () => {
  const cases: Array<{ input: string; expected: string }> = [
    { input: 'max-age=0\r\nX: y', expected: 'control-character' },
    {
      input: 'max-age=31536000; preload',
      expected: 'preload-requires-includesubdomains',
    },
    {
      input: 'max-age=31535999; includeSubDomains; preload',
      expected: 'preload-requires-year',
    },
    { input: 'includeSubDomains', expected: 'missing-max-age' },
    { input: 'max-age=-1', expected: 'invalid-max-age' },
    { input: 'max-age=31536000; foo', expected: 'unknown-directive' },
    {
      input: 'max-age=31536000; includesubdomains',
      expected: 'canonical-casing',
    },
    { input: 'max-age=1; max-age=2', expected: 'duplicate-directive' },
    { input: 'max-age=100;preload', expected: 'bad-separator' },
    { input: '', expected: 'empty-value' },
  ];

  for (const { input, expected } of cases) {
    it(`pins the code for ${JSON.stringify(input)}`, () => {
      expect(code(input)).toBe(expected);
    });
  }
});
