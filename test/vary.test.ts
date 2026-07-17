import { describe, it, expect } from 'vitest';
import { validateVary } from '../src/grammars/vary.runtime.js';

function issue(value: string): string | null {
  const r = validateVary(value);
  return r.valid ? null : r.issue;
}
function isValid(value: string): boolean {
  return validateVary(value).valid;
}

describe('validateVary — accepts valid values', () => {
  it('accepts "*"', () => {
    expect(isValid('*')).toBe(true);
  });
  it('accepts a single header name', () => {
    expect(isValid('Accept')).toBe(true);
  });
  it('accepts a comma-space-separated list', () => {
    expect(isValid('Accept-Encoding, Accept-Language')).toBe(true);
    expect(isValid('Accept, Accept-Encoding, User-Agent')).toBe(true);
  });
});

describe('validateVary — rejects invalid values', () => {
  it('rejects the empty string', () => {
    expect(issue('')).toBe('Vary must list header names or be "*"');
  });
  it('rejects "*" mixed with names', () => {
    expect(issue('*, Accept')).toBe('"*" must be the only member of Vary');
  });
  it('rejects a missing separator space', () => {
    expect(issue('Accept,Accept-Language')).toBe(
      'header names are separated by ", " (comma + space) — found ",Accept-Language"',
    );
  });
  it('rejects extra whitespace after the separator', () => {
    expect(issue('Accept,  Accept-Language')).toBe(
      'header names are separated by exactly ", " (one space) — extra whitespace before " Accept-Language"',
    );
  });
  it('rejects a case-insensitive duplicate', () => {
    expect(issue('Accept, accept')).toBe('duplicate header name "accept" in Vary');
  });
  it('rejects an invalid character in a name', () => {
    expect(issue('Accept, foo/bar')).toBe(
      'invalid character "/" in header name "foo/bar" — names are RFC 9110 tokens (letters, digits and ! # $ % & \' * + - . ^ _ ` | ~)',
    );
  });
  it('screens control characters first', () => {
    expect(issue('Accept\r\n')).toBe(
      'value must not contain control characters — header-injection risk',
    );
  });
});

/**
 * Parity block: each `expected` is copied verbatim from an
 * `expectTypeOf<VaryIssue<...>>` assertion in vary.test-d.ts.
 */
describe('validateVary — type/runtime message parity', () => {
  const cases: Array<{ input: string; expected: string }> = [
    { input: '', expected: 'Vary must list header names or be "*"' },
    { input: '*, Accept', expected: '"*" must be the only member of Vary' },
    {
      input: 'Accept,Accept-Language',
      expected: 'header names are separated by ", " (comma + space) — found ",Accept-Language"',
    },
    { input: 'Accept, accept', expected: 'duplicate header name "accept" in Vary' },
    {
      input: 'Accept, foo/bar',
      expected:
        'invalid character "/" in header name "foo/bar" — names are RFC 9110 tokens (letters, digits and ! # $ % & \' * + - . ^ _ ` | ~)',
    },
    {
      input: 'Accept\r\n',
      expected: 'value must not contain control characters — header-injection risk',
    },
  ];

  for (const { input, expected } of cases) {
    it(`matches the type-level message for ${JSON.stringify(input)}`, () => {
      expect(issue(input)).toBe(expected);
    });
  }
});
