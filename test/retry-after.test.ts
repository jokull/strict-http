import { describe, it, expect } from 'vitest';
import { validateRetryAfter } from '../src/grammars/retry-after.runtime.js';

function issue(value: string): string | null {
  const r = validateRetryAfter(value);
  return r.ok ? null : r.error.message;
}
function code(value: string): string | null {
  const r = validateRetryAfter(value);
  return r.ok ? null : r.error.code;
}
function isValid(value: string): boolean {
  return validateRetryAfter(value).ok;
}

describe('validateRetryAfter — accepts valid values', () => {
  it('accepts delta-seconds', () => {
    expect(isValid('120')).toBe(true);
    expect(isValid('0')).toBe(true);
    expect(isValid('3600')).toBe(true);
  });
  it('accepts an IMF-fixdate', () => {
    expect(isValid('Wed, 21 Oct 2026 07:28:00 GMT')).toBe(true);
  });
});

describe('validateRetryAfter — rejects invalid values', () => {
  it('rejects the empty string', () => {
    expect(issue('')).toBe('Retry-After must be delta-seconds or an IMF-fixdate');
  });
  it('rejects a digit-led non-integer', () => {
    expect(issue('1.5')).toBe(
      'Retry-After delta-seconds must be a non-negative integer — got "1.5"',
    );
  });
  it('rejects a non-numeric non-date', () => {
    expect(issue('tomorrow')).toBe(
      'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "tomorrow"',
    );
  });
  it('rejects a negative value', () => {
    expect(issue('-1')).toBe(
      'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "-1"',
    );
  });
  it('rejects a bad weekday', () => {
    expect(issue('Xyz, 21 Oct 2026 07:28:00 GMT')).toBe(
      'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "Xyz, 21 Oct 2026 07:28:00 GMT"',
    );
  });
  it('rejects a one-digit-off date shape', () => {
    expect(isValid('Wed, 21 Oct 2026 7:28:00 GMT')).toBe(false);
  });
  it('screens control characters first', () => {
    expect(issue('12\r\n0')).toBe(
      'value must not contain control characters — header-injection risk',
    );
  });
});

describe('error codes are stable', () => {
  const cases: Array<[string, string]> = [
    ['12\r\n0', 'control-character'],
    ['', 'empty-value'],
    ['1.5', 'invalid-delta-seconds'],
    ['tomorrow', 'invalid-retry-after'],
    ['-1', 'invalid-retry-after'],
    ['Xyz, 21 Oct 2026 07:28:00 GMT', 'invalid-retry-after'],
  ];

  for (const [input, expected] of cases) {
    it(`code for ${JSON.stringify(input)} is ${expected}`, () => {
      expect(code(input)).toBe(expected);
    });
  }
});

/**
 * Parity block: each `expected` is copied verbatim from an
 * `expectTypeOf<RetryAfterIssue<...>>` assertion in retry-after.test-d.ts.
 */
describe('validateRetryAfter — type/runtime message parity', () => {
  const cases: Array<{ input: string; expected: string }> = [
    { input: '', expected: 'Retry-After must be delta-seconds or an IMF-fixdate' },
    {
      input: '1.5',
      expected: 'Retry-After delta-seconds must be a non-negative integer — got "1.5"',
    },
    {
      input: 'tomorrow',
      expected:
        'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "tomorrow"',
    },
    {
      input: '-1',
      expected:
        'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "-1"',
    },
    {
      input: 'Xyz, 21 Oct 2026 07:28:00 GMT',
      expected:
        'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "Xyz, 21 Oct 2026 07:28:00 GMT"',
    },
    {
      input: '12\r\n0',
      expected: 'value must not contain control characters — header-injection risk',
    },
  ];

  for (const { input, expected } of cases) {
    it(`matches the type-level message for ${JSON.stringify(input)}`, () => {
      expect(issue(input)).toBe(expected);
    });
  }
});
