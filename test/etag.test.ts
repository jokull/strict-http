import { describe, it, expect } from 'vitest';
import { validateETag } from '../src/grammars/etag.runtime.js';

/** Small helpers for terse assertions. */
function issue(value: string): string | null {
  const r = validateETag(value);
  return r.ok ? null : r.error.message;
}
function code(value: string): string | null {
  const r = validateETag(value);
  return r.ok ? null : r.error.code;
}
function isValid(value: string): boolean {
  return validateETag(value).ok;
}

describe('validateETag — accepts valid values', () => {
  it('accepts a plain opaque-tag', () => {
    expect(isValid('"abc"')).toBe(true);
  });
  it('accepts a weak entity-tag', () => {
    expect(isValid('W/"abc"')).toBe(true);
  });
  it('accepts the empty opaque-tag', () => {
    expect(isValid('""')).toBe(true);
  });
  it('accepts a weak empty opaque-tag', () => {
    expect(isValid('W/""')).toBe(true);
  });
  it('accepts etagc punctuation', () => {
    expect(isValid('"1.0-beta+exp"')).toBe(true);
  });
  it('accepts a long opaque-tag', () => {
    expect(
      isValid('"33a64df551425fcc55e4d42a148795d9f25f89d4-deadbeefcafebabe0123456789abcdef"'),
    ).toBe(true);
  });
});

describe('validateETag — rejects invalid values', () => {
  it('rejects the empty string', () => {
    expect(issue('')).toBe('ETag must not be empty');
  });
  it('gives the classic unquoted ETag a didactic message', () => {
    expect(issue('abc123')).toBe(
      'ETag values must be quoted — write "abc123" (RFC 9110 entity-tag)',
    );
  });
  it('suggests uppercase for a lowercase weak indicator', () => {
    expect(issue('w/"a"')).toBe(
      'the weak indicator must be uppercase "W/" — write "W/"a"", not "w/"a""',
    );
  });
  it('reports a missing closing DQUOTE', () => {
    expect(issue('"unclosed')).toBe('ETag ""unclosed" is missing its closing DQUOTE');
  });
  it('reports a missing opening DQUOTE', () => {
    expect(issue('unopened"')).toBe('ETag "unopened"" is missing its opening DQUOTE');
  });
  it('reports a lone DQUOTE as a missing closing DQUOTE', () => {
    expect(issue('"')).toBe('ETag """ is missing its closing DQUOTE');
  });
  it('reports a lone DQUOTE after a weak prefix', () => {
    expect(issue('W/"')).toBe('ETag """ is missing its closing DQUOTE');
  });
  it('rejects an interior space', () => {
    expect(issue('"a b"')).toBe(
      'invalid character " " in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)',
    );
  });
  it('rejects an interior comma', () => {
    expect(issue('"a,b"')).toBe(
      'invalid character "," in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)',
    );
  });
  it('rejects an interior DQUOTE and reports it first', () => {
    // both DQUOTE and space present — DQUOTE is reported first (needle order)
    expect(issue('"a" b"')).toBe(
      'invalid character """ in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)',
    );
  });
  it('treats W/ alone as an unquoted value (rule 3)', () => {
    expect(issue('W/')).toBe('ETag values must be quoted — write "" (RFC 9110 entity-tag)');
  });
});

describe('validateETag — control characters', () => {
  const CTL = 'value must not contain control characters — header-injection risk';

  it('rejects CR/LF (header injection), before any grammar rule', () => {
    expect(issue('"abc\r\n"')).toBe(CTL);
  });

  it('rejects a bare CR and a bare LF', () => {
    expect(issue('"abc\r"')).toBe(CTL);
    expect(issue('"abc\n"')).toBe(CTL);
  });

  it('rejects a tab (strict grammar form disallows HTAB)', () => {
    expect(issue('"abc\t"')).toBe(CTL);
  });
});

/**
 * Parity block: the runtime must return the exact same message string the type
 * level produces for the same input. Each `expected` here is copied verbatim
 * from an `expectTypeOf<ETagIssue<...>>` assertion in etag.test-d.ts.
 */
describe('validateETag — type/runtime message parity', () => {
  const cases: Array<{ input: string; expected: string }> = [
    {
      input: 'abc123',
      expected: 'ETag values must be quoted — write "abc123" (RFC 9110 entity-tag)',
    },
    {
      input: 'w/"a"',
      expected: 'the weak indicator must be uppercase "W/" — write "W/"a"", not "w/"a""',
    },
    { input: '"unclosed', expected: 'ETag ""unclosed" is missing its closing DQUOTE' },
    { input: 'unopened"', expected: 'ETag "unopened"" is missing its opening DQUOTE' },
    {
      input: '"a b"',
      expected:
        'invalid character " " in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)',
    },
    { input: '', expected: 'ETag must not be empty' },
    {
      input: '"abc\r\n"',
      expected: 'value must not contain control characters — header-injection risk',
    },
  ];

  for (const { input, expected } of cases) {
    it(`matches the type-level message for ${JSON.stringify(input)}`, () => {
      expect(issue(input)).toBe(expected);
    });
  }
});

/**
 * Codes are the stable, runtime-only enrichment on the new Result shape. Unlike
 * `error.message` (parity-locked to the type level), `error.code` is pinned only
 * here — a rename is a breaking change for programmatic consumers.
 */
describe('validateETag — error codes are stable', () => {
  const cases: Array<{ input: string; expected: string }> = [
    { input: '"abc\r\n"', expected: 'control-character' },
    { input: '', expected: 'empty-value' },
    { input: 'abc123', expected: 'unquoted-etag' },
    { input: 'w/"a"', expected: 'weak-prefix-casing' },
    { input: '"unclosed', expected: 'missing-closing-quote' },
    { input: 'unopened"', expected: 'missing-opening-quote' },
    { input: '"a b"', expected: 'invalid-etag-character' },
  ];

  for (const { input, expected } of cases) {
    it(`pins the code for ${JSON.stringify(input)}`, () => {
      expect(code(input)).toBe(expected);
    });
  }
});
