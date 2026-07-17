import { describe, it, expect } from 'vitest';
import { validateContentType } from '../src/grammars/content-type.runtime.js';

function issue(value: string): string | null {
  const r = validateContentType(value);
  return r.ok ? null : r.error.message;
}
function code(value: string): string | null {
  const r = validateContentType(value);
  return r.ok ? null : r.error.code;
}
function isValid(value: string): boolean {
  return validateContentType(value).ok;
}

describe('validateContentType — accepts valid values', () => {
  it('accepts a bare media type', () => {
    expect(isValid('text/html')).toBe(true);
    expect(isValid('application/json')).toBe(true);
  });
  it('accepts a charset parameter', () => {
    expect(isValid('text/html; charset=utf-8')).toBe(true);
  });
  it('accepts a boundary parameter', () => {
    expect(isValid('multipart/form-data; boundary=abc123')).toBe(true);
  });
});

describe('validateContentType — rejects invalid values', () => {
  it('rejects the empty string', () => {
    expect(issue('')).toBe('Content-Type must be a media type like "text/html"');
  });
  it('lints a miscased media type', () => {
    expect(issue('Text/HTML')).toBe('media types are lowercase — write "text/html", not "Text/HTML"');
  });
  it('lints a miscased charset value', () => {
    expect(issue('text/html; charset=UTF-8')).toBe(
      'charset values are lowercase — write "charset=utf-8", not "charset=UTF-8"',
    );
  });
  it('rejects a media type without a slash', () => {
    expect(issue('text')).toBe('media type must be "type/subtype" — got "text"');
  });
  it('rejects an empty subtype', () => {
    expect(issue('text/')).toBe('media type is missing a subtype after "/" — got "text/"');
  });
  it('rejects a missing separator space', () => {
    expect(issue('text/html;charset=utf-8')).toBe(
      'parameters are separated by "; " (semicolon + space) — found ";charset=utf-8"',
    );
  });
  it('rejects an unknown parameter', () => {
    expect(issue('text/html; foo=bar')).toBe(
      'unknown parameter "foo=bar" — Content-Type accepts charset and boundary',
    );
  });
  it('rejects a bare charset with no value', () => {
    expect(issue('text/html; charset')).toBe('"charset" requires a value — write "charset=…"');
  });
  it('rejects a miscased parameter name', () => {
    expect(issue('text/html; Charset=utf-8')).toBe(
      'parameter names are lowercase — write "charset", not "Charset"',
    );
  });
  it('screens control characters first', () => {
    expect(issue('text/html\r\n')).toBe(
      'value must not contain control characters — header-injection risk',
    );
  });
});

describe('error codes are stable', () => {
  const cases: Array<[string, string]> = [
    ['text/html\r\n', 'control-character'],
    ['', 'empty-value'],
    ['text', 'invalid-media-type'],
    ['Text/HTML', 'media-type-casing'],
    ['text/html; charset=UTF-8', 'charset-casing'],
    ['text/html; foo=bar', 'unknown-parameter'],
    ['text/html; charset', 'requires-value'],
    ['text/html;charset=utf-8', 'bad-separator'],
  ];

  for (const [input, expected] of cases) {
    it(`code for ${JSON.stringify(input)} is ${expected}`, () => {
      expect(code(input)).toBe(expected);
    });
  }
});

/**
 * Parity block: each `expected` is copied verbatim from an
 * `expectTypeOf<ContentTypeIssue<...>>` assertion in content-type.test-d.ts.
 */
describe('validateContentType — type/runtime message parity', () => {
  const cases: Array<{ input: string; expected: string }> = [
    { input: '', expected: 'Content-Type must be a media type like "text/html"' },
    {
      input: 'Text/HTML',
      expected: 'media types are lowercase — write "text/html", not "Text/HTML"',
    },
    {
      input: 'text/html; charset=UTF-8',
      expected: 'charset values are lowercase — write "charset=utf-8", not "charset=UTF-8"',
    },
    { input: 'text', expected: 'media type must be "type/subtype" — got "text"' },
    { input: 'text/', expected: 'media type is missing a subtype after "/" — got "text/"' },
    {
      input: 'text/html;charset=utf-8',
      expected: 'parameters are separated by "; " (semicolon + space) — found ";charset=utf-8"',
    },
    {
      input: 'text/html; foo=bar',
      expected: 'unknown parameter "foo=bar" — Content-Type accepts charset and boundary',
    },
    {
      input: 'text/html\r\n',
      expected: 'value must not contain control characters — header-injection risk',
    },
  ];

  for (const { input, expected } of cases) {
    it(`matches the type-level message for ${JSON.stringify(input)}`, () => {
      expect(issue(input)).toBe(expected);
    });
  }
});
