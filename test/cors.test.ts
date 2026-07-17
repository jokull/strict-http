import { describe, expect, it } from 'vitest';
import {
  validateAllowCredentials,
  validateAllowHeaders,
  validateAllowMethods,
  validateAllowOrigin,
  validateCorsMaxAge,
} from '../src/grammars/cors.runtime.js';

const originIssue = (v: string): string | null => {
  const r = validateAllowOrigin(v);
  return r.valid ? null : r.issue;
};
const methodsIssue = (v: string): string | null => {
  const r = validateAllowMethods(v);
  return r.valid ? null : r.issue;
};
const headersIssue = (v: string): string | null => {
  const r = validateAllowHeaders(v);
  return r.valid ? null : r.issue;
};
const credsIssue = (v: string): string | null => {
  const r = validateAllowCredentials(v);
  return r.valid ? null : r.issue;
};
const maxAgeIssue = (v: string): string | null => {
  const r = validateCorsMaxAge(v);
  return r.valid ? null : r.issue;
};

describe('validateAllowOrigin', () => {
  it('accepts "*", "https://…", ports and localhost', () => {
    expect(validateAllowOrigin('*')).toEqual({ valid: true });
    expect(validateAllowOrigin('https://example.com')).toEqual({ valid: true });
    expect(validateAllowOrigin('https://example.com:8443')).toEqual({ valid: true });
    expect(validateAllowOrigin('http://localhost:3000')).toEqual({ valid: true });
    expect(validateAllowOrigin('https://sub.example.co.uk')).toEqual({ valid: true });
  });

  it('rejects a list — the classic mistake', () => {
    expect(originIssue('https://a.com, https://b.com')).toBe(
      'Access-Control-Allow-Origin takes a single origin or "*" — a list is not valid (browsers reject it); echo the matching origin per-request instead',
    );
  });

  it('rejects "null"', () => {
    expect(originIssue('null')).toBe(
      '"null" is a dangerous Allow-Origin — any sandboxed document matches it; echo a specific origin instead',
    );
  });

  it('rejects a trailing slash with a dedicated message', () => {
    expect(originIssue('https://example.com/')).toBe(
      'Allow-Origin is a bare origin — drop the trailing "/"',
    );
  });

  it('rejects a path', () => {
    expect(originIssue('https://a.com/path')).toBe(
      'Access-Control-Allow-Origin is an origin, not a URL — remove the path from "https://a.com/path"',
    );
  });

  it('rejects a non-http(s) scheme', () => {
    expect(originIssue('ftp://example.com')).toBe(
      'Access-Control-Allow-Origin must be a full origin like "https://example.com" or "*" — got "ftp://example.com"',
    );
  });

  it('rejects a bad host char and a non-numeric port', () => {
    expect(originIssue('https://ex_ample.com')).toBe(
      'invalid character "_" in Allow-Origin host "ex_ample.com" — hosts are letters, digits, hyphens and dots',
    );
    expect(originIssue('https://example.com:port')).toBe(
      'Access-Control-Allow-Origin port must be digits — got "port"',
    );
  });

  it('rejects empty and control characters', () => {
    expect(originIssue('')).toBe('Access-Control-Allow-Origin must not be empty');
    expect(originIssue('https://a.com\r\n')).toBe(
      'value must not contain control characters — header-injection risk',
    );
  });
});

describe('validateAllowMethods', () => {
  it('accepts "*" alone and canonical lists', () => {
    expect(validateAllowMethods('*')).toEqual({ valid: true });
    expect(validateAllowMethods('GET')).toEqual({ valid: true });
    expect(validateAllowMethods('GET, POST, OPTIONS')).toEqual({ valid: true });
    expect(validateAllowMethods('GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS')).toEqual({
      valid: true,
    });
  });

  it('flags lowercase/mixed casing with the canonical method', () => {
    expect(methodsIssue('get, post')).toBe('methods are uppercase — write "GET", not "get"');
    expect(methodsIssue('Get')).toBe('methods are uppercase — write "GET", not "Get"');
  });

  it('flags an unknown method', () => {
    expect(methodsIssue('FETCH')).toBe(
      '"FETCH" is not a valid method — expected GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS',
    );
  });

  it('flags "*" mixed into a list', () => {
    expect(methodsIssue('GET, *')).toBe('"*" must be the only member');
    expect(methodsIssue('*, GET')).toBe('"*" must be the only member');
  });

  it('flags duplicates', () => {
    expect(methodsIssue('GET, GET')).toBe('duplicate method "GET"');
  });

  it('enforces the ", " separator taxonomy', () => {
    expect(methodsIssue('GET,POST')).toBe(
      'methods are separated by ", " (comma + space) — found ",POST"',
    );
    expect(methodsIssue('GET,  POST')).toBe(
      'methods are separated by exactly ", " (one space) — extra whitespace before " POST"',
    );
    expect(methodsIssue('GET,, POST')).toBe('empty method — remove the doubled ","');
  });

  it('rejects empty', () => {
    expect(methodsIssue('')).toBe('Access-Control-Allow-Methods must not be empty');
  });
});

describe('validateAllowHeaders', () => {
  it('accepts "*" and token lists', () => {
    expect(validateAllowHeaders('*')).toEqual({ valid: true });
    expect(validateAllowHeaders('Content-Type, Authorization')).toEqual({ valid: true });
  });

  it('flags a case-insensitive duplicate', () => {
    expect(headersIssue('Content-Type, content-type')).toBe(
      'duplicate header name "content-type"',
    );
  });

  it('flags a bad token character', () => {
    expect(headersIssue('Content Type')).toBe(
      'invalid character " " in header name "Content Type" — names are RFC 2616 tokens (letters, digits and ! # $ % & \' * + - . ^ _ ` | ~)',
    );
  });

  it('flags "*" mixed and separator problems', () => {
    expect(headersIssue('Accept, *')).toBe('"*" must be the only member');
    expect(headersIssue('Content-Type,Authorization')).toBe(
      'header names are separated by ", " (comma + space) — found ",Authorization"',
    );
  });

  it('rejects empty', () => {
    expect(headersIssue('')).toBe('Access-Control-Allow-Headers must not be empty');
  });
});

describe('validateAllowCredentials', () => {
  it('accepts only exactly "true"', () => {
    expect(validateAllowCredentials('true')).toEqual({ valid: true });
  });

  it('rejects "false" with a dedicated message', () => {
    expect(credsIssue('false')).toBe(
      'Access-Control-Allow-Credentials has no "false" value — omit the header instead',
    );
  });

  it('flags casing', () => {
    expect(credsIssue('True')).toBe(
      'Access-Control-Allow-Credentials is lowercase "true" — write "true", not "True"',
    );
    expect(credsIssue('TRUE')).toBe(
      'Access-Control-Allow-Credentials is lowercase "true" — write "true", not "TRUE"',
    );
  });

  it('rejects anything else', () => {
    expect(credsIssue('yes')).toBe(
      'Access-Control-Allow-Credentials must be exactly "true" — got "yes"',
    );
    expect(credsIssue('')).toBe('Access-Control-Allow-Credentials must not be empty');
  });
});

describe('validateCorsMaxAge', () => {
  it('accepts non-negative integers and -1', () => {
    expect(validateCorsMaxAge('0')).toEqual({ valid: true });
    expect(validateCorsMaxAge('600')).toEqual({ valid: true });
    expect(validateCorsMaxAge('-1')).toEqual({ valid: true });
  });

  it('rejects fractions, other negatives and non-numerics', () => {
    expect(maxAgeIssue('1.5')).toBe(
      'Access-Control-Max-Age must be a non-negative integer number of seconds (or -1) — got "1.5"',
    );
    expect(maxAgeIssue('-5')).toBe(
      'Access-Control-Max-Age must be a non-negative integer number of seconds (or -1) — got "-5"',
    );
    expect(maxAgeIssue('abc')).toBe(
      'Access-Control-Max-Age must be a non-negative integer number of seconds (or -1) — got "abc"',
    );
    expect(maxAgeIssue('')).toBe('Access-Control-Max-Age must not be empty');
  });
});

// ── type-level ↔ runtime parity: identical messages ─────────────────────────

describe('type-level ↔ runtime parity (exact messages)', () => {
  it('Allow-Origin parity', () => {
    expect(originIssue('https://a.com, https://b.com')).toBe(
      'Access-Control-Allow-Origin takes a single origin or "*" — a list is not valid (browsers reject it); echo the matching origin per-request instead',
    );
    expect(originIssue('null')).toBe(
      '"null" is a dangerous Allow-Origin — any sandboxed document matches it; echo a specific origin instead',
    );
    expect(originIssue('https://example.com/')).toBe(
      'Allow-Origin is a bare origin — drop the trailing "/"',
    );
    expect(originIssue('https://a.com/path')).toBe(
      'Access-Control-Allow-Origin is an origin, not a URL — remove the path from "https://a.com/path"',
    );
  });

  it('Allow-Methods parity', () => {
    expect(methodsIssue('get, post')).toBe('methods are uppercase — write "GET", not "get"');
    expect(methodsIssue('FETCH')).toBe(
      '"FETCH" is not a valid method — expected GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS',
    );
    expect(methodsIssue('GET, *')).toBe('"*" must be the only member');
    expect(methodsIssue('GET, GET')).toBe('duplicate method "GET"');
  });

  it('Allow-Headers / credentials / max-age parity', () => {
    expect(headersIssue('Content-Type, content-type')).toBe(
      'duplicate header name "content-type"',
    );
    expect(credsIssue('false')).toBe(
      'Access-Control-Allow-Credentials has no "false" value — omit the header instead',
    );
    expect(credsIssue('True')).toBe(
      'Access-Control-Allow-Credentials is lowercase "true" — write "true", not "True"',
    );
    expect(maxAgeIssue('1.5')).toBe(
      'Access-Control-Max-Age must be a non-negative integer number of seconds (or -1) — got "1.5"',
    );
  });
});
