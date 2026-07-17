import { describe, expect, it } from 'vitest';
import { validateCsp } from '../src/grammars/csp.runtime.js';

const issue = (v: string): string | null => {
  const r = validateCsp(v);
  return r.valid ? null : r.issue;
};

describe('validateCsp — valid values', () => {
  it('accepts classic single-directive policies', () => {
    expect(validateCsp("default-src 'self'")).toEqual({ valid: true });
    expect(validateCsp("default-src 'none'")).toEqual({ valid: true });
    expect(validateCsp("frame-ancestors 'none'")).toEqual({ valid: true });
    expect(validateCsp('upgrade-insecure-requests')).toEqual({ valid: true });
    expect(validateCsp('img-src * data:')).toEqual({ valid: true });
  });

  it('accepts nonces, hashes, schemes and hosts', () => {
    expect(validateCsp("script-src 'self' 'nonce-abc123' 'strict-dynamic'")).toEqual({
      valid: true,
    });
    expect(validateCsp("style-src 'self' 'sha256-abc+/=' https://cdn.example.com")).toEqual({
      valid: true,
    });
    expect(validateCsp("script-src 'sha384-Zm9v' 'sha512-YmFy'")).toEqual({ valid: true });
    expect(validateCsp('connect-src https: wss: blob:')).toEqual({ valid: true });
    expect(validateCsp('img-src *.example.com example.com:8443/path')).toEqual({ valid: true });
  });

  it('accepts source-list directives with no sources', () => {
    expect(validateCsp('script-src')).toEqual({ valid: true });
  });

  it('accepts a multi-directive policy', () => {
    expect(
      validateCsp("default-src 'self'; script-src 'self' 'unsafe-inline'; img-src *; object-src 'none'"),
    ).toEqual({ valid: true });
  });

  it('accepts sandbox with tokens and empty sandbox', () => {
    expect(validateCsp('sandbox allow-scripts allow-forms allow-same-origin')).toEqual({
      valid: true,
    });
    expect(validateCsp('sandbox')).toEqual({ valid: true });
  });

  it('accepts the trusted-types family and reporting directives', () => {
    expect(validateCsp("require-trusted-types-for 'script'")).toEqual({ valid: true });
    expect(validateCsp('trusted-types default dompurify')).toEqual({ valid: true });
    expect(validateCsp('trusted-types')).toEqual({ valid: true });
    expect(validateCsp('report-to csp-endpoint')).toEqual({ valid: true });
    expect(validateCsp('report-uri /csp-report https://example.com/r')).toEqual({ valid: true });
  });
});

describe('validateCsp — separator & structural errors', () => {
  it('rejects empty input', () => {
    expect(issue('')).toBe('Content-Security-Policy must contain at least one directive');
  });

  it('rejects a semicolon without a following space', () => {
    expect(issue("default-src 'self';script-src 'self'")).toBe(
      'directives are separated by "; " (semicolon + space) — found ";script-src \'self\'"',
    );
  });

  it('rejects extra whitespace between directives', () => {
    expect(issue("default-src 'self';  script-src 'self'")).toBe(
      'directives are separated by exactly "; " (one space) — extra whitespace before " script-src \'self\'"',
    );
  });

  it('rejects a doubled semicolon (empty directive)', () => {
    expect(issue("default-src 'self';; img-src *")).toBe(
      'empty directive — remove the doubled ";"',
    );
  });

  it('rejects a stray semicolon+space (empty directive)', () => {
    expect(issue("default-src 'self'; ; img-src *")).toBe(
      'empty directive — remove the stray ";"',
    );
  });

  it('rejects a leading semicolon', () => {
    expect(issue("; default-src 'self'")).toBe('empty directive — remove the leading ";"');
  });

  it('rejects leading whitespace on the first directive', () => {
    expect(issue(" default-src 'self'")).toBe('unexpected leading whitespace in " default-src \'self\'"');
  });
});

describe('validateCsp — source-expression errors', () => {
  it('flags a bare (unquoted) keyword — the classic bug', () => {
    expect(issue('default-src self')).toBe(
      'CSP keywords must be single-quoted — write "\'self\'", not "self" (unquoted self is a host name)',
    );
    expect(issue('script-src unsafe-inline')).toBe(
      'CSP keywords must be single-quoted — write "\'unsafe-inline\'", not "unsafe-inline" (unquoted unsafe-inline is a host name)',
    );
    expect(issue("default-src 'self' strict-dynamic")).toBe(
      'CSP keywords must be single-quoted — write "\'strict-dynamic\'", not "strict-dynamic" (unquoted strict-dynamic is a host name)',
    );
  });

  it('flags a quoted-but-unknown keyword', () => {
    expect(issue("script-src 'selff'")).toBe(
      "unknown quoted keyword \"'selff'\" — valid CSP keywords are 'self', 'none', 'unsafe-inline', 'unsafe-eval', 'strict-dynamic', 'wasm-unsafe-eval', 'unsafe-hashes', 'report-sample' and 'inline-speculation-rules'",
    );
  });

  it("flags 'none' with siblings", () => {
    expect(issue("default-src 'none' 'self'")).toBe(
      '"\'none\'" must be the only source in a directive',
    );
    expect(issue("frame-ancestors 'self' 'none'")).toBe(
      '"\'none\'" must be the only source in a directive',
    );
  });

  it('flags a wrong hash algorithm', () => {
    expect(issue("script-src 'sha1-abc'")).toBe(
      'unknown hash algorithm in "\'sha1-abc\'" — CSP supports \'nonce-…\', \'sha256-…\', \'sha384-…\' and \'sha512-…\'',
    );
    expect(issue("script-src 'md5-abc'")).toBe(
      'unknown hash algorithm in "\'md5-abc\'" — CSP supports \'nonce-…\', \'sha256-…\', \'sha384-…\' and \'sha512-…\'',
    );
  });

  it('flags an empty nonce and an invalid hash body', () => {
    expect(issue("script-src 'nonce-'")).toBe(
      'invalid nonce "\'nonce-\'" — write "\'nonce-<base64>\'" with a non-empty base64 value',
    );
    expect(issue("script-src 'sha256-!!!'")).toBe(
      'invalid hash "\'sha256-!!!\'" — write "\'sha256-<base64>\'" with a non-empty base64 value',
    );
  });

  it('flags a stray quote in a non-keyword source', () => {
    expect(issue("default-src 'self")).toBe(
      'stray "\'" in source "\'self" — CSP keywords use matching single quotes, e.g. "\'self\'"',
    );
  });

  it('flags extra whitespace inside a source list', () => {
    expect(issue("default-src 'self'  'unsafe-inline'")).toBe(
      'extra whitespace in source list of "default-src"',
    );
  });
});

describe('validateCsp — directive-name & value errors', () => {
  it('flags an unknown directive with the valid set', () => {
    expect(issue("foo-src 'self'")).toBe(
      'unknown directive "foo-src" — expected a fetch directive (default-src, script-src, style-src, img-src, font-src, connect-src, media-src, object-src, frame-src, child-src, worker-src, manifest-src, prefetch-src, script-src-elem, script-src-attr, style-src-elem, style-src-attr, base-uri, form-action, frame-ancestors) or one of: sandbox, upgrade-insecure-requests, report-uri, report-to, require-trusted-types-for, trusted-types',
    );
  });

  it('flags a miscased directive name', () => {
    expect(issue("Script-Src 'self'")).toBe(
      'directive names use canonical (lowercase) casing — write "script-src", not "Script-Src"',
    );
    expect(issue("DEFAULT-SRC 'self'")).toBe(
      'directive names use canonical (lowercase) casing — write "default-src", not "DEFAULT-SRC"',
    );
  });

  it('flags upgrade-insecure-requests given a value', () => {
    expect(issue("upgrade-insecure-requests 'self'")).toBe(
      '"upgrade-insecure-requests" takes no value — got "\'self\'"',
    );
  });

  it('flags the deprecated block-all-mixed-content', () => {
    expect(issue('block-all-mixed-content')).toBe(
      '"block-all-mixed-content" is deprecated — use "upgrade-insecure-requests"',
    );
  });

  it('flags a bad sandbox token', () => {
    expect(issue('sandbox allow-scripts allow-foo')).toBe(
      'unknown sandbox flag "allow-foo" — expected one of: allow-downloads, allow-forms, allow-modals, allow-orientation-lock, allow-pointer-lock, allow-popups, allow-popups-to-escape-sandbox, allow-presentation, allow-same-origin, allow-scripts, allow-top-navigation, allow-top-navigation-by-user-activation, allow-top-navigation-to-custom-protocols',
    );
  });

  it('flags require-trusted-types-for with the wrong value', () => {
    expect(issue('require-trusted-types-for script')).toBe(
      '"require-trusted-types-for" must be "\'script\'" (quoted) — got "script"',
    );
  });

  it('flags report-to with multiple tokens', () => {
    expect(issue('report-to a b')).toBe('"report-to" accepts a single token — got "a b"');
  });

  it('flags a duplicate directive by canonical key', () => {
    expect(issue("default-src 'self'; default-src 'none'")).toBe(
      'duplicate directive "default-src"',
    );
    expect(issue('img-src *; img-src data:')).toBe('duplicate directive "img-src"');
  });

  it('checks per-directive errors before duplicate detection', () => {
    // second directive has a bare-keyword error, reported before any dup check
    expect(issue("default-src 'self'; script-src self")).toBe(
      'CSP keywords must be single-quoted — write "\'self\'", not "self" (unquoted self is a host name)',
    );
  });
});

describe('validateCsp — control characters (header-injection screen)', () => {
  const CTL = 'value must not contain control characters — header-injection risk';

  it('rejects CR/LF, NUL and tab before any other rule', () => {
    expect(validateCsp("default-src 'self'\r\nX: y")).toEqual({ valid: false, issue: CTL });
    expect(validateCsp("default-src 'self' ")).toEqual({ valid: false, issue: CTL });
    expect(validateCsp("default-src 'self'\t")).toEqual({ valid: false, issue: CTL });
  });
});

// ── type/runtime parity: identical messages returned at runtime ─────────────

describe('type-level ↔ runtime parity (exact messages)', () => {
  const parity: Array<[string, string]> = [
    [
      "default-src 'self'\r\nX: y",
      'value must not contain control characters — header-injection risk',
    ],
    [
      'default-src self',
      'CSP keywords must be single-quoted — write "\'self\'", not "self" (unquoted self is a host name)',
    ],
    [
      'script-src unsafe-inline',
      'CSP keywords must be single-quoted — write "\'unsafe-inline\'", not "unsafe-inline" (unquoted unsafe-inline is a host name)',
    ],
    [
      "script-src 'selff'",
      "unknown quoted keyword \"'selff'\" — valid CSP keywords are 'self', 'none', 'unsafe-inline', 'unsafe-eval', 'strict-dynamic', 'wasm-unsafe-eval', 'unsafe-hashes', 'report-sample' and 'inline-speculation-rules'",
    ],
    [
      "default-src 'none' 'self'",
      '"\'none\'" must be the only source in a directive',
    ],
    [
      "script-src 'sha1-abc'",
      'unknown hash algorithm in "\'sha1-abc\'" — CSP supports \'nonce-…\', \'sha256-…\', \'sha384-…\' and \'sha512-…\'',
    ],
    [
      "script-src 'nonce-'",
      'invalid nonce "\'nonce-\'" — write "\'nonce-<base64>\'" with a non-empty base64 value',
    ],
    [
      "foo-src 'self'",
      'unknown directive "foo-src" — expected a fetch directive (default-src, script-src, style-src, img-src, font-src, connect-src, media-src, object-src, frame-src, child-src, worker-src, manifest-src, prefetch-src, script-src-elem, script-src-attr, style-src-elem, style-src-attr, base-uri, form-action, frame-ancestors) or one of: sandbox, upgrade-insecure-requests, report-uri, report-to, require-trusted-types-for, trusted-types',
    ],
    [
      "Script-Src 'self'",
      'directive names use canonical (lowercase) casing — write "script-src", not "Script-Src"',
    ],
    [
      "upgrade-insecure-requests 'self'",
      '"upgrade-insecure-requests" takes no value — got "\'self\'"',
    ],
    [
      'block-all-mixed-content',
      '"block-all-mixed-content" is deprecated — use "upgrade-insecure-requests"',
    ],
    [
      "default-src 'self'; default-src 'none'",
      'duplicate directive "default-src"',
    ],
    [
      'sandbox allow-scripts allow-foo',
      'unknown sandbox flag "allow-foo" — expected one of: allow-downloads, allow-forms, allow-modals, allow-orientation-lock, allow-pointer-lock, allow-popups, allow-popups-to-escape-sandbox, allow-presentation, allow-same-origin, allow-scripts, allow-top-navigation, allow-top-navigation-by-user-activation, allow-top-navigation-to-custom-protocols',
    ],
  ];

  it.each(parity)('validateCsp(%j) === type message', (input, message) => {
    expect(issue(input)).toBe(message);
  });
});
