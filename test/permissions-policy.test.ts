import { describe, expect, it } from 'vitest';
import { validatePermissionsPolicy } from '../src/grammars/permissions-policy.runtime.js';

const issue = (v: string): string | null => {
  const r = validatePermissionsPolicy(v);
  return r.ok ? null : r.error.message;
};

const code = (v: string): string | null => {
  const r = validatePermissionsPolicy(v);
  return r.ok ? null : r.error.code;
};

describe('validatePermissionsPolicy — valid values', () => {
  it('accepts the deny-all and single-keyword allowlists', () => {
    expect(validatePermissionsPolicy('camera=()')).toEqual({ ok: true });
    expect(validatePermissionsPolicy('geolocation=(self)')).toEqual({ ok: true });
    expect(validatePermissionsPolicy('picture-in-picture=(src)')).toEqual({ ok: true });
  });

  it('accepts the bare star and empty allowlist', () => {
    expect(validatePermissionsPolicy('fullscreen=*')).toEqual({ ok: true });
    expect(validatePermissionsPolicy('microphone=()')).toEqual({ ok: true });
  });

  it('accepts keyword + origin and origin-only lists', () => {
    expect(validatePermissionsPolicy('camera=(self "https://example.com")')).toEqual({
      ok: true,
    });
    expect(validatePermissionsPolicy('geolocation=("https://maps.example.com")')).toEqual({
      ok: true,
    });
    expect(
      validatePermissionsPolicy('usb=("https://a.example.com" "https://b.example.com")'),
    ).toEqual({ ok: true });
  });

  it('accepts a multi-entry policy', () => {
    expect(
      validatePermissionsPolicy('camera=(), microphone=(), geolocation=(self)'),
    ).toEqual({ ok: true });
  });
});

describe('validatePermissionsPolicy — didactic (anti-CSP) errors', () => {
  it("flags a single-quoted keyword — the classic CSP-muscle-memory bug", () => {
    expect(issue("camera=('self')")).toBe(
      "Permissions-Policy uses unquoted keywords — write self, not 'self' (the opposite of CSP)",
    );
  });

  it('flags a double-quoted keyword', () => {
    expect(issue('camera=("self")')).toBe(
      'self is a keyword — write it unquoted; only origins take double quotes',
    );
    expect(issue('camera=("src")')).toBe(
      'src is a keyword — write it unquoted; only origins take double quotes',
    );
  });

  it('flags an unquoted origin inside a list', () => {
    expect(issue('camera=(https://a.com)')).toBe(
      'origins must be double-quoted — write ""https://a.com"", not "https://a.com"',
    );
  });

  it('flags a bare value without parentheses', () => {
    expect(issue('camera=self')).toBe('allowlists are parenthesized — write "camera=(self)"');
    expect(issue('geolocation=none')).toBe(
      'allowlists are parenthesized — write "geolocation=(none)"',
    );
  });

  it('flags an unterminated allowlist', () => {
    expect(issue('camera=(self')).toBe('unterminated allowlist "(self" — add the closing ")"');
  });

  it('flags a bad origin (missing scheme / spaces)', () => {
    expect(issue('camera=("example.com")')).toBe(
      'origin "example.com" must be an absolute http(s) origin — write e.g. "https://example.com"',
    );
    expect(issue('camera=(example.com)')).toBe(
      'invalid allowlist item "example.com" in "camera" — expected self, src or a double-quoted origin',
    );
  });

  it('flags extra whitespace in a list', () => {
    expect(issue('camera=(self  src)')).toBe('extra whitespace in allowlist of "camera"');
  });
});

describe('validatePermissionsPolicy — feature-name errors', () => {
  it('flags a miscased feature name', () => {
    expect(issue('Camera=()')).toBe('feature names are lowercase — write "camera", not "Camera"');
  });

  it('flags an invalid feature character', () => {
    expect(issue('ca_mera=()')).toBe(
      'invalid character "_" in feature name "ca_mera" — features are lowercase letters, digits and "-"',
    );
  });

  it('flags a missing "="', () => {
    expect(issue('camera')).toBe('entry must be "feature=allowlist" — got "camera"');
  });
});

describe('validatePermissionsPolicy — separator & structural errors', () => {
  it('rejects empty input', () => {
    expect(issue('')).toBe('Permissions-Policy must contain at least one entry');
  });

  it('rejects a comma without a following space', () => {
    expect(issue('camera=(),microphone=()')).toBe(
      'entries are separated by ", " (comma + space) — found ",microphone=()"',
    );
  });

  it('rejects extra whitespace between entries', () => {
    expect(issue('camera=(),  microphone=()')).toBe(
      'entries are separated by exactly ", " (one space) — extra whitespace before " microphone=()"',
    );
  });

  it('rejects a doubled comma and leading whitespace', () => {
    expect(issue('camera=(),, microphone=()')).toBe('empty entry — remove the doubled ","');
    expect(issue(' camera=()')).toBe('unexpected leading whitespace in " camera=()"');
  });

  it('flags a duplicate feature by canonical key', () => {
    expect(issue('camera=(), camera=(self)')).toBe('duplicate feature "camera"');
  });

  it('checks per-entry errors before duplicate detection', () => {
    // second entry has a quoting error, reported before any dup check
    expect(issue("camera=(), camera=('self')")).toBe(
      "Permissions-Policy uses unquoted keywords — write self, not 'self' (the opposite of CSP)",
    );
  });
});

describe('validatePermissionsPolicy — control characters', () => {
  const CTL = 'value must not contain control characters — header-injection risk';

  it('rejects CR/LF, trailing space and tab before any other rule', () => {
    expect(validatePermissionsPolicy('camera=()\r\nX: y')).toMatchObject({ ok: false, error: { message: CTL } });
    expect(validatePermissionsPolicy('camera=()\t')).toMatchObject({ ok: false, error: { message: CTL } });
  });
});

// ── stable programmatic codes (never appear in compiler output) ─────────────

describe('error codes are stable', () => {
  const cases: Array<[string, string]> = [
    ['camera=()\r\nX: y', 'control-character'],
    ['', 'empty-value'],
    ["camera=('self')", 'quoted-keyword'],
    ['camera=("self")', 'double-quoted-keyword'],
    ['camera=(https://a.com)', 'unquoted-origin'],
    ['camera=self', 'bare-allowlist'],
    ['camera=(self', 'unterminated-allowlist'],
    ['Camera=()', 'feature-casing'],
    ['ca_mera=()', 'invalid-feature-character'],
    ['camera', 'missing-equals'],
    ['camera=(), camera=(self)', 'duplicate-feature'],
    ['camera=(),microphone=()', 'bad-separator'],
  ];

  it.each(cases)('validatePermissionsPolicy(%j).error.code === %j', (input, expected) => {
    expect(code(input)).toBe(expected);
  });
});

// ── type/runtime parity: identical messages returned at runtime ─────────────

describe('type-level ↔ runtime parity (exact messages)', () => {
  const parity: Array<[string, string]> = [
    ['camera=()\r\nX: y', 'value must not contain control characters — header-injection risk'],
    [
      "camera=('self')",
      "Permissions-Policy uses unquoted keywords — write self, not 'self' (the opposite of CSP)",
    ],
    ['camera=("self")', 'self is a keyword — write it unquoted; only origins take double quotes'],
    [
      'camera=(https://a.com)',
      'origins must be double-quoted — write ""https://a.com"", not "https://a.com"',
    ],
    ['camera=self', 'allowlists are parenthesized — write "camera=(self)"'],
    ['Camera=()', 'feature names are lowercase — write "camera", not "Camera"'],
    ['camera', 'entry must be "feature=allowlist" — got "camera"'],
    ['camera=(), camera=(self)', 'duplicate feature "camera"'],
    [
      'camera=(),microphone=()',
      'entries are separated by ", " (comma + space) — found ",microphone=()"',
    ],
    ['camera=(self', 'unterminated allowlist "(self" — add the closing ")"'],
  ];

  it.each(parity)('validatePermissionsPolicy(%j) === type message', (input, message) => {
    expect(issue(input)).toBe(message);
  });
});
