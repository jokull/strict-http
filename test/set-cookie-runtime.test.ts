import { describe, expect, it } from 'vitest';
import { validateCookieHeader, validateSetCookie } from '../src/index.js';

/** Assert a cookie is rejected with an exact message. */
function issue(cookie: string): string {
  const r = validateSetCookie(cookie);
  expect(r.ok).toBe(false);
  return r.ok ? '' : r.error.message;
}

function headerIssue(header: string): string {
  const r = validateCookieHeader(header);
  expect(r.ok).toBe(false);
  return r.ok ? '' : r.error.message;
}

/** The runtime error code for a rejected cookie (empty string if it passed). */
function code(cookie: string): string {
  const r = validateSetCookie(cookie);
  expect(r.ok).toBe(false);
  return r.ok ? '' : r.error.code;
}

describe('validateSetCookie — valid cases', () => {
  it('accepts a bare name=value pair', () => {
    expect(validateSetCookie('id=abc123')).toEqual({ ok: true });
  });

  it('accepts an empty value', () => {
    expect(validateSetCookie('id=')).toEqual({ ok: true });
  });

  it('accepts a quoted value', () => {
    expect(validateSetCookie('id="hello"')).toEqual({ ok: true });
  });

  it('accepts token special characters in the name', () => {
    expect(validateSetCookie("my.cookie_name!#$%&'*+-.^_`|~=v")).toEqual({ ok: true });
  });

  it('accepts the boolean flags', () => {
    expect(validateSetCookie('id=a; Secure; HttpOnly; Partitioned')).toEqual({ ok: true });
  });

  it('accepts a valid IMF-fixdate Expires', () => {
    expect(validateSetCookie('id=a; Expires=Wed, 21 Oct 2026 07:28:00 GMT')).toEqual({
      ok: true,
    });
  });

  it('accepts every weekday and month', () => {
    expect(validateSetCookie('id=a; Expires=Sun, 01 Jan 2000 00:00:00 GMT')).toEqual({
      ok: true,
    });
    expect(validateSetCookie('id=a; Expires=Fri, 31 Dec 1999 23:59:59 GMT')).toEqual({
      ok: true,
    });
  });

  it('accepts positive, negative and zero Max-Age', () => {
    expect(validateSetCookie('id=a; Max-Age=3600')).toEqual({ ok: true });
    expect(validateSetCookie('id=a; Max-Age=-1')).toEqual({ ok: true });
    expect(validateSetCookie('id=a; Max-Age=0')).toEqual({ ok: true });
  });

  it('accepts a valid Domain and Path', () => {
    expect(validateSetCookie('id=a; Domain=example.com; Path=/foo/bar')).toEqual({ ok: true });
  });

  it('accepts SameSite and Priority values', () => {
    expect(validateSetCookie('id=a; SameSite=Strict')).toEqual({ ok: true });
    expect(validateSetCookie('id=a; SameSite=Lax')).toEqual({ ok: true });
    expect(validateSetCookie('id=a; SameSite=None; Secure')).toEqual({ ok: true });
    expect(validateSetCookie('id=a; Priority=Low')).toEqual({ ok: true });
    expect(validateSetCookie('id=a; Priority=Medium')).toEqual({ ok: true });
    expect(validateSetCookie('id=a; Priority=High')).toEqual({ ok: true });
  });

  it('accepts a well-formed __Host- cookie', () => {
    expect(validateSetCookie('__Host-id=a; Secure; Path=/')).toEqual({ ok: true });
  });

  it('accepts a well-formed __Secure- cookie', () => {
    expect(validateSetCookie('__Secure-id=a; Secure')).toEqual({ ok: true });
  });

  it('accepts Partitioned together with Secure', () => {
    expect(validateSetCookie('id=a; Secure; Partitioned')).toEqual({ ok: true });
  });
});

describe('validateSetCookie — name & value rules', () => {
  it('rejects a missing "="', () => {
    expect(issue('idvalue')).toBe('missing "=" between cookie name and value — got "idvalue"');
  });

  it('rejects an empty name', () => {
    expect(issue('=abc')).toBe('cookie name must not be empty');
  });

  it('rejects an invalid character in the name (reports leftmost)', () => {
    expect(issue('na me=v')).toContain('invalid character " " in cookie name "na me"');
    expect(issue('a@b=v')).toContain('invalid character "@" in cookie name "a@b"');
  });

  it('rejects forbidden value characters', () => {
    expect(issue('id=a b')).toContain('invalid character " " in the value of cookie "id"');
    expect(issue('id=a"b')).toContain('invalid character """ in the value of cookie "id"');
    expect(issue('id=a,b')).toContain('invalid character "," in the value of cookie "id"');
    expect(issue('id=a\\b')).toContain('invalid character "\\" in the value of cookie "id"');
  });

  it('reports forbidden value chars in needle order, not leftmost position', () => {
    // backslash appears first positionally, but space is checked first.
    expect(issue('id=a\\ b')).toContain('invalid character " " in the value of cookie "id"');
    // comma before backslash positionally -> comma wins, but DQUOTE outranks comma.
    expect(issue('id=a,"b')).toContain('invalid character """ in the value of cookie "id"');
  });

  it('checks the unquoted inner value for forbidden characters', () => {
    expect(issue('id="a b"')).toContain('invalid character " " in the value of cookie "id"');
  });
});

describe('validateSetCookie — attribute separator rules', () => {
  it('rejects a doubled ";" (empty piece)', () => {
    expect(issue('id=a;; Secure')).toBe('empty attribute — remove the doubled ";"');
  });

  it('rejects a stray ";" (bare space piece)', () => {
    expect(issue('id=a; ')).toBe('empty attribute — remove the stray ";"');
  });

  it('rejects a missing separator space', () => {
    expect(issue('id=a;Secure')).toBe(
      'attributes are separated by "; " (semicolon + space) — found ";Secure"',
    );
  });

  it('rejects extra whitespace before an attribute', () => {
    expect(issue('id=a;  Secure')).toBe(
      'attributes are separated by exactly "; " (one space) — extra whitespace before " Secure"',
    );
  });
});

describe('validateSetCookie — attribute value rules', () => {
  it('rejects a bad Expires date without Date parsing', () => {
    expect(issue('id=a; Expires=notadate')).toBe(
      'Expires must be an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "notadate"',
    );
    // 3-digit day, wrong month casing, 2-digit year all rejected structurally.
    expect(issue('id=a; Expires=Wed, 210 Oct 2026 07:28:00 GMT')).toContain('Expires must be');
    expect(issue('id=a; Expires=Wed, 21 October 2026 07:28:00 GMT')).toContain('Expires must be');
    expect(issue('id=a; Expires=Wed, 21 Oct 26 07:28:00 GMT')).toContain('Expires must be');
    expect(issue('id=a; Expires=Wed, 21 Oct 2026 7:28:00 GMT')).toContain('Expires must be');
    expect(issue('id=a; Expires=Xyz, 21 Oct 2026 07:28:00 GMT')).toContain('Expires must be');
    expect(issue('id=a; Expires=Wed, 21 Oct 2026 07:28:00 UTC')).toContain('Expires must be');
  });

  it('rejects a non-integer Max-Age', () => {
    expect(issue('id=a; Max-Age=1.5')).toBe(
      'Max-Age must be an integer number of seconds — got "1.5"',
    );
    expect(issue('id=a; Max-Age=')).toBe('Max-Age must be an integer number of seconds — got ""');
    expect(issue('id=a; Max-Age=-')).toContain('Max-Age must be an integer');
    expect(issue('id=a; Max-Age=1e3')).toContain('Max-Age must be an integer');
  });

  it('rejects an empty Domain', () => {
    expect(issue('id=a; Domain=')).toBe('Domain must not be empty');
  });

  it('rejects a leading-dot Domain with the drop-the-dot message', () => {
    expect(issue('id=a; Domain=.example.com')).toBe(
      'drop the leading dot — write "Domain=example.com" (RFC 6265 ignores it)',
    );
  });

  it('rejects invalid Domain characters', () => {
    expect(issue('id=a; Domain=exa mple.com')).toContain('invalid character " " in Domain');
    expect(issue('id=a; Domain=example.com:8080')).toContain('invalid character ":" in Domain');
  });

  it('rejects a Path not starting with "/"', () => {
    expect(issue('id=a; Path=foo')).toBe('Path must start with "/" — got "foo"');
  });

  it('rejects a Path containing spaces', () => {
    expect(issue('id=a; Path=/a b')).toBe('Path "/a b" must not contain spaces');
  });

  it('rejects invalid SameSite / Priority values', () => {
    expect(issue('id=a; SameSite=Bad')).toBe(
      'SameSite must be "Strict", "Lax" or "None" — got "Bad"',
    );
    expect(issue('id=a; Priority=Ultra')).toBe(
      'Priority must be "Low", "Medium" or "High" — got "Ultra"',
    );
  });
});

describe('validateSetCookie — unknown attribute rules', () => {
  it('rejects a wholly unknown attribute', () => {
    expect(issue('id=a; Foo=bar')).toBe(
      'unknown attribute "Foo=bar" — expected Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite, Priority or Partitioned',
    );
  });

  it('rejects a correctly-cased flag given a value', () => {
    expect(issue('id=a; Secure=1')).toBe(
      '"Secure" is a boolean flag and takes no value — write just "Secure"',
    );
    expect(issue('id=a; HttpOnly=1')).toBe(
      '"HttpOnly" is a boolean flag and takes no value — write just "HttpOnly"',
    );
  });

  it('rejects a valued attribute written with no value', () => {
    expect(issue('id=a; Domain')).toBe('"Domain" requires a value — write "Domain=…"');
    expect(issue('id=a; SameSite')).toBe('"SameSite" requires a value — write "SameSite=…"');
  });

  it('rejects wrong casing with a canonical suggestion', () => {
    expect(issue('id=a; secure')).toBe(
      'attribute names use canonical casing — write "Secure", not "secure"',
    );
    expect(issue('id=a; samesite=Lax')).toBe(
      'attribute names use canonical casing — write "SameSite", not "samesite"',
    );
    expect(issue('id=a; MAX-AGE=1')).toBe(
      'attribute names use canonical casing — write "Max-Age", not "MAX-AGE"',
    );
  });
});

describe('validateSetCookie — duplicate detection', () => {
  it('rejects a duplicate flag', () => {
    expect(issue('id=a; Secure; Secure')).toBe('duplicate attribute "Secure"');
  });

  it('rejects a duplicate valued attribute by canonical key', () => {
    expect(issue('id=a; Path=/; Path=/x')).toBe('duplicate attribute "Path"');
  });
});

describe('validateSetCookie — cross checks', () => {
  it('requires Secure for SameSite=None', () => {
    expect(issue('id=a; SameSite=None')).toBe(
      'SameSite=None requires Secure — browsers reject SameSite=None cookies without it',
    );
  });

  it('requires Secure for Partitioned', () => {
    expect(issue('id=a; Partitioned')).toBe('Partitioned (CHIPS) cookies require Secure');
  });

  it('enforces the __Host- prefix rules in order', () => {
    expect(issue('__Host-id=a')).toBe('"__Host-" cookies require Secure');
    expect(issue('__Host-id=a; Secure')).toBe('"__Host-" cookies require exactly "Path=/"');
    expect(issue('__Host-id=a; Secure; Path=/foo')).toBe(
      '"__Host-" cookies require exactly "Path=/"',
    );
    expect(issue('__Host-id=a; Secure; Path=/; Domain=example.com')).toBe(
      '"__Host-" cookies must not set Domain',
    );
  });

  it('enforces the __Secure- prefix rule', () => {
    expect(issue('__Secure-id=a')).toBe('"__Secure-" cookies require Secure');
  });

  it('orders SameSite=None before prefix checks', () => {
    // SameSite=None missing Secure is reported before the __Host- Secure rule.
    expect(issue('__Host-id=a; SameSite=None')).toBe(
      'SameSite=None requires Secure — browsers reject SameSite=None cookies without it',
    );
  });
});

describe('validateCookieHeader', () => {
  it('accepts well-formed header pairs', () => {
    expect(validateCookieHeader('session=abc; theme=dark')).toEqual({ ok: true });
    expect(validateCookieHeader('only=one')).toEqual({ ok: true });
  });

  it('rejects a pair with no "="', () => {
    expect(headerIssue('session')).toBe(
      'missing "=" in cookie pair "session" — the Cookie header is "name=value" pairs separated by "; "',
    );
    expect(headerIssue('a=1; broken')).toBe(
      'missing "=" in cookie pair "broken" — the Cookie header is "name=value" pairs separated by "; "',
    );
  });

  it('rejects an invalid name token', () => {
    expect(headerIssue('a b=1')).toContain('invalid character " " in cookie name "a b"');
  });

  it('rejects a forbidden value character', () => {
    expect(headerIssue('a=1,2')).toContain('invalid character "," in the value of cookie "a"');
  });

  it('rejects duplicate cookie names', () => {
    expect(headerIssue('a=1; a=2')).toBe('duplicate cookie "a"');
  });
});

describe('parity with the type-level SetCookieIssue<S>', () => {
  // Each expected string was verified to be identical to the compile-time
  // SetCookieIssue<S> output (checked via a type-level Exact<> assertion).
  const cases: Array<[string, string]> = [
    ['=abc', 'cookie name must not be empty'],
    [
      'na me=v',
      'invalid character " " in cookie name "na me" — names are RFC 2616 tokens (letters, digits and ! # $ % & \' * + - . ^ _ ` | ~)',
    ],
    [
      'id=a b',
      'invalid character " " in the value of cookie "id" — whitespace, DQUOTE, comma, semicolon and backslash must be percent-encoded (RFC 6265 cookie-octet)',
    ],
    ['idvalue', 'missing "=" between cookie name and value — got "idvalue"'],
    ['id=a; Secure; Secure', 'duplicate attribute "Secure"'],
    ['id=a; SameSite=Bad', 'SameSite must be "Strict", "Lax" or "None" — got "Bad"'],
    ['id=a; Priority=Ultra', 'Priority must be "Low", "Medium" or "High" — got "Ultra"'],
    ['id=a; Max-Age=1.5', 'Max-Age must be an integer number of seconds — got "1.5"'],
    [
      'id=a; Expires=notadate',
      'Expires must be an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "notadate"',
    ],
    [
      'id=a; Domain=.example.com',
      'drop the leading dot — write "Domain=example.com" (RFC 6265 ignores it)',
    ],
    ['id=a; Path=foo', 'Path must start with "/" — got "foo"'],
    [
      'id=a; SameSite=None',
      'SameSite=None requires Secure — browsers reject SameSite=None cookies without it',
    ],
    ['__Host-id=a; Secure', '"__Host-" cookies require exactly "Path=/"'],
    ['id=a; secure', 'attribute names use canonical casing — write "Secure", not "secure"'],
    [
      'id=a; Foo=bar',
      'unknown attribute "Foo=bar" — expected Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite, Priority or Partitioned',
    ],
  ];

  for (const [input, expected] of cases) {
    it(`matches for ${JSON.stringify(input)}`, () => {
      expect(validateSetCookie(input)).toMatchObject({ ok: false, error: { message: expected } });
    });
  }
});

describe('error codes are stable', () => {
  // Pins the runtime-only `error.code` (never part of the type-level parity
  // surface) so downstream branching/telemetry can rely on these ids.
  const cases: Array<[string, string]> = [
    ['id=a\r\nX: y', 'control-character'], // CTL screen
    ['idvalue', 'missing-equals'],
    ['=abc', 'empty-name'],
    ['na me=v', 'invalid-name-character'],
    ['id=a b', 'invalid-value-character'],
    ['id=a;Secure', 'bad-separator'],
    ['id=a; Foo=bar', 'unknown-attribute'],
    ['id=a; secure', 'canonical-casing'], // casing code
    ['id=a; Max-Age=1.5', 'invalid-max-age'],
    ['id=a; Secure; Secure', 'duplicate-attribute'], // duplicate code
    ['id=a; SameSite=None', 'samesite-none-requires-secure'], // cross-check code
    ['__Host-id=a; Secure', 'host-prefix-requires-root-path'],
    ['a=1; a=2', 'duplicate-cookie'], // via validateCookieHeader below
  ];

  for (const [input, expected] of cases.slice(0, -1)) {
    it(`codes ${JSON.stringify(input)} as ${expected}`, () => {
      expect(code(input)).toBe(expected);
    });
  }

  it('codes a duplicate cookie header as duplicate-cookie', () => {
    const r = validateCookieHeader('a=1; a=2');
    expect(r.ok).toBe(false);
    expect(r.ok ? '' : r.error.code).toBe('duplicate-cookie');
  });
});
