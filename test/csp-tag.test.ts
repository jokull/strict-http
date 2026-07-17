import { describe, expect, it } from 'vitest';
import { csp } from '../src/index.js';

const nonce = 'aGVsbG8td29ybGQ=';

describe('csp tagged template', () => {
  it('joins holes and returns the policy when valid', () => {
    const policy = csp`default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`;
    expect(policy).toBe(
      `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    );
  });

  it('works with no holes', () => {
    expect(csp`default-src 'none'`).toBe("default-src 'none'");
  });

  it('rejects an invalid static skeleton at runtime', () => {
    expect(() => csp`script-src self 'nonce-${nonce}'`).toThrowError(
      `Content-Security-Policy: CSP keywords must be single-quoted — write "'self'", not "self" (unquoted self is a host name)`,
    );
  });

  it('catches hole breakouts through the joined-policy validation', () => {
    // The space splits the token, so the first fragment trips the stray-quote rule.
    const evil = 'abc def';
    expect(() => csp`script-src 'nonce-${evil}'`).toThrowError(/stray "'" in source/);

    const quoted = "x'y";
    expect(() => csp`img-src 'nonce-${quoted}'`).toThrowError(/invalid nonce/);
  });

  it('accepts numeric interpolations', () => {
    const port = 8443;
    expect(csp`connect-src https://api.example.com:${port}`).toBe(
      'connect-src https://api.example.com:8443',
    );
  });
});
