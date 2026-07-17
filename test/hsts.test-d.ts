import { expectTypeOf, describe, it } from 'vitest';
import type { HstsIssue, IsValidHsts } from '../src/grammars/hsts.js';

describe('HstsIssue — valid values', () => {
  it('accepts well-formed HSTS header values', () => {
    expectTypeOf<IsValidHsts<'max-age=31536000'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidHsts<'max-age=63072000; includeSubDomains; preload'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidHsts<'max-age=0'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidHsts<'max-age=31536000; includeSubDomains'>>().toEqualTypeOf<true>();
    // boundary: exactly one year + preload + includeSubDomains
    expectTypeOf<IsValidHsts<'max-age=31536000; includeSubDomains; preload'>>().toEqualTypeOf<true>();
    // huge 10-digit max-age with preload
    expectTypeOf<IsValidHsts<'max-age=1000000000; includeSubDomains; preload'>>().toEqualTypeOf<true>();
    // order-independent
    expectTypeOf<IsValidHsts<'includeSubDomains; max-age=31536000'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidHsts<'preload; includeSubDomains; max-age=31536000'>>().toEqualTypeOf<true>();

    expectTypeOf<HstsIssue<'max-age=31536000'>>().toEqualTypeOf<never>();
    expectTypeOf<HstsIssue<'max-age=63072000; includeSubDomains; preload'>>().toEqualTypeOf<never>();
  });
});

describe('HstsIssue — invalid values (exact messages)', () => {
  it('rejects preload with sub-year max-age at the boundary', () => {
    expectTypeOf<
      HstsIssue<'max-age=31535999; includeSubDomains; preload'>
    >().toEqualTypeOf<'"preload" requires max-age of at least 31536000 (one year) — got "31535999"'>();
  });

  it('suggests canonical casing for miscased flags', () => {
    expectTypeOf<
      HstsIssue<'max-age=31536000; includesubdomains'>
    >().toEqualTypeOf<'directive names use canonical casing — write "includeSubDomains", not "includesubdomains"'>();
  });

  it('reports unknown directives', () => {
    expectTypeOf<
      HstsIssue<'max-age=31536000; foo'>
    >().toEqualTypeOf<'unknown directive "foo" — expected max-age, includeSubDomains or preload'>();
  });

  it('reports duplicate directives', () => {
    expectTypeOf<HstsIssue<'max-age=1; max-age=2'>>().toEqualTypeOf<'duplicate directive "max-age"'>();
  });

  it('reports a missing max-age directive', () => {
    expectTypeOf<
      HstsIssue<'includeSubDomains'>
    >().toEqualTypeOf<'Strict-Transport-Security requires a max-age directive'>();
  });

  it('reports a bad separator (missing space)', () => {
    expectTypeOf<
      HstsIssue<'max-age=100;preload'>
    >().toEqualTypeOf<'directives are separated by "; " (semicolon + space) — found ";preload"'>();
  });

  it('reports a negative max-age', () => {
    expectTypeOf<HstsIssue<'max-age=-1'>>().toEqualTypeOf<'max-age must be a non-negative integer — got "-1"'>();
  });
});

describe('HstsIssue — invalid values (rejection only)', () => {
  it('rejects a decimal max-age', () => {
    expectTypeOf<IsValidHsts<'max-age=1.5'>>().toEqualTypeOf<false>();
  });

  it('rejects preload without includeSubDomains', () => {
    expectTypeOf<IsValidHsts<'max-age=31536000; preload'>>().toEqualTypeOf<false>();
  });

  it('rejects the empty string', () => {
    expectTypeOf<HstsIssue<''>>().toEqualTypeOf<'Strict-Transport-Security must contain max-age'>();
  });

  it('rejects a bare max-age with no value', () => {
    expectTypeOf<IsValidHsts<'max-age'>>().toEqualTypeOf<false>();
  });
});

describe('HstsIssue — control characters', () => {
  it('rejects CR/LF before any grammar rule', () => {
    expectTypeOf<
      HstsIssue<'max-age=0\r\nX: y'>
    >().toEqualTypeOf<'value must not contain control characters — header-injection risk'>();
  });
});

describe('HstsIssue — wide strings pass through', () => {
  it('does not flag the unconstrained string type', () => {
    expectTypeOf<HstsIssue<string>>().toEqualTypeOf<never>();
    // no issue detectable at the type level → treated as valid (checked at runtime)
    expectTypeOf<IsValidHsts<string>>().toEqualTypeOf<true>();
  });
});
