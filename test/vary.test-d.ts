import { expectTypeOf, describe, it } from 'vitest';
import type { VaryIssue, IsValidVary } from '../src/grammars/vary.js';

describe('VaryIssue — valid values', () => {
  it('accepts "*" and header-name lists', () => {
    expectTypeOf<IsValidVary<'*'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidVary<'Accept'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidVary<'Accept-Encoding, Accept-Language'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidVary<'Accept, Accept-Encoding, User-Agent'>>().toEqualTypeOf<true>();

    expectTypeOf<VaryIssue<'*'>>().toEqualTypeOf<never>();
    expectTypeOf<VaryIssue<'Accept-Encoding, Accept-Language'>>().toEqualTypeOf<never>();
  });
});

describe('VaryIssue — invalid values (exact messages)', () => {
  it('rejects the empty string', () => {
    expectTypeOf<VaryIssue<''>>().toEqualTypeOf<'Vary must list header names or be "*"'>();
  });

  it('rejects "*" mixed with names', () => {
    expectTypeOf<
      VaryIssue<'*, Accept'>
    >().toEqualTypeOf<'"*" must be the only member of Vary'>();
  });

  it('rejects a missing separator space', () => {
    expectTypeOf<
      VaryIssue<'Accept,Accept-Language'>
    >().toEqualTypeOf<'header names are separated by ", " (comma + space) — found ",Accept-Language"'>();
  });

  it('rejects a case-insensitive duplicate', () => {
    expectTypeOf<
      VaryIssue<'Accept, accept'>
    >().toEqualTypeOf<'duplicate header name "accept" in Vary'>();
  });

  it('rejects an invalid character in a name', () => {
    expectTypeOf<
      VaryIssue<'Accept, foo/bar'>
    >().toEqualTypeOf<'invalid character "/" in header name "foo/bar" — names are RFC 9110 tokens (letters, digits and ! # $ % & \' * + - . ^ _ ` | ~)'>();
  });

  it('screens control characters first', () => {
    expectTypeOf<
      VaryIssue<'Accept\r\n'>
    >().toEqualTypeOf<'value must not contain control characters — header-injection risk'>();
  });
});

describe('VaryIssue — invalid values (rejection only)', () => {
  it('rejects extra whitespace after the separator', () => {
    expectTypeOf<IsValidVary<'Accept,  Accept-Language'>>().toEqualTypeOf<false>();
  });
});

describe('VaryIssue — wide strings pass through', () => {
  it('does not flag the unconstrained string type', () => {
    expectTypeOf<VaryIssue<string>>().toEqualTypeOf<never>();
    expectTypeOf<IsValidVary<string>>().toEqualTypeOf<true>();
  });
});
