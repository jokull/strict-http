import { expectTypeOf, describe, it } from 'vitest';
import type { ETagIssue, IsValidETag } from '../src/grammars/etag.js';

describe('ETagIssue — valid values', () => {
  it('accepts well-formed entity-tags', () => {
    expectTypeOf<IsValidETag<'"abc"'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidETag<'W/"abc"'>>().toEqualTypeOf<true>();
    // empty opaque-tag is legal
    expectTypeOf<IsValidETag<'""'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidETag<'W/""'>>().toEqualTypeOf<true>();
    // punctuation inside etagc range (%x23-7E) is fine
    expectTypeOf<IsValidETag<'"1.0-beta+exp"'>>().toEqualTypeOf<true>();
    // long opaque tag — the containment probe stays non-recursive
    expectTypeOf<
      IsValidETag<'"33a64df551425fcc55e4d42a148795d9f25f89d4-deadbeefcafebabe0123456789abcdef"'>
    >().toEqualTypeOf<true>();

    expectTypeOf<ETagIssue<'"abc"'>>().toEqualTypeOf<never>();
    expectTypeOf<ETagIssue<'W/""'>>().toEqualTypeOf<never>();
  });
});

describe('ETagIssue — invalid values (exact messages)', () => {
  it('gives the classic unquoted ETag a didactic message', () => {
    expectTypeOf<
      ETagIssue<'abc123'>
    >().toEqualTypeOf<'ETag values must be quoted — write "abc123" (RFC 9110 entity-tag)'>();
  });

  it('suggests uppercase for a lowercase weak indicator', () => {
    expectTypeOf<
      ETagIssue<'w/"a"'>
    >().toEqualTypeOf<'the weak indicator must be uppercase "W/" — write "W/\"a\"", not "w/\"a\""'>();
  });

  it('reports a missing closing DQUOTE', () => {
    expectTypeOf<
      ETagIssue<'"unclosed'>
    >().toEqualTypeOf<'ETag "\"unclosed" is missing its closing DQUOTE'>();
  });

  it('reports a missing opening DQUOTE', () => {
    expectTypeOf<
      ETagIssue<'unopened"'>
    >().toEqualTypeOf<'ETag "unopened\"" is missing its opening DQUOTE'>();
  });

  it('rejects an interior space in the opaque-tag', () => {
    expectTypeOf<
      ETagIssue<'"a b"'>
    >().toEqualTypeOf<'invalid character " " in ETag opaque-tag — etagc forbids DQUOTE, whitespace and comma (RFC 9110)'>();
  });

  it('rejects the empty string', () => {
    expectTypeOf<ETagIssue<''>>().toEqualTypeOf<'ETag must not be empty'>();
  });
});

describe('ETagIssue — invalid values (rejection only)', () => {
  it('rejects an interior comma', () => {
    expectTypeOf<IsValidETag<'"a,b"'>>().toEqualTypeOf<false>();
  });

  it('rejects an interior DQUOTE', () => {
    expectTypeOf<IsValidETag<'"a"b"'>>().toEqualTypeOf<false>();
  });

  it('rejects a lowercase weak prefix on a valid opaque-tag', () => {
    expectTypeOf<IsValidETag<'w/"abc"'>>().toEqualTypeOf<false>();
  });
});

describe('ETagIssue — control characters', () => {
  it('rejects CR/LF before any grammar rule', () => {
    expectTypeOf<
      ETagIssue<'"abc\r\n"'>
    >().toEqualTypeOf<'value must not contain control characters — header-injection risk'>();
  });
});

describe('ETagIssue — wide strings pass through', () => {
  it('does not flag the unconstrained string type', () => {
    expectTypeOf<ETagIssue<string>>().toEqualTypeOf<never>();
    expectTypeOf<IsValidETag<string>>().toEqualTypeOf<true>();
  });
});
