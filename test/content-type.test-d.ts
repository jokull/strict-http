import { expectTypeOf, describe, it } from 'vitest';
import type { ContentTypeIssue, IsValidContentType } from '../src/grammars/content-type.js';

describe('ContentTypeIssue — valid values', () => {
  it('accepts media types with and without parameters', () => {
    expectTypeOf<IsValidContentType<'text/html'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidContentType<'text/html; charset=utf-8'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidContentType<'multipart/form-data; boundary=abc123'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidContentType<'application/json'>>().toEqualTypeOf<true>();

    expectTypeOf<ContentTypeIssue<'text/html'>>().toEqualTypeOf<never>();
    expectTypeOf<ContentTypeIssue<'text/html; charset=utf-8'>>().toEqualTypeOf<never>();
  });
});

describe('ContentTypeIssue — invalid values (exact messages)', () => {
  it('rejects the empty string', () => {
    expectTypeOf<
      ContentTypeIssue<''>
    >().toEqualTypeOf<'Content-Type must be a media type like "text/html"'>();
  });

  it('lints a miscased media type', () => {
    expectTypeOf<
      ContentTypeIssue<'Text/HTML'>
    >().toEqualTypeOf<'media types are lowercase — write "text/html", not "Text/HTML"'>();
  });

  it('lints a miscased charset value', () => {
    expectTypeOf<
      ContentTypeIssue<'text/html; charset=UTF-8'>
    >().toEqualTypeOf<'charset values are lowercase — write "charset=utf-8", not "charset=UTF-8"'>();
  });

  it('rejects a media type without a slash', () => {
    expectTypeOf<
      ContentTypeIssue<'text'>
    >().toEqualTypeOf<'media type must be "type/subtype" — got "text"'>();
  });

  it('rejects an empty subtype', () => {
    expectTypeOf<
      ContentTypeIssue<'text/'>
    >().toEqualTypeOf<'media type is missing a subtype after "/" — got "text/"'>();
  });

  it('rejects a missing separator space', () => {
    expectTypeOf<
      ContentTypeIssue<'text/html;charset=utf-8'>
    >().toEqualTypeOf<'parameters are separated by "; " (semicolon + space) — found ";charset=utf-8"'>();
  });

  it('rejects an unknown parameter', () => {
    expectTypeOf<
      ContentTypeIssue<'text/html; foo=bar'>
    >().toEqualTypeOf<'unknown parameter "foo=bar" — Content-Type accepts charset and boundary'>();
  });

  it('rejects a bare charset with no value', () => {
    expectTypeOf<
      ContentTypeIssue<'text/html; charset'>
    >().toEqualTypeOf<'"charset" requires a value — write "charset=…"'>();
  });

  it('screens control characters first', () => {
    expectTypeOf<
      ContentTypeIssue<'text/html\r\n'>
    >().toEqualTypeOf<'value must not contain control characters — header-injection risk'>();
  });
});

describe('ContentTypeIssue — invalid values (rejection only)', () => {
  it('rejects a miscased parameter name', () => {
    expectTypeOf<IsValidContentType<'text/html; Charset=utf-8'>>().toEqualTypeOf<false>();
  });
});

describe('ContentTypeIssue — wide strings pass through', () => {
  it('does not flag the unconstrained string type', () => {
    expectTypeOf<ContentTypeIssue<string>>().toEqualTypeOf<never>();
    expectTypeOf<IsValidContentType<string>>().toEqualTypeOf<true>();
  });
});
