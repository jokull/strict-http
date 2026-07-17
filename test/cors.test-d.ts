import { expectTypeOf } from 'vitest';
import type {
  AllowCredentialsIssue,
  AllowHeadersIssue,
  AllowMethodsIssue,
  AllowOriginIssue,
  CorsMaxAgeIssue,
  IsValidAllowCredentials,
  IsValidAllowHeaders,
  IsValidAllowMethods,
  IsValidAllowOrigin,
  IsValidCorsMaxAge,
} from '../src/grammars/cors.js';

// ── valid literals (issue is never / IsValid is true) ───────────────────────

expectTypeOf<AllowOriginIssue<'*'>>().toEqualTypeOf<never>();
expectTypeOf<AllowOriginIssue<'https://example.com'>>().toEqualTypeOf<never>();
expectTypeOf<AllowOriginIssue<'https://example.com:8443'>>().toEqualTypeOf<never>();
expectTypeOf<AllowOriginIssue<'http://localhost:3000'>>().toEqualTypeOf<never>();
expectTypeOf<IsValidAllowOrigin<'https://sub.example.co.uk'>>().toEqualTypeOf<true>();

expectTypeOf<AllowMethodsIssue<'*'>>().toEqualTypeOf<never>();
expectTypeOf<AllowMethodsIssue<'GET, POST, OPTIONS'>>().toEqualTypeOf<never>();
expectTypeOf<IsValidAllowMethods<'GET'>>().toEqualTypeOf<true>();

expectTypeOf<AllowHeadersIssue<'Content-Type, Authorization'>>().toEqualTypeOf<never>();
expectTypeOf<AllowHeadersIssue<'*'>>().toEqualTypeOf<never>();

expectTypeOf<AllowCredentialsIssue<'true'>>().toEqualTypeOf<never>();

expectTypeOf<CorsMaxAgeIssue<'600'>>().toEqualTypeOf<never>();
expectTypeOf<CorsMaxAgeIssue<'0'>>().toEqualTypeOf<never>();
expectTypeOf<CorsMaxAgeIssue<'-1'>>().toEqualTypeOf<never>();

// ── invalid literals with EXACT message assertions ──────────────────────────

// (1) the classic list rejection
expectTypeOf<AllowOriginIssue<'https://a.com, https://b.com'>>().toEqualTypeOf<
  'Access-Control-Allow-Origin takes a single origin or "*" — a list is not valid (browsers reject it); echo the matching origin per-request instead'
>();

// (2) "null" is dangerous
expectTypeOf<AllowOriginIssue<'null'>>().toEqualTypeOf<
  '"null" is a dangerous Allow-Origin — any sandboxed document matches it; echo a specific origin instead'
>();

// (3) trailing slash → dedicated message
expectTypeOf<AllowOriginIssue<'https://example.com/'>>().toEqualTypeOf<
  'Allow-Origin is a bare origin — drop the trailing "/"'
>();

// (4) a path is not an origin
expectTypeOf<AllowOriginIssue<'https://a.com/path'>>().toEqualTypeOf<
  'Access-Control-Allow-Origin is an origin, not a URL — remove the path from "https://a.com/path"'
>();

// (5) lowercase methods → casing suggestion (first bad token wins)
expectTypeOf<AllowMethodsIssue<'get, post'>>().toEqualTypeOf<
  'methods are uppercase — write "GET", not "get"'
>();

// (6) unknown method
expectTypeOf<AllowMethodsIssue<'FETCH'>>().toEqualTypeOf<
  '"FETCH" is not a valid method — expected GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS'
>();

// (7) credentials "false" has a dedicated message
expectTypeOf<AllowCredentialsIssue<'false'>>().toEqualTypeOf<
  'Access-Control-Allow-Credentials has no "false" value — omit the header instead'
>();

// (8) credentials casing
expectTypeOf<AllowCredentialsIssue<'True'>>().toEqualTypeOf<
  'Access-Control-Allow-Credentials is lowercase "true" — write "true", not "True"'
>();

// (9) max-age fractional
expectTypeOf<CorsMaxAgeIssue<'1.5'>>().toEqualTypeOf<
  'Access-Control-Max-Age must be a non-negative integer number of seconds (or -1) — got "1.5"'
>();

// (10) "*" mixed into a list
expectTypeOf<AllowMethodsIssue<'GET, *'>>().toEqualTypeOf<'"*" must be the only member'>();

// (11) duplicate method
expectTypeOf<AllowMethodsIssue<'GET, GET'>>().toEqualTypeOf<'duplicate method "GET"'>();

// (12) duplicate header name, case-insensitive
expectTypeOf<AllowHeadersIssue<'Content-Type, content-type'>>().toEqualTypeOf<
  'duplicate header name "content-type"'
>();

// (13) control character → shared CTL diagnostic
expectTypeOf<AllowOriginIssue<'https://a.com\r\n'>>().toEqualTypeOf<
  'value must not contain control characters — header-injection risk'
>();

// invalidity assertions (no exact message)
expectTypeOf<IsValidAllowOrigin<'ftp://example.com'>>().toEqualTypeOf<false>();
expectTypeOf<IsValidCorsMaxAge<'abc'>>().toEqualTypeOf<false>();
expectTypeOf<IsValidAllowHeaders<'Content-Type,Authorization'>>().toEqualTypeOf<false>();

// ── wide-string passthrough ─────────────────────────────────────────────────

expectTypeOf<AllowOriginIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<AllowMethodsIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<AllowHeadersIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<AllowCredentialsIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<CorsMaxAgeIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<IsValidAllowOrigin<string>>().toEqualTypeOf<true>();
