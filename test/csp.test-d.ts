import { expectTypeOf } from 'vitest';
import type { CspIssue, IsValidCsp } from '../src/grammars/csp.js';

// ── valid literals (issue is never, IsValid is true) ────────────────────────

// classic single-directive policies
expectTypeOf<CspIssue<"default-src 'self'">>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<"script-src 'self' 'nonce-abc123' 'strict-dynamic'">>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<"default-src 'none'">>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<'img-src * data:'>>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<'upgrade-insecure-requests'>>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<"frame-ancestors 'none'">>().toEqualTypeOf<never>();

// hashes, schemes, hosts
expectTypeOf<CspIssue<"style-src 'self' 'sha256-abc+/=' https://cdn.example.com">>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<'connect-src https: wss: blob:'>>().toEqualTypeOf<never>();

// multi-directive policy
expectTypeOf<
  CspIssue<"default-src 'self'; script-src 'self' 'unsafe-inline'; img-src *; object-src 'none'">
>().toEqualTypeOf<never>();

// sandbox with tokens, and empty sandbox
expectTypeOf<CspIssue<'sandbox allow-scripts allow-forms'>>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<'sandbox'>>().toEqualTypeOf<never>();

// trusted types family
expectTypeOf<CspIssue<"require-trusted-types-for 'script'">>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<'trusted-types default dompurify'>>().toEqualTypeOf<never>();
expectTypeOf<CspIssue<'report-to csp-endpoint'>>().toEqualTypeOf<never>();

expectTypeOf<IsValidCsp<"default-src 'self'">>().toEqualTypeOf<true>();

// ── invalid literals with EXACT message assertions ─────────────────────────

// 1. THE classic bug — bare (unquoted) keyword
expectTypeOf<CspIssue<'default-src self'>>().toEqualTypeOf<
  'CSP keywords must be single-quoted — write "\'self\'", not "self" (unquoted self is a host name)'
>();

// 2. bare unsafe-inline
expectTypeOf<CspIssue<'script-src unsafe-inline'>>().toEqualTypeOf<
  'CSP keywords must be single-quoted — write "\'unsafe-inline\'", not "unsafe-inline" (unquoted unsafe-inline is a host name)'
>();

// 3. quoted-but-unknown keyword
expectTypeOf<CspIssue<"script-src 'selff'">>().toEqualTypeOf<
  "unknown quoted keyword \"'selff'\" — valid CSP keywords are 'self', 'none', 'unsafe-inline', 'unsafe-eval', 'strict-dynamic', 'wasm-unsafe-eval', 'unsafe-hashes', 'report-sample' and 'inline-speculation-rules'"
>();

// 4. 'none' with siblings
expectTypeOf<CspIssue<"default-src 'none' 'self'">>().toEqualTypeOf<
  '"\'none\'" must be the only source in a directive'
>();

// 5. wrong hash algorithm
expectTypeOf<CspIssue<"script-src 'sha1-abc'">>().toEqualTypeOf<
  'unknown hash algorithm in "\'sha1-abc\'" — CSP supports \'nonce-…\', \'sha256-…\', \'sha384-…\' and \'sha512-…\''
>();

// 6. empty nonce
expectTypeOf<CspIssue<"script-src 'nonce-'">>().toEqualTypeOf<
  'invalid nonce "\'nonce-\'" — write "\'nonce-<base64>\'" with a non-empty base64 value'
>();

// 7. unknown directive
expectTypeOf<CspIssue<"foo-src 'self'">>().toEqualTypeOf<
  'unknown directive "foo-src" — expected a fetch directive (default-src, script-src, style-src, img-src, font-src, connect-src, media-src, object-src, frame-src, child-src, worker-src, manifest-src, prefetch-src, script-src-elem, script-src-attr, style-src-elem, style-src-attr, base-uri, form-action, frame-ancestors) or one of: sandbox, upgrade-insecure-requests, report-uri, report-to, require-trusted-types-for, trusted-types'
>();

// 8. miscased directive name
expectTypeOf<CspIssue<"Script-Src 'self'">>().toEqualTypeOf<
  'directive names use canonical (lowercase) casing — write "script-src", not "Script-Src"'
>();

// 9. upgrade-insecure-requests takes no value
expectTypeOf<CspIssue<"upgrade-insecure-requests 'self'">>().toEqualTypeOf<
  '"upgrade-insecure-requests" takes no value — got "\'self\'"'
>();

// 10. deprecated directive
expectTypeOf<CspIssue<'block-all-mixed-content'>>().toEqualTypeOf<
  '"block-all-mixed-content" is deprecated — use "upgrade-insecure-requests"'
>();

// 11. duplicate directive
expectTypeOf<CspIssue<"default-src 'self'; default-src 'none'">>().toEqualTypeOf<
  'duplicate directive "default-src"'
>();

// 12. bad sandbox token
expectTypeOf<CspIssue<'sandbox allow-scripts allow-foo'>>().toEqualTypeOf<
  'unknown sandbox flag "allow-foo" — expected one of: allow-downloads, allow-forms, allow-modals, allow-orientation-lock, allow-pointer-lock, allow-popups, allow-popups-to-escape-sandbox, allow-presentation, allow-same-origin, allow-scripts, allow-top-navigation, allow-top-navigation-by-user-activation, allow-top-navigation-to-custom-protocols'
>();

// separator problems asserted as invalid
expectTypeOf<IsValidCsp<"default-src 'self';script-src 'self'">>().toEqualTypeOf<false>();
expectTypeOf<IsValidCsp<"default-src 'self';  script-src 'self'">>().toEqualTypeOf<false>();
expectTypeOf<IsValidCsp<''>>().toEqualTypeOf<false>();
expectTypeOf<IsValidCsp<"require-trusted-types-for script">>().toEqualTypeOf<false>();

// ── control characters (header-injection screen, before all other rules) ────

expectTypeOf<CspIssue<"default-src 'self'\r\nX: y">>().toEqualTypeOf<
  'value must not contain control characters — header-injection risk'
>();
expectTypeOf<IsValidCsp<"default-src 'self'\r\nX: y">>().toEqualTypeOf<false>();

// ── wide-string passthrough ─────────────────────────────────────────────────

expectTypeOf<CspIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<IsValidCsp<string>>().toEqualTypeOf<true>();
