import { expectTypeOf } from 'vitest';
import type {
  IsValidPermissionsPolicy,
  PermissionsPolicyIssue,
} from '../src/grammars/permissions-policy.js';

// ── valid literals (issue is never, IsValid is true) ────────────────────────

// deny-all and single-keyword allowlists
expectTypeOf<PermissionsPolicyIssue<'camera=()'>>().toEqualTypeOf<never>();
expectTypeOf<PermissionsPolicyIssue<'geolocation=(self)'>>().toEqualTypeOf<never>();
expectTypeOf<PermissionsPolicyIssue<'picture-in-picture=(src)'>>().toEqualTypeOf<never>();

// star (bare) and mixed keyword + origin list
expectTypeOf<PermissionsPolicyIssue<'fullscreen=*'>>().toEqualTypeOf<never>();
expectTypeOf<
  PermissionsPolicyIssue<'camera=(self "https://example.com")'>
>().toEqualTypeOf<never>();

// origin-only list
expectTypeOf<
  PermissionsPolicyIssue<'geolocation=("https://maps.example.com")'>
>().toEqualTypeOf<never>();

// multi-entry policy
expectTypeOf<
  PermissionsPolicyIssue<'camera=(), microphone=(), geolocation=(self)'>
>().toEqualTypeOf<never>();

// two-origin list
expectTypeOf<
  PermissionsPolicyIssue<'usb=("https://a.example.com" "https://b.example.com")'>
>().toEqualTypeOf<never>();

expectTypeOf<IsValidPermissionsPolicy<'geolocation=(self)'>>().toEqualTypeOf<true>();

// ── invalid literals with EXACT message assertions ─────────────────────────

// 1. THE classic bug — single-quoted keyword (the opposite of CSP)
expectTypeOf<PermissionsPolicyIssue<"camera=('self')">>().toEqualTypeOf<
  "Permissions-Policy uses unquoted keywords — write self, not 'self' (the opposite of CSP)"
>();

// 2. double-quoted keyword
expectTypeOf<PermissionsPolicyIssue<'camera=("self")'>>().toEqualTypeOf<
  'self is a keyword — write it unquoted; only origins take double quotes'
>();

// 3. unquoted origin inside a list
expectTypeOf<PermissionsPolicyIssue<'camera=(https://a.com)'>>().toEqualTypeOf<
  'origins must be double-quoted — write ""https://a.com"", not "https://a.com"'
>();

// 4. bare value without parentheses
expectTypeOf<PermissionsPolicyIssue<'camera=self'>>().toEqualTypeOf<
  'allowlists are parenthesized — write "camera=(self)"'
>();

// 5. miscased feature name
expectTypeOf<PermissionsPolicyIssue<'Camera=()'>>().toEqualTypeOf<
  'feature names are lowercase — write "camera", not "Camera"'
>();

// 6. missing "="
expectTypeOf<PermissionsPolicyIssue<'camera'>>().toEqualTypeOf<
  'entry must be "feature=allowlist" — got "camera"'
>();

// 7. duplicate feature
expectTypeOf<PermissionsPolicyIssue<'camera=(), camera=(self)'>>().toEqualTypeOf<
  'duplicate feature "camera"'
>();

// 8. missing space after the comma separator
expectTypeOf<PermissionsPolicyIssue<'camera=(),microphone=()'>>().toEqualTypeOf<
  'entries are separated by ", " (comma + space) — found ",microphone=()"'
>();

// 9. unterminated allowlist
expectTypeOf<PermissionsPolicyIssue<'camera=(self'>>().toEqualTypeOf<
  'unterminated allowlist "(self" — add the closing ")"'
>();

// invalid-feature-char and generic invalid item asserted via IsValid
expectTypeOf<IsValidPermissionsPolicy<'ca_mera=()'>>().toEqualTypeOf<false>();
expectTypeOf<IsValidPermissionsPolicy<'camera=(example.com)'>>().toEqualTypeOf<false>();
expectTypeOf<IsValidPermissionsPolicy<'camera=(), camera=()'>>().toEqualTypeOf<false>();

// ── control characters (header-injection screen, before all other rules) ────

expectTypeOf<PermissionsPolicyIssue<'camera=()\r\nX: y'>>().toEqualTypeOf<
  'value must not contain control characters — header-injection risk'
>();
expectTypeOf<IsValidPermissionsPolicy<'camera=()\r\nX: y'>>().toEqualTypeOf<false>();

// ── empty input ─────────────────────────────────────────────────────────────

expectTypeOf<PermissionsPolicyIssue<''>>().toEqualTypeOf<
  'Permissions-Policy must contain at least one entry'
>();

// ── wide-string passthrough ─────────────────────────────────────────────────

expectTypeOf<PermissionsPolicyIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<IsValidPermissionsPolicy<string>>().toEqualTypeOf<true>();
