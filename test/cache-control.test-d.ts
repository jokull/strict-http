import { expectTypeOf } from 'vitest';
import type { CacheControlIssue, IsValidCacheControl } from '../src/grammars/cache-control.js';

// ── valid literals (issue is never, IsValid is true) ────────────────────────

// each flag directive on its own
expectTypeOf<IsValidCacheControl<'public'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'private'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'no-cache'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'no-store'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'no-transform'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'must-revalidate'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'proxy-revalidate'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'must-understand'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'immutable'>>().toEqualTypeOf<true>();

// each valued directive
expectTypeOf<IsValidCacheControl<'max-age=0'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'s-maxage=600'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'stale-while-revalidate=10'>>().toEqualTypeOf<true>();
expectTypeOf<IsValidCacheControl<'stale-if-error=86400'>>().toEqualTypeOf<true>();

// realistic combinations
expectTypeOf<CacheControlIssue<'public, max-age=31536000, immutable'>>().toEqualTypeOf<never>();
expectTypeOf<CacheControlIssue<'private, no-cache'>>().toEqualTypeOf<never>();
expectTypeOf<CacheControlIssue<'max-age=0, must-revalidate'>>().toEqualTypeOf<never>();
expectTypeOf<CacheControlIssue<'no-store'>>().toEqualTypeOf<never>();
expectTypeOf<
  CacheControlIssue<'public, s-maxage=600, stale-while-revalidate=30'>
>().toEqualTypeOf<never>();
expectTypeOf<CacheControlIssue<'private, max-age=60, must-revalidate'>>().toEqualTypeOf<never>();

// ── invalid literals with EXACT message assertions ─────────────────────────

// wrong casing → canonical-casing error
expectTypeOf<CacheControlIssue<'Public'>>().toEqualTypeOf<
  'directive names use canonical (lowercase) casing — write "public", not "Public"'
>();
expectTypeOf<CacheControlIssue<'Max-Age=3'>>().toEqualTypeOf<
  'directive names use canonical (lowercase) casing — write "max-age", not "Max-Age"'
>();
expectTypeOf<CacheControlIssue<'No-Store'>>().toEqualTypeOf<
  'directive names use canonical (lowercase) casing — write "no-store", not "No-Store"'
>();

// canonical-cased flag given a value / valued directive missing its value
expectTypeOf<CacheControlIssue<'public=5'>>().toEqualTypeOf<
  '"public" is a flag directive and takes no value — write just "public"'
>();
expectTypeOf<CacheControlIssue<'max-age'>>().toEqualTypeOf<
  '"max-age" requires a value — write "max-age=…"'
>();

// bad value must be shown
expectTypeOf<CacheControlIssue<'max-age=-5'>>().toEqualTypeOf<
  'max-age must be a non-negative integer number of seconds — got "-5"'
>();
expectTypeOf<CacheControlIssue<'s-maxage=3.5'>>().toEqualTypeOf<
  's-maxage must be a non-negative integer number of seconds — got "3.5"'
>();

// unknown directive
expectTypeOf<CacheControlIssue<'foobar'>>().toEqualTypeOf<
  'unknown directive "foobar" — expected one of: public, private, no-cache, no-store, no-transform, must-revalidate, proxy-revalidate, must-understand, immutable, max-age, s-maxage, stale-while-revalidate, stale-if-error'
>();

// separator problems
expectTypeOf<CacheControlIssue<'public,private'>>().toEqualTypeOf<
  'directives are separated by ", " (comma + space) — found ",private"'
>();
expectTypeOf<CacheControlIssue<'public,, private'>>().toEqualTypeOf<
  'empty directive — remove the doubled ","'
>();

// cross-directive contradictions
expectTypeOf<CacheControlIssue<'no-store, max-age=0'>>().toEqualTypeOf<
  '"no-store" contradicts "max-age" — no-store forbids caching entirely'
>();
expectTypeOf<CacheControlIssue<'public, private'>>().toEqualTypeOf<
  '"public" and "private" are mutually exclusive'
>();
expectTypeOf<CacheControlIssue<'no-cache, immutable'>>().toEqualTypeOf<
  '"no-cache" contradicts "immutable" — no-cache forces revalidation on every use'
>();
expectTypeOf<CacheControlIssue<'private, s-maxage=60'>>().toEqualTypeOf<
  '"s-maxage" has no effect with "private" — s-maxage only applies to shared caches'
>();

// duplicate + empty input (asserted as invalid)
expectTypeOf<IsValidCacheControl<'public, public'>>().toEqualTypeOf<false>();
expectTypeOf<IsValidCacheControl<''>>().toEqualTypeOf<false>();

// ── control characters (checked before every grammar rule) ──────────────────

expectTypeOf<CacheControlIssue<'no-store\r\nX: y'>>().toEqualTypeOf<
  'value must not contain control characters — header-injection risk'
>();

// ── wide-string passthrough ─────────────────────────────────────────────────

expectTypeOf<CacheControlIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<IsValidCacheControl<string>>().toEqualTypeOf<true>();
