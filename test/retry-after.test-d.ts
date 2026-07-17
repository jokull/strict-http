import { expectTypeOf, describe, it } from 'vitest';
import type { RetryAfterIssue, IsValidRetryAfter } from '../src/grammars/retry-after.js';

describe('RetryAfterIssue — valid values', () => {
  it('accepts delta-seconds and IMF-fixdates', () => {
    expectTypeOf<IsValidRetryAfter<'120'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidRetryAfter<'0'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidRetryAfter<'3600'>>().toEqualTypeOf<true>();
    expectTypeOf<IsValidRetryAfter<'Wed, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<true>();

    expectTypeOf<RetryAfterIssue<'120'>>().toEqualTypeOf<never>();
    expectTypeOf<RetryAfterIssue<'Wed, 21 Oct 2026 07:28:00 GMT'>>().toEqualTypeOf<never>();
  });
});

describe('RetryAfterIssue — invalid values (exact messages)', () => {
  it('rejects the empty string', () => {
    expectTypeOf<
      RetryAfterIssue<''>
    >().toEqualTypeOf<'Retry-After must be delta-seconds or an IMF-fixdate'>();
  });

  it('rejects a digit-led non-integer with the delta-seconds message', () => {
    expectTypeOf<
      RetryAfterIssue<'1.5'>
    >().toEqualTypeOf<'Retry-After delta-seconds must be a non-negative integer — got "1.5"'>();
  });

  it('rejects a non-numeric non-date with the combined message', () => {
    expectTypeOf<
      RetryAfterIssue<'tomorrow'>
    >().toEqualTypeOf<'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "tomorrow"'>();
  });

  it('rejects a negative value (falls to the date branch)', () => {
    expectTypeOf<
      RetryAfterIssue<'-1'>
    >().toEqualTypeOf<'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "-1"'>();
  });

  it('rejects a bad weekday', () => {
    expectTypeOf<
      RetryAfterIssue<'Xyz, 21 Oct 2026 07:28:00 GMT'>
    >().toEqualTypeOf<'Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "Xyz, 21 Oct 2026 07:28:00 GMT"'>();
  });

  it('screens control characters first', () => {
    expectTypeOf<
      RetryAfterIssue<'12\r\n0'>
    >().toEqualTypeOf<'value must not contain control characters — header-injection risk'>();
  });
});

describe('RetryAfterIssue — invalid values (rejection only)', () => {
  it('rejects a one-digit-off date shape', () => {
    expectTypeOf<IsValidRetryAfter<'Wed, 21 Oct 2026 7:28:00 GMT'>>().toEqualTypeOf<false>();
  });
});

describe('RetryAfterIssue — wide strings pass through', () => {
  it('does not flag the unconstrained string type', () => {
    expectTypeOf<RetryAfterIssue<string>>().toEqualTypeOf<never>();
    expectTypeOf<IsValidRetryAfter<string>>().toEqualTypeOf<true>();
  });
});
